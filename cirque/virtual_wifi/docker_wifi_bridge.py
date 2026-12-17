# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Docker Virtual Wi-Fi wlan0 TAP/veth + L2 Switch & D-Bus socket bridge.

Coordinates container-level virtual Wi-Fi plumbing without requiring host
kernel modules (`mac80211_hwsim`):
  1. Generates the `fi.w1.wpa_supplicant1.conf` D-Bus system bus security policy
     so the host-side `WpaSupplicantDbusService` can own `fi.w1.wpa_supplicant1`
     inside each container's isolated `/run/dbus/system_bus_socket`.
  2. Exposes Unix domain socket proxies (`control.sock`, `data.sock`) mounted
     at `/dev/virtual_wifi` inside each container.
  3. Provisions a real `wlan0` veth/TAP pair inside the container and spawns
     `vwifi_l2_agent.py` to bridge `wlan0` frames to
     `/dev/virtual_wifi/data.sock`.
"""

import hashlib
import ipaddress
import json
import logging
import os
import re
import select
import shutil
import socket
import stat
import struct
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from cirque.common.docker_transport import (
    UnixToTcpProxy,
    prepare_container_dbus_dir,
    prepare_container_wpa_dir,
    write_executable_script,
)
from cirque.virtual_wifi.server import (
    VirtualWiFiServer,
    eui64_ipv6_address,
    eui64_link_local,
)
from cirque.virtual_wifi.wpa2_supplicant_sm import Wpa2SupplicantStateMachine

logger = logging.getLogger('VirtualWiFiDockerBridge')

# Marks a dict key that was absent before a rollback snapshot.
_UNSET = object()

_IFACE_NAME_RE = re.compile(r'^[A-Za-z0-9._-]{1,15}$')
_MAC_ADDR_RE = re.compile(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')


def _validate_interface_name(name: object) -> str:
  """Validates a Linux network interface name (IFNAMSIZ-1, shell-safe)."""
  if (
      not isinstance(name, str)
      or name in ('.', '..')
      or not _IFACE_NAME_RE.fullmatch(name)
  ):
    raise ValueError(f'Invalid interface name: {name!r}')
  return name


def _validate_mac_addr(mac_addr: object) -> str:
  """Validates a colon-separated 6-octet Ethernet MAC address."""
  if not isinstance(mac_addr, str) or not _MAC_ADDR_RE.fullmatch(mac_addr):
    raise ValueError(f'Invalid MAC address: {mac_addr!r}')
  return mac_addr


def _validate_ipv4_addr(addr: object) -> str:
  """Validates and normalizes an IPv4 address string."""
  if not isinstance(addr, str):
    raise ValueError(f'Invalid IPv4 address: {addr!r}')
  return str(ipaddress.IPv4Address(addr))


def _validate_ipv6_addr(addr: object) -> str:
  """Validates and normalizes an IPv6 address string."""
  if not isinstance(addr, str):
    raise ValueError(f'Invalid IPv6 address: {addr!r}')
  return str(ipaddress.IPv6Address(addr))


def _validate_ipv6_network(prefix: object) -> str:
  """Validates and normalizes an IPv6 CIDR prefix string."""
  if not isinstance(prefix, str):
    raise ValueError(f'Invalid IPv6 prefix: {prefix!r}')
  return str(ipaddress.IPv6Network(prefix, strict=False))


def _recv_exact(sock: socket.socket, num_bytes: int) -> Optional[bytes]:
  """Reads exactly num_bytes from sock, returning None on EOF or timeout."""
  buf = bytearray()
  while len(buf) < num_bytes:
    try:
      chunk = sock.recv(num_bytes - len(buf))
    except (socket.timeout, OSError):
      return None
    if not chunk:
      return None
    buf.extend(chunk)
  return bytes(buf)


def _ones_complement_checksum(data: bytes) -> int:
  """Computes RFC 1071 one's complement Internet checksum."""
  if len(data) % 2 == 1:
    data += b'\x00'
  word_count = len(data) // 2
  total = sum(struct.unpack(f'!{word_count}H', data))
  while total >> 16:
    total = (total & 0xFFFF) + (total >> 16)
  return (~total) & 0xFFFF


def _write_pcap_frames(
    pcap_path: str, frames: List[Tuple[float, bytes]]
) -> None:
  """Writes a list of (timestamp, raw_ethernet_bytes) tuples to a PCAP file.

  NOTE: This is a self-recorded host-side TAP capturing EAPOL and L2 frames
  processed by the virtual Wi-Fi bridge, rather than an in-kernel network
  interface packet capture.
  """
  from cirque.capabilities.pcapcapability import DLT_EN10MB, PcapWriter

  with PcapWriter(pcap_path, dlt=DLT_EN10MB) as writer:
    for ts, pkt in frames:
      writer.write_frame(pkt, ts=ts)


class VirtualDhcpServer:
  """RFC 2131 userspace DHCP server connected to VirtualWiFiServer data_port.

  Acts as an AP-side DHCP service listening on virtual L2 broadcast traffic:
    - Listens for DHCPDISCOVER / DHCPREQUEST frames (UDP dst port 67).
    - Responds with DHCPOFFER / DHCPACK frames (UDP dst port 68).
    - Allocates dynamic leases in 10.0.1.10 - 10.0.1.50 range.
    - Sets Server ID (10.0.1.1), Router (10.0.1.1), Subnet Mask (255.255.255.0).
    - Does NOT emit Option 6 (DNS); the virtual AP has no DNS resolver.
  """

  def __init__(
      self,
      server_host: str,
      data_port: int,
      server: Optional[VirtualWiFiServer] = None,
      server_ip: str = '10.0.1.1',
      server_mac: str = '02:00:00:00:01:01',
      start_ip: int = 10,
      end_ip: int = 50,
      ap_id: Optional[str] = None,
      station_id: Optional[str] = None,
      subnet: Optional[str] = None,
  ):
    self.server_host = server_host
    self.data_port = data_port
    self.server = server
    self.ap_id = ap_id or ''
    self.station_id = station_id or (
        f'dhcp_server:{self.ap_id}' if self.ap_id else 'dhcp_server'
    )
    self.server_ip = server_ip
    self.server_mac_bytes = bytes.fromhex(server_mac.replace(':', ''))
    self.server_ip_bytes = socket.inet_aton(server_ip)
    self._network = ipaddress.IPv4Network(
        subnet or f'{server_ip}/24', strict=False
    )
    self.netmask_bytes = socket.inet_aton(str(self._network.netmask))
    self.start_ip = start_ip
    self.end_ip = end_ip
    self.next_ip = start_ip
    self.leases: Dict[str, str] = {}  # mac_hex -> ip_str
    self.ap_leases: Dict[Tuple[str, str], str] = {}  # (ap_id, mac_hex) -> ip
    self.offers: Dict[str, str] = {}  # mac_hex -> ip_str
    self._sock: Optional[socket.socket] = None
    self._thread: Optional[threading.Thread] = None
    self._running = False
    self._stop_event = threading.Event()
    self._ready_event = threading.Event()
    self._lock = threading.RLock()
    self._send_lock = threading.Lock()

  def configure(
      self,
      *,
      ap_id: Optional[str] = None,
      subnet: Optional[str] = None,
      server_ip: Optional[str] = None,
      server_mac: Optional[str] = None,
  ) -> None:
    """Reconfigures AP identity, subnet, server IP, and MAC."""
    with self._lock:
      old_ap_id = self.ap_id
      old_net = self._network
      if ap_id is not None:
        self.ap_id = ap_id
      if server_ip is not None:
        self.server_ip = server_ip
        self.server_ip_bytes = socket.inet_aton(server_ip)
      if server_mac is not None:
        self.server_mac_bytes = bytes.fromhex(server_mac.replace(':', ''))
      if subnet is not None or server_ip is not None:
        self._network = ipaddress.IPv4Network(
            subnet or f'{self.server_ip}/24', strict=False
        )
        self.netmask_bytes = socket.inet_aton(str(self._network.netmask))
      if self.ap_id != old_ap_id:
        migrated = {}
        for (k_ap, k_mac), ip_val in self.ap_leases.items():
          new_k_ap = self.ap_id if k_ap == old_ap_id else k_ap
          migrated[(new_k_ap, k_mac)] = ip_val
        self.ap_leases = migrated
      if self._network != old_net:
        self.leases = {
            m: ip
            for m, ip in self.leases.items()
            if ipaddress.IPv4Address(ip) in self._network
        }
        self.offers = {
            m: ip
            for m, ip in self.offers.items()
            if ipaddress.IPv4Address(ip) in self._network
        }
        self.ap_leases = {
            k: ip
            for k, ip in self.ap_leases.items()
            if ipaddress.IPv4Address(ip) in self._network
        }
        self.next_ip = self.start_ip
      if self.server is not None and self.ap_id:
        st = self.server.get_station(self.station_id)
        if st is not None:
          st.associated_ap_id = self.ap_id

  def wait_ready(self, timeout: float = 2.0) -> bool:
    """Waits until the DHCP server socket handshake completes on data_port."""
    return self._ready_event.wait(timeout=timeout)

  def start(self) -> None:
    registered = False
    try:
      with self._lock:
        if self._running:
          return
        # SIMULATION-DISCLOSURE: The dhcp_server is a privileged infrastructure
        # pseudo-station running on the distribution system (DS) side of the
        # AP. It is pre-marked as completed to allow DHCP relaying over the
        # virtual switch before client stations authenticate. Regular wireless
        # client stations cannot bypass the WPA2 4-way handshake, and any
        # unauthenticated data frame from client station IDs is dropped by the
        # L2 port security gate.
        if self.server is not None:
          self.server.register_station(
              self.station_id,
              is_ap_bridge=True,
              ap_id=self.ap_id or None,
              is_non_learning=True,
          )
        registered = True
        self._running = True
        self._stop_event.clear()
        self._ready_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name=f'vwifi-dhcp-{self.ap_id or "default"}',
            daemon=True,
        )
        self._thread.start()
    except BaseException:
      # A failed register_station() left nothing to undo.
      if registered:
        self.stop()
      raise

  def stop(self) -> None:
    with self._lock:
      self._running = False
      self._stop_event.set()
      sock = self._sock
      self._sock = None
      thread = self._thread
      self._thread = None
    if sock is not None:
      try:
        sock.shutdown(socket.SHUT_RDWR)
      except OSError as exc:
        logger.debug('Socket shutdown ignored: %s', exc)
      try:
        sock.close()
      except OSError as exc:
        logger.debug('Socket close ignored: %s', exc)
    if (
        thread is not None
        and thread is not threading.current_thread()
        and thread.is_alive()
    ):
      thread.join(timeout=2.0)
    if self.server is not None:
      self.server.unregister_station(self.station_id)

  def _recv_exact(self, sock: socket.socket, num_bytes: int) -> Optional[bytes]:
    return _recv_exact(sock, num_bytes)

  @staticmethod
  def lease_key(mac: str) -> str:
    """Canonical lease/offer key: lower-case, colon-separated MAC."""
    hex_digits = mac.replace(':', '').replace('-', '').lower()
    return ':'.join(hex_digits[i : i + 2] for i in range(0, len(hex_digits), 2))

  def reserve_lease(
      self, mac: str, ip: str, ap_id: Optional[str] = None
  ) -> None:
    """Reserves a static IP for (ap_id, mac) (may lie outside dynamic pool)."""
    key = self.lease_key(mac)
    resolved_ap = self.ap_id if ap_id is None else ap_id
    with self._lock:
      self.ap_leases[(resolved_ap, key)] = ip
      if resolved_ap == self.ap_id:
        self.leases[key] = ip

  def try_reserve_lease(
      self, mac: str, ip: str, ap_id: Optional[str] = None
  ) -> Optional[str]:
    """Atomically reserves ip for (ap_id, mac) if unused by other peers."""
    key = self.lease_key(mac)
    resolved_ap = self.ap_id if ap_id is None else ap_id
    with self._lock:
      existing = self.ap_leases.get((resolved_ap, key))
      if existing is None and resolved_ap == self.ap_id:
        existing = self.leases.get(key)
      if existing is not None:
        return existing
      if ip == self.server_ip:
        return None
      for m, used_ip in self.leases.items():
        if m != key and used_ip == ip:
          return None
      for m, used_ip in self.offers.items():
        if m != key and used_ip == ip:
          return None
      for (k_ap, k_mac), used_ip in self.ap_leases.items():
        if k_ap == resolved_ap and k_mac != key and used_ip == ip:
          return None
      self.ap_leases[(resolved_ap, key)] = ip
      if resolved_ap == self.ap_id:
        self.leases[key] = ip
      return ip

  def get_lease(
      self, mac: str, ap_id: Optional[str] = None
  ) -> Optional[str]:
    """Returns reserved or committed lease for (ap_id, mac)."""
    key = self.lease_key(mac)
    resolved_ap = self.ap_id if ap_id is None else ap_id
    with self._lock:
      ip = self.ap_leases.get((resolved_ap, key))
      if ip is None and resolved_ap == self.ap_id:
        ip = self.leases.get(key)
      return ip

  def release_lease(self, mac: str, ap_id: Optional[str] = None) -> None:
    """Releases lease/offer state for (ap_id, mac)."""
    key = self.lease_key(mac)
    resolved_ap = self.ap_id if ap_id is None else ap_id
    with self._lock:
      self.ap_leases.pop((resolved_ap, key), None)
      if resolved_ap == self.ap_id:
        self.leases.pop(key, None)
        self.offers.pop(key, None)

  def _allocate_ip(self, mac_hex: str) -> Optional[str]:
    with self._lock:
      ap_key = (self.ap_id, mac_hex)
      if ap_key in self.ap_leases:
        return self.ap_leases[ap_key]
      if mac_hex in self.leases:
        return self.leases[mac_hex]
      if mac_hex in self.offers:
        return self.offers[mac_hex]
      ap_reserved = {
          ip for (k_ap, _), ip in self.ap_leases.items() if k_ap == self.ap_id
      }
      used_ips = (
          set(self.leases.values())
          | set(self.offers.values())
          | ap_reserved
          | {self.server_ip}
      )
      span = max(1, self.end_ip - self.start_ip + 1)
      assigned = None
      for offset in range(span):
        host_offset = self.start_ip + (
            (self.next_ip - self.start_ip + offset) % span
        )
        cand = str(self._network.network_address + host_offset)
        if cand not in used_ips:
          assigned = cand
          self.next_ip = host_offset + 1
          if self.next_ip > self.end_ip:
            self.next_ip = self.start_ip
          break
      if assigned is None:
        logger.warning(
            'DHCP pool exhausted for %s (range %d..%d)',
            self.ap_id or 'default',
            self.start_ip,
            self.end_ip,
        )
        return None
      self.offers[mac_hex] = assigned
      return assigned

  def _connect_and_handshake(self) -> Optional[socket.socket]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
      sock.connect((self.server_host, self.data_port))
      sid = self.station_id.encode('utf-8')
      with self._send_lock:
        sock.sendall(struct.pack('!H', len(sid)) + sid)
    except OSError:
      sock.close()
      raise
    with self._lock:
      if not self._running:
        sock.close()
        return None
      self._sock = sock
    if self.server is not None:
      st = self.server.get_station(self.station_id)
      if st is not None:
        st.state = 'completed'
        st.is_non_learning = True
        if self.ap_id:
          st.associated_ap_id = self.ap_id
    self._ready_event.set()
    return sock

  def _run_loop(self) -> None:
    while self._running and not self._stop_event.is_set():
      sock: Optional[socket.socket] = None
      try:
        sock = self._connect_and_handshake()
        if sock is None:
          return
        while self._running and not self._stop_event.is_set():
          hdr = self._recv_exact(sock, 2)
          if not hdr:
            break
          flen = struct.unpack('!H', hdr)[0]
          frame = self._recv_exact(sock, flen)
          if not frame:
            break
          self._handle_frame(frame)
      except Exception as exc:
        if not self._running or self._stop_event.is_set():
          break
        logger.warning('VirtualDhcpServer loop encountered error: %s', exc)
        if self._stop_event.wait(0.5):
          break
      finally:
        if sock is not None:
          with self._lock:
            if self._sock is sock:
              self._sock = None
          try:
            sock.close()
          except OSError:
            pass

  def _handle_frame(self, frame: bytes) -> None:
    if len(frame) < 14 + 20 + 8 + 240:
      return
    # Check EtherType == IPv4 (0x0800)
    ethertype = struct.unpack('!H', frame[12:14])[0]
    if ethertype != 0x0800:
      return
    # Check IP protocol == UDP (17)
    if frame[23] != 17:
      return
    ihl = (frame[14] & 0x0F) * 4
    if ihl < 20 or len(frame) < 14 + ihl + 8 + 240:
      return
    src_port, dst_port = struct.unpack('!HH', frame[14 + ihl : 14 + ihl + 4])
    if dst_port != 67:
      return

    dhcp_payload = frame[14 + ihl + 8 :]
    op, htype, hlen, hops = struct.unpack('!BBBB', dhcp_payload[:4])
    if op != 1 or hlen != 6:  # BOOTREQUEST with 6-byte Ethernet MAC
      return
    xid = dhcp_payload[4:8]
    chaddr = dhcp_payload[28 : 28 + hlen]
    chaddr_hex = ':'.join(f'{b:02x}' for b in chaddr)

    # Magic cookie: 99, 130, 83, 99 (0x63825363)
    if len(dhcp_payload) < 240 or dhcp_payload[236:240] != b'\x63\x82\x53\x63':
      return

    # Parse options
    options = dhcp_payload[240:]
    msg_type = None
    requested_ip = None
    server_id = None
    idx = 0
    while idx < len(options):
      opt = options[idx]
      if opt == 255:  # End
        break
      if opt == 0:  # Pad
        idx += 1
        continue
      if idx + 1 >= len(options):
        return
      opt_len = options[idx + 1]
      if idx + 2 + opt_len > len(options):
        return
      val = options[idx + 2 : idx + 2 + opt_len]
      if opt == 53 and opt_len == 1:
        msg_type = val[0]
      elif opt == 50 and opt_len == 4:
        requested_ip = socket.inet_ntoa(val)
      elif opt == 54 and opt_len == 4:
        server_id = socket.inet_ntoa(val)
      idx += 2 + opt_len

    if msg_type == 1:  # DHCPDISCOVER
      with self._lock:
        offer_ip = self._allocate_ip(chaddr_hex)
      if offer_ip is None:
        return
      self._send_reply(
          client_mac=chaddr,
          xid=xid,
          assigned_ip=offer_ip,
          msg_type=2,  # DHCPOFFER
      )
    elif msg_type == 3:  # DHCPREQUEST per RFC 2131 Section 4.3.2
      # Determine ciaddr if renewing
      ciaddr_bytes = dhcp_payload[12:16]
      ciaddr_str = (
          socket.inet_ntoa(ciaddr_bytes)
          if ciaddr_bytes != b'\x00\x00\x00\x00'
          else None
      )

      def _is_in_pool(ip_str: Optional[str]) -> bool:
        if not ip_str:
          return False
        try:
          addr = ipaddress.IPv4Address(ip_str)
          if addr not in self._network:
            return False
          host_offset = int(addr) - int(self._network.network_address)
          return self.start_ip <= host_offset <= self.end_ip
        except ValueError:
          return False

      send_nak = False
      target_ip = None
      with self._lock:
        # 1. Silently drop if server-id is specified and does not match us
        if server_id is not None and server_id != self.server_ip:
          return
        # 2. Determine target IP: opt 50, ciaddr, or prior offer
        target_ip = requested_ip or ciaddr_str or self.offers.get(chaddr_hex)
        current_lease = self.ap_leases.get(
            (self.ap_id, chaddr_hex)
        ) or self.leases.get(chaddr_hex)
        # Requested IP must be present and either in the dynamic pool or this
        # client's own (possibly static, out-of-pool) reservation.
        if not target_ip or (
            not _is_in_pool(target_ip) and target_ip != current_lease
        ):
          send_nak = True
        else:
          # Check if requested IP is already leased to another MAC
          existing_chaddr = next(
              (m for m, ip in self.leases.items() if ip == target_ip), None
          )
          if existing_chaddr is None:
            existing_chaddr = next(
                (
                    k_mac
                    for (k_ap, k_mac), ip in self.ap_leases.items()
                    if k_ap == self.ap_id and ip == target_ip
                ),
                None,
            )
          if existing_chaddr is not None and existing_chaddr != chaddr_hex:
            send_nak = True
          else:
            # Check if client has no prior offer or existing lease for this IP
            offered = self.offers.get(chaddr_hex)
            if target_ip != offered and target_ip != current_lease:
              send_nak = True
            else:
              # Valid request: commit lease
              self.ap_leases[(self.ap_id, chaddr_hex)] = target_ip
              self.leases[chaddr_hex] = target_ip
              self.offers.pop(chaddr_hex, None)

      if send_nak:
        self._send_reply(
            client_mac=chaddr,
            xid=xid,
            assigned_ip='0.0.0.0',
            msg_type=6,  # DHCPNAK
        )
        return

      if self.server is not None and target_ip:
        for st in self.server.list_stations():
          if st.mac_addr.lower() == chaddr_hex and (
              not self.ap_id or st.associated_ap_id == self.ap_id
          ):
            st.ipv4_addr = target_ip
            break

      self._send_reply(
          client_mac=chaddr,
          xid=xid,
          assigned_ip=target_ip,
          msg_type=5,  # DHCPACK
      )

  def _build_reply(
      self,
      client_mac: bytes,
      xid: Union[bytes, int],
      assigned_ip: str,
      msg_type: int,
  ) -> bytes:
    # Build DHCP payload (BOOTREPLY = 2)
    yiaddr = socket.inet_aton(assigned_ip)
    dhcp_fixed = bytearray(240)
    dhcp_fixed[0] = 2  # BOOTREPLY
    dhcp_fixed[1] = 1  # Ethernet
    dhcp_fixed[2] = 6  # 6-byte MAC
    dhcp_fixed[3] = 0  # Hops
    if isinstance(xid, int):
      xid_bytes = struct.pack('!I', xid)
    else:
      xid_bytes = bytes(xid)
    dhcp_fixed[4:8] = xid_bytes
    dhcp_fixed[8:10] = b'\x00\x00'  # Secs
    dhcp_fixed[10:12] = b'\x80\x00'  # Broadcast flag
    dhcp_fixed[12:16] = b'\x00\x00\x00\x00'  # ciaddr
    dhcp_fixed[16:20] = yiaddr  # yiaddr
    dhcp_fixed[20:24] = self.server_ip_bytes  # siaddr
    dhcp_fixed[24:28] = b'\x00\x00\x00\x00'  # giaddr
    dhcp_fixed[28 : 28 + len(client_mac)] = client_mac
    dhcp_fixed[236:240] = b'\x63\x82\x53\x63'  # Magic cookie

    # Options per RFC 2131
    options = bytearray()
    options.extend(struct.pack('!BBB', 53, 1, msg_type))
    options.extend(b'\x36\x04' + self.server_ip_bytes)
    if msg_type != 6:  # DHCPNAK does not include lease or config parameters
      options.extend(struct.pack('!BBI', 51, 4, 86400))
      options.extend(b'\x01\x04' + self.netmask_bytes)
      options.extend(b'\x03\x04' + self.server_ip_bytes)
      # DNS server (option 6): Android guests need a resolver from DHCP
      # before they bring the Wi-Fi network up.
      options.extend(b'\x06\x04' + self.server_ip_bytes)
    options.append(255)

    dhcp_msg = bytes(dhcp_fixed) + bytes(options)
    if len(dhcp_msg) < 300:
      dhcp_msg += b'\x00' * (300 - len(dhcp_msg))

    udp_len = 8 + len(dhcp_msg)
    udp_hdr = struct.pack('!HHHH', 67, 68, udp_len, 0)

    ip_len = 20 + udp_len
    ip_hdr_no_csum = struct.pack(
        '!BBHHHBBH4s4s',
        0x45,
        0,
        ip_len,
        0,
        0,
        64,
        17,
        0,
        self.server_ip_bytes,
        socket.inet_aton('255.255.255.255'),
    )
    ip_csum = _ones_complement_checksum(ip_hdr_no_csum)
    ip_hdr = (
        ip_hdr_no_csum[:10] + struct.pack('!H', ip_csum) + ip_hdr_no_csum[12:]
    )

    pseudo = (
        self.server_ip_bytes
        + socket.inet_aton('255.255.255.255')
        + struct.pack('!BBH', 0, 17, udp_len)
    )
    udp_csum = _ones_complement_checksum(pseudo + udp_hdr + dhcp_msg)
    if udp_csum == 0:
      udp_csum = 0xFFFF
    udp_hdr_final = struct.pack('!HHHH', 67, 68, udp_len, udp_csum)

    # Deliver unicast Ethernet frame directly to client_mac (RFC 2131 Sec 4.1)
    eth_hdr = (
        client_mac
        + self.server_mac_bytes
        + struct.pack('!H', 0x0800)
    )
    return eth_hdr + ip_hdr + udp_hdr_final + dhcp_msg

  def _send_reply(
      self,
      client_mac: bytes,
      xid: bytes,
      assigned_ip: str,
      msg_type: int,
  ) -> None:
    full_frame = self._build_reply(client_mac, xid, assigned_ip, msg_type)
    with self._lock:
      sock = self._sock
      running = self._running
    if sock is not None and running:
      pkt = struct.pack('!H', len(full_frame)) + full_frame
      try:
        with self._send_lock:
          sock.sendall(pkt)
      except OSError as exc:
        logger.debug('DHCP sendall ignored: %s', exc)


class VirtualRaServer:
  """RFC 4861 userspace Router Advertisement server on VirtualWiFiServer data_port.

  Acts as an AP-side IPv6 router advertisement service listening on virtual L2 traffic:
    - Listens on data_port for Router Solicitations (RS, ICMPv6 type 133).
    - Periodically transmits unsolicited Router Advertisements (RA, ICMPv6 type 134)
      with Prefix Information Option (PIO) for SLAAC autoconfiguration.
    - Uses prefix 'fd11:22::/64' with L=1 (on-link) and A=1 (autonomous SLAAC).
    - Sets Hop Limit = 255 (RFC 4861 requirement for valid RAs).
  """

  def __init__(
      self,
      server_host: str,
      data_port: int,
      server: Optional[VirtualWiFiServer] = None,
      ap_mac: str = '02:00:00:00:01:01',
      prefix: str = 'fd11:22::',
      prefix_len: int = 64,
      interval: float = 1.5,
      ap_id: Optional[str] = None,
      station_id: Optional[str] = None,
  ):
    self.server_host = server_host
    self.data_port = data_port
    self.server = server
    self.ap_id = ap_id or ''
    self.station_id = station_id or (
        f'ra_server:{self.ap_id}' if self.ap_id else 'ra_server'
    )
    self.ap_mac = ap_mac
    self.ap_mac_bytes = bytes.fromhex(ap_mac.replace(':', ''))
    self.prefix, self.prefix_len = self._normalize_prefix(prefix, prefix_len)
    self.interval = interval
    self._sock: Optional[socket.socket] = None
    self._rx_thread: Optional[threading.Thread] = None
    self._tx_thread: Optional[threading.Thread] = None
    self._running = False
    self._stop_event = threading.Event()
    self._ready_event = threading.Event()
    self._lock = threading.RLock()
    self._send_lock = threading.Lock()
    self.advertised_count = 0
    self.solicitation_count = 0

  @staticmethod
  def _normalize_prefix(prefix: str, prefix_len: int) -> Tuple[str, int]:
    if '/' in prefix:
      net6 = ipaddress.IPv6Network(prefix, strict=False)
      return str(net6.network_address), net6.prefixlen
    return prefix, prefix_len

  def configure(
      self,
      *,
      ap_id: Optional[str] = None,
      ap_mac: Optional[str] = None,
      prefix: Optional[str] = None,
      prefix_len: Optional[int] = None,
  ) -> None:
    """Reconfigures AP identity, MAC, and advertised IPv6 prefix."""
    with self._lock:
      if ap_id is not None:
        self.ap_id = ap_id
      if ap_mac is not None:
        self.ap_mac = ap_mac
        self.ap_mac_bytes = bytes.fromhex(ap_mac.replace(':', ''))
      if prefix is not None:
        plen = prefix_len if prefix_len is not None else self.prefix_len
        self.prefix, self.prefix_len = self._normalize_prefix(prefix, plen)
      elif prefix_len is not None:
        self.prefix_len = prefix_len
      if self.server is not None and self.ap_id:
        st = self.server.get_station(self.station_id)
        if st is not None:
          st.associated_ap_id = self.ap_id

  def wait_ready(self, timeout: float = 2.0) -> bool:
    """Waits until the RA server socket handshake completes on data_port."""
    return self._ready_event.wait(timeout=timeout)

  def start(self) -> None:
    registered = False
    try:
      with self._lock:
        if self._running:
          return
        # SIMULATION-DISCLOSURE: ra_server is an AP-side infrastructure
        # pseudo-station running on the distribution system (DS). It is
        # pre-marked as completed to allow IPv6 router advertisements across
        # the virtual switch.
        if self.server is not None:
          self.server.register_station(
              self.station_id,
              is_ap_bridge=True,
              ap_id=self.ap_id or None,
              is_non_learning=True,
          )
        registered = True
        self._running = True
        self._stop_event.clear()
        self._ready_event.clear()
        suffix = self.ap_id or 'default'
        self._rx_thread = threading.Thread(
            target=self._run_rx_loop,
            name=f'vwifi-ra-{suffix}-rx',
            daemon=True,
        )
        self._tx_thread = threading.Thread(
            target=self._run_periodic_tx,
            name=f'vwifi-ra-{suffix}-tx',
            daemon=True,
        )
        self._rx_thread.start()
        self._tx_thread.start()
    except BaseException:
      # A failed register_station() left nothing to undo.
      if registered:
        self.stop()
      raise

  def stop(self) -> None:
    with self._lock:
      self._running = False
      self._stop_event.set()
      sock = self._sock
      self._sock = None
      rx_t = self._rx_thread
      tx_t = self._tx_thread
      self._rx_thread = None
      self._tx_thread = None
    if sock is not None:
      try:
        sock.shutdown(socket.SHUT_RDWR)
      except OSError as exc:
        logger.debug('Socket shutdown ignored: %s', exc)
      try:
        sock.close()
      except OSError as exc:
        logger.debug('Socket close ignored: %s', exc)
    cur = threading.current_thread()
    for t in (rx_t, tx_t):
      if t is not None and t is not cur and t.is_alive():
        t.join(timeout=2.0)
    if self.server is not None:
      self.server.unregister_station(self.station_id)

  def build_ra_packet(self) -> bytes:
    dst_mac = bytes.fromhex('333300000001')
    src_mac = self.ap_mac_bytes
    eth_hdr = dst_mac + src_mac + struct.pack('!H', 0x86DD)

    src_ip = socket.inet_pton(socket.AF_INET6, eui64_link_local(self.ap_mac))
    dst_ip = socket.inet_pton(socket.AF_INET6, 'ff02::1')

    # ICMPv6 RA Body:
    # Type(1)=134, Code(1)=0, Cksum(2)=0, CurHopLimit(1)=64, Flags(1)=0x00,
    # RouterLifetime(2)=1800, ReachableTime(4)=0, RetransTimer(4)=0
    icmp_header_no_cksum = struct.pack(
        '!BBHBBHII', 134, 0, 0, 64, 0x00, 1800, 0, 0
    )

    # Prefix Information Option (Type 3, Length 4 = 32 bytes)
    # Type(1)=3, Len(1)=4, PrefixLen(1)=prefix_len, Flags(1, L=1, A=1 -> 0xC0),
    # ValidLifetime(4)=86400, PreferredLifetime(4)=14400, Reserved(4)=0, Prefix(16)
    prefix_bytes = socket.inet_pton(socket.AF_INET6, self.prefix)
    opt_pio = (
        struct.pack('!BBBBIII', 3, 4, self.prefix_len, 0xC0, 86400, 14400, 0)
        + prefix_bytes
    )

    # Source Link-Layer Address Option (Type 1, Length 1 = 8 bytes)
    opt_slla = struct.pack('!BB', 1, 1) + src_mac

    icmp_payload = icmp_header_no_cksum + opt_pio + opt_slla
    payload_len = len(icmp_payload)

    # IPv6 Pseudo-header for ICMPv6 checksum:
    pseudo_hdr = (
        src_ip
        + dst_ip
        + struct.pack('!I', payload_len)
        + b'\x00\x00\x00'
        + bytes([58])
    )
    cksum = _ones_complement_checksum(pseudo_hdr + icmp_payload)
    if cksum == 0:
      cksum = 0xFFFF

    icmp_payload_final = (
        struct.pack('!BBHBBHII', 134, 0, cksum, 64, 0x00, 1800, 0, 0)
        + opt_pio
        + opt_slla
    )

    # IPv6 Header (40 bytes)
    # Version=6, Traffic Class=0, Flow Label=0 -> 0x60000000
    # Payload Length=payload_len, Next Header=58 (ICMPv6), Hop Limit=255 (RFC 4861)
    ip6_hdr = (
        struct.pack('!IHBB', 0x60000000, payload_len, 58, 255)
        + src_ip
        + dst_ip
    )

    return eth_hdr + ip6_hdr + icmp_payload_final

  def is_router_solicitation(self, frame: bytes) -> bool:
    if len(frame) < 62:
      return False
    if struct.unpack('!H', frame[12:14])[0] != 0x86DD:
      return False
    if frame[20] != 58:
      return False
    if frame[54] != 133:
      return False
    return True

  def _send_ra(self) -> None:
    with self._lock:
      sock = self._sock
      running = self._running
    if sock is None or not running:
      return
    ra_pkt = self.build_ra_packet()
    wire_pkt = struct.pack('!H', len(ra_pkt)) + ra_pkt
    try:
      with self._send_lock:
        sock.sendall(wire_pkt)
      self.advertised_count += 1
    except OSError:
      pass

  def _run_rx_loop(self) -> None:
    while self._running and not self._stop_event.is_set():
      sock: Optional[socket.socket] = None
      try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
          sock.connect((self.server_host, self.data_port))
          sid = self.station_id.encode('utf-8')
          with self._send_lock:
            sock.sendall(struct.pack('!H', len(sid)) + sid)
        except OSError:
          sock.close()
          sock = None
          raise
        with self._lock:
          if not self._running:
            return
          self._sock = sock
        if self.server is not None:
          st = self.server.get_station(self.station_id)
          if st is not None:
            st.state = 'completed'
            st.is_non_learning = True
            if self.ap_id:
              st.associated_ap_id = self.ap_id
        self._ready_event.set()
        while self._running and not self._stop_event.is_set():
          hdr = _recv_exact(sock, 2)
          if not hdr:
            break
          flen = struct.unpack('!H', hdr)[0]
          frame = _recv_exact(sock, flen)
          if not frame:
            break
          if self.is_router_solicitation(frame):
            self.solicitation_count += 1
            self._send_ra()
      except Exception as exc:
        if not self._running or self._stop_event.is_set():
          break
        logger.warning('VirtualRaServer rx loop encountered error: %s', exc)
        if self._stop_event.wait(0.5):
          break
      finally:
        if sock is not None:
          with self._lock:
            if self._sock is sock:
              self._sock = None
          try:
            sock.close()
          except OSError:
            pass

  def _run_periodic_tx(self) -> None:
    if self._stop_event.wait(0.2):
      return
    while self._running and not self._stop_event.is_set():
      self._send_ra()
      if self._stop_event.wait(self.interval):
        break


_WPA_DBUS_CONF_XML = (
    '<!DOCTYPE busconfig PUBLIC\n'
    ' "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"\n'
    ' "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">\n'
    '<busconfig>\n'
    '  <policy context="default">\n'
    '    <allow own="fi.w1.wpa_supplicant1"/>\n'
    '    <allow send_destination="fi.w1.wpa_supplicant1"/>\n'
    '    <allow send_interface="fi.w1.wpa_supplicant1"/>\n'
    '    <allow send_interface="fi.w1.wpa_supplicant1.Interface"/>\n'
    '    <allow send_interface="fi.w1.wpa_supplicant1.BSS"/>\n'
    '    <allow send_interface="fi.w1.wpa_supplicant1.Network"/>\n'
    '    <allow send_interface="org.freedesktop.DBus.Properties"/>\n'
    '    <allow send_interface="org.freedesktop.DBus.Introspectable"/>\n'
    '    <allow send_interface="org.freedesktop.DBus.ObjectManager"/>\n'
    '  </policy>\n'
    '</busconfig>\n'
)

_L2_AGENT_SCRIPT = """#!/usr/bin/env python3
import collections
import select
import socket
import struct
import sys
import time

# Linux AF_PACKET `sll_pkttype` constant (`<linux/if_packet.h>`):
# Frames injected into `vwifi_phy` by `raw_sock.send(frame)` are echoed back
# on `wlan0`, while frames transmitted out of `vwifi_phy` itself have
# `addr[2] == PACKET_OUTGOING (4)`. Filtering out `PACKET_OUTGOING` prevents
# infinite L2 broadcast reflection loops across the virtual switch.
PACKET_OUTGOING = 4

# Ring buffer of recently injected frames from unix socket to suppress
# veth bridge loop reflections.
_recent_injected = collections.deque(maxlen=64)

def recv_exact(sock, num_bytes):
    buf = bytearray()
    while len(buf) < num_bytes:
        chunk = sock.recv(num_bytes - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def _forward_from_raw(raw_sock, usock):
    frame, addr = raw_sock.recvfrom(65535)
    if len(addr) >= 3 and addr[2] == PACKET_OUTGOING:
        return
    # Check if this frame is an echo reflection of a recently injected frame
    now = time.monotonic()
    while _recent_injected and now - _recent_injected[0][0] > 1.0:
        _recent_injected.popleft()
    for _, injected in _recent_injected:
        if frame == injected:
            return
    usock.sendall(struct.pack('!H', len(frame)) + frame)


def _forward_from_unix(raw_sock, usock):
    hdr = recv_exact(usock, 2)
    if not hdr:
        raise ConnectionError('EOF')
    frame = recv_exact(usock, struct.unpack('!H', hdr)[0])
    if not frame:
        raise ConnectionError('EOF')
    if len(frame) < 14:
        return
    _recent_injected.append((time.monotonic(), frame))
    try:
        raw_sock.send(frame)
    except (BlockingIOError, InterruptedError):
        pass



def pump_once(raw_sock, usock):
    rlist, _, _ = select.select([raw_sock, usock], [], [], 1.0)
    for ready in rlist:
        if ready is raw_sock:
            _forward_from_raw(raw_sock, usock)
        else:
            _forward_from_unix(raw_sock, usock)


def _run_bridge_session(station_id, unix_sock_path, raw_sock):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as usock:
        usock.connect(unix_sock_path)
        sid_bytes = station_id.encode('utf-8')
        usock.sendall(struct.pack('!H', len(sid_bytes)) + sid_bytes)
        while True:
            pump_once(raw_sock, usock)


def main():
    if len(sys.argv) < 4:
        return 1
    station_id, ifname, unix_sock_path = sys.argv[1], sys.argv[2], sys.argv[3]
    import fcntl
    lock_file = open(f'/tmp/vwifi_agent_{station_id}.lock', 'w')
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0
    raw_sock = socket.socket(
        socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)
    )
    raw_sock.bind((ifname, 0))
    raw_sock.setblocking(False)
    while True:
        try:
            _run_bridge_session(station_id, unix_sock_path, raw_sock)
        except Exception as exc:
            sys.stderr.write(
                f'vwifi_l2_agent[{station_id}] session error: {exc}\\n'
            )
            sys.stderr.flush()
            time.sleep(0.2)


if __name__ == '__main__':
    sys.exit(main())
"""

class DockerVirtualWiFiManager:
  """Manages container wlan0 interfaces, L2 switch sockets, and D-Bus."""

  def __init__(
      self,
      server: VirtualWiFiServer,
      runtime_dir: Optional[str] = None,
      *,
      enable_virtual_dhcp: bool = True,
      enable_virtual_ra: bool = True,
  ):
    self.enable_virtual_dhcp = bool(enable_virtual_dhcp)
    self.enable_virtual_ra = bool(enable_virtual_ra)
    self._owns_runtime_dir = False
    if not runtime_dir:
      env_dir = os.environ.get('CIRQUE_VIRTUAL_WIFI_RUNTIME_DIR', '').strip()
      if env_dir:
        runtime_dir = env_dir
      else:
        runtime_dir = tempfile.mkdtemp(prefix='cirque_virtual_wifi_')
        self._owns_runtime_dir = True
    self.server = server
    self.runtime_dir = runtime_dir
    self._control_proxy: Optional[UnixToTcpProxy] = None
    self._data_proxy: Optional[UnixToTcpProxy] = None
    try:
      self.host = server.host
      self.control_port = server.control_port
      self.mgmt_port = server.mgmt_port
      self.data_port = server.data_port
      self.containers_dir = os.path.join(runtime_dir, 'containers')
      self.bin_dir = os.path.join(runtime_dir, 'bin')
      self.control_sock_path = os.path.join(runtime_dir, 'control.sock')
      self.data_sock_path = os.path.join(runtime_dir, 'data.sock')
      self.wpa_conf_path = os.path.join(
          runtime_dir, 'fi.w1.wpa_supplicant1.conf'
      )
      self.l2_agent_path = os.path.join(self.bin_dir, 'vwifi_l2_agent.py')
      self.iwlist_path = os.path.join(self.bin_dir, 'iwlist')
      self.wpa_cli_path = os.path.join(self.bin_dir, 'wpa_cli')
      self.dhcp_server = VirtualDhcpServer(
          server_host=self.host,
          data_port=self.data_port,
          server=self.server,
          server_ip='10.0.1.1',
          server_mac='02:00:00:00:01:01',
          start_ip=20,
      )
      self.ra_server = VirtualRaServer(
          server_host=self.host,
          data_port=self.data_port,
          server=self.server,
          ap_mac='02:00:00:00:01:01',
          prefix='fd11:22::',
          prefix_len=64,
      )
      self._lock = threading.RLock()
      self._primary_ap_id: Optional[str] = None
      self._dhcp_servers: Dict[str, VirtualDhcpServer] = {}
      self._ra_servers: Dict[str, VirtualRaServer] = {}
      self._station_nodes: Dict[str, object] = {}
      self._station_ips: Dict[str, Tuple[str, str]] = {}
      self._station_indices: Dict[str, int] = {}
      self._station_is_ap: Dict[str, bool] = {}
      self._station_accept_ra: Dict[str, bool] = {}
      self._station_last_l3: Dict[str, Tuple[str, str]] = {}
      self._pending_l3_flush: Set[str] = set()
      self._l3_disconnect_gen: Dict[str, int] = {}
      self._ap_leases: Dict[Tuple[str, str], Tuple[str, str]] = {}
      self._deferred_auto_connect: Dict[str, Dict[str, object]] = {}
      self._extra_wpa_dirs: List[str] = []
      self._tmp_wpa_dirs: Dict[str, str] = {}
      self._station_data_proxies: Dict[str, UnixToTcpProxy] = {}
      self._station_control_proxies: Dict[str, UnixToTcpProxy] = {}
      self._tmp_sock_dirs: Dict[str, str] = {}
      self._extra_sock_dirs: List[str] = []
      self._station_state_callbacks: List[
          Callable[[str, str, Dict[str, object]], None]
      ] = []
      if hasattr(self.server, 'add_ap_registered_callback'):
        self.server.add_ap_registered_callback(self._on_ap_registered)
      if hasattr(self.server, 'add_ap_unregistered_callback'):
        self.server.add_ap_unregistered_callback(self._on_ap_unregistered)
      self._control_proxy = UnixToTcpProxy(
          self.control_sock_path,
          self.host,
          self.control_port,
          backlog=32,
          name='vwifi-unix-ctrl',
      )
      self._data_proxy = UnixToTcpProxy(
          self.data_sock_path,
          self.host,
          self.data_port,
          bidirectional=True,
          io_timeout_s=None,
          backlog=32,
          name='vwifi-unix-data',
      )
      self._ensure_support_files()
      self._control_proxy.start()
      self._data_proxy.start()
    except BaseException:
      # Undo only what this call set up; the shared server keeps running.
      if hasattr(self.server, 'remove_ap_registered_callback'):
        self.server.remove_ap_registered_callback(self._on_ap_registered)
      if hasattr(self.server, 'remove_ap_unregistered_callback'):
        self.server.remove_ap_unregistered_callback(self._on_ap_unregistered)
      for proxy in (self._data_proxy, self._control_proxy):
        if proxy is None:
          continue
        try:
          proxy.stop()
        except Exception as exc:  # pylint: disable=broad-except
          logger.debug('Proxy rollback failed: %s', exc)
      if self._owns_runtime_dir:
        shutil.rmtree(self.runtime_dir, ignore_errors=True)
      raise

  def _ensure_support_files(self) -> None:
    os.makedirs(self.runtime_dir, exist_ok=True)
    os.makedirs(self.containers_dir, exist_ok=True)
    os.makedirs(self.bin_dir, exist_ok=True)
    self._generate_wpa_dbus_conf()
    self._write_script(self.l2_agent_path, _L2_AGENT_SCRIPT)
    self._generate_iwlist_shim()
    self._generate_wpa_cli_shim()

  def _write_script(self, path: str, content: str) -> None:
    write_executable_script(path, content, mode=0o755)

  def _generate_wpa_dbus_conf(self) -> str:
    with open(self.wpa_conf_path, 'w', encoding='utf-8') as conf_file:
      conf_file.write(_WPA_DBUS_CONF_XML)
    os.chmod(self.wpa_conf_path, 0o644)
    return self.wpa_conf_path

  def _generate_iwlist_shim(self) -> None:
    sock_paths_literal = json.dumps(
        ['/dev/virtual_wifi/control.sock', self.control_sock_path]
    )
    host_literal = json.dumps(str(self.host))
    port_literal = int(self.control_port)
    iwlist_script = (
        '#!/usr/bin/env python3\n'
        'import json, os, socket, sys\n'
        f'SOCK_PATHS = {sock_paths_literal}\n'
        f'HOST, PORT = {host_literal}, {port_literal}\n'
        'def query_aps():\n'
        '    req = (json.dumps({"cmd": "list_aps"}) + "\\n").encode("utf-8")\n'
        '    for p in SOCK_PATHS:\n'
        '        if os.path.exists(p):\n'
        '            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as'
        ' s:\n'
        '                s.settimeout(3.0)\n'
        '                s.connect(p)\n'
        '                s.sendall(req)\n'
        '                return'
        ' json.loads(s.makefile("r").readline()).get("aps", [])\n'
        '    with socket.create_connection((HOST, PORT), timeout=3.0) as s:\n'
        '        s.sendall(req)\n'
        '        return json.loads(s.makefile("r").readline()).get("aps", [])\n'
        'def main():\n'
        '    aps = query_aps()\n'
        '    target_essid = None\n'
        '    if len(sys.argv) >= 3 and sys.argv[1] == "wlan0" and sys.argv[2] =='
        ' "essid":\n'
        '        target_essid = sys.argv[3] if len(sys.argv) > 3 else ""\n'
        '        aps = [ap for ap in aps if ap.get("ssid") == target_essid]\n'
        '    if not aps:\n'
        '        print("wlan0     No scan results")\n'
        '        return 0\n'
        '    print("wlan0     Scan completed :")\n'
        '    for idx, ap in enumerate(aps, 1):\n'
        '        sig = int(ap.get("signal", -40))\n'
        '        quality = max(0, min(70, int((sig + 100) * 70 / 50)))\n'
        '        print(f"          Cell {idx:02d} - Address:'
        " {ap.get('bssid')}\")\n"
        "        print(f\"                    Channel:{ap.get('channel',"
        ' 6)}")\n'
        '        print(f"                    Quality={quality}/70  Signal'
        ' level={sig} dBm")\n'
        '        print("                    Encryption key:on")\n'
        '        print(f\'                    ESSID:"{ap.get("ssid")}"\')\n'
        '    return 0\n'
        'if __name__ == "__main__":\n'
        '    sys.exit(main())\n'
    )
    self._write_script(self.iwlist_path, iwlist_script)

  def _generate_wpa_cli_shim(self) -> None:
    wpa_cli_script = (
        '#!/usr/bin/env python3\n'
        'import os, socket, sys\n'
        'def parse_args(argv):\n'
        '    ifname = "wlan0"\n'
        '    ctrl_dir = None\n'
        '    client_dir = None\n'
        '    cmd_args = []\n'
        '    i = 0\n'
        '    while i < len(argv):\n'
        '        arg = argv[i]\n'
        '        if arg in ("-i", "-p", "-s") and i + 1 < len(argv):\n'
        '            val = argv[i + 1]\n'
        '            i += 2\n'
        '        elif len(arg) > 2 and arg[:2] in ("-i", "-p", "-s"):\n'
        '            val = arg[2:]\n'
        '            arg = arg[:2]\n'
        '            i += 1\n'
        '        elif arg.startswith("-"):\n'
        '            i += 1\n'
        '            continue\n'
        '        else:\n'
        '            cmd_args = argv[i:]\n'
        '            break\n'
        '        if arg == "-i":\n'
        '            ifname = val\n'
        '        elif arg == "-p":\n'
        '            ctrl_dir = val\n'
        '        elif arg == "-s":\n'
        '            client_dir = val\n'
        '    return ifname, ctrl_dir, client_dir, cmd_args\n'
        'def main():\n'
        '    ifname, ctrl_dir, client_dir, cmd_args = (\n'
        '        parse_args(sys.argv[1:])\n'
        '    )\n'
        '    if not cmd_args:\n'
        '        sys.stderr.write("No command specified\\n")\n'
        '        return 1\n'
        '    if ctrl_dir is None:\n'
        '        cands = ("/run/wpa_supplicant", "/var/run/wpa_supplicant")\n'
        '        for cand in cands:\n'
        '            if os.path.exists(os.path.join(cand, ifname)):\n'
        '                ctrl_dir = cand\n'
        '                break\n'
        '        if ctrl_dir is None:\n'
        '            ctrl_dir = "/run/wpa_supplicant"\n'
        '    sock_path = os.path.join(ctrl_dir, ifname)\n'
        '    if not os.path.exists(sock_path):\n'
        '        sys.stderr.write(f"Could not connect to {sock_path}\\n")\n'
        '        return 1\n'
        '    bind_dir = client_dir or ctrl_dir\n'
        '    reply_path = os.path.join(\n'
        '        bind_dir, f"wc_{os.getpid()}"\n'
        '    )\n'
        '    cmd = " ".join([cmd_args[0].upper()] + cmd_args[1:])\n'
        '    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n'
        '    sock.settimeout(5.0)\n'
        '    try:\n'
        '        if os.path.lexists(reply_path):\n'
        '            os.unlink(reply_path)\n'
        '        sock.bind(reply_path)\n'
        '        os.chmod(reply_path, 0o666)\n'
        '        sock.sendto(cmd.encode("utf-8"), sock_path)\n'
        '        raw_reply = sock.recvfrom(4096)[0]\n'
        '        reply = raw_reply.decode("utf-8", errors="replace")\n'
        '    except OSError as exc:\n'
        '        sys.stderr.write(f"wpa_cli error: {exc}\\n")\n'
        '        return 1\n'
        '    finally:\n'
        '        sock.close()\n'
        '        if os.path.lexists(reply_path):\n'
        '            try:\n'
        '                os.unlink(reply_path)\n'
        '            except OSError:\n'
        '                pass\n'
        '    sys.stdout.write(reply)\n'
        '    if reply.strip() in ("FAIL", "UNKNOWN COMMAND"):\n'
        '        return 1\n'
        '    return 0\n'
        'if __name__ == "__main__":\n'
        '    sys.exit(main())\n'
    )
    self._write_script(self.wpa_cli_path, wpa_cli_script)

  def get_container_dbus_dir(self, station_id: str) -> str:
    """Returns a dedicated /run/dbus host directory for a Wi-Fi container."""
    return prepare_container_dbus_dir(
        os.path.join(self.containers_dir, station_id, 'dbus')
    )

  def get_container_wpa_ctrl_dir(self, station_id: str) -> str:
    """Returns a dedicated /run/wpa_supplicant host directory for a station."""
    candidate = os.path.join(self.containers_dir, station_id, 'wpa_supplicant')
    if len(os.path.join(candidate, 'wc_99999999').encode('utf-8')) >= 107:
      sid_hash = hashlib.sha1(station_id.encode('utf-8')).hexdigest()[:8]
      candidate = os.path.join(self.runtime_dir, 'w', sid_hash)
    if len(os.path.join(candidate, 'wc_99999999').encode('utf-8')) >= 107:
      candidate = self._private_tmp_wpa_dir(station_id)
    return prepare_container_wpa_dir(candidate)

  def _private_tmp_wpa_dir(self, station_id: str) -> str:
    """Returns a short, unpredictable /tmp ctrl dir owned by this process.

    A name derived from public inputs could be created first by another local
    user, who would then own the station's ctrl dir. mkdtemp() picks a random
    name and creates it atomically; the result is reused for the station and
    removed by stop_all().
    """
    with self._lock:
      cached = self._tmp_wpa_dirs.get(station_id)
      if cached is not None:
        try:
          st = os.lstat(cached)
          if stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid():
            return cached
        except OSError:
          pass
      tmp_dir = tempfile.mkdtemp(prefix='cw_', dir='/tmp')
      self._tmp_wpa_dirs[station_id] = tmp_dir
      self._extra_wpa_dirs.append(tmp_dir)
      return tmp_dir

  def _container_socket_dir(self, station_id: str) -> str:
    """Returns a short per-container directory for AF_UNIX proxy sockets."""
    candidate = os.path.join(self.containers_dir, station_id)
    if len(os.path.join(candidate, 'control.sock').encode('utf-8')) >= 107:
      sid_hash = hashlib.sha1(station_id.encode('utf-8')).hexdigest()[:8]
      candidate = os.path.join(self.runtime_dir, 's', sid_hash)
    if len(os.path.join(candidate, 'control.sock').encode('utf-8')) >= 107:
      with self._lock:
        cached = self._tmp_sock_dirs.get(station_id)
        if cached is not None and os.path.isdir(cached):
          candidate = cached
        else:
          candidate = tempfile.mkdtemp(prefix='cws_', dir='/tmp')
          self._tmp_sock_dirs[station_id] = candidate
          self._extra_sock_dirs.append(candidate)
    os.makedirs(candidate, exist_ok=True)
    return candidate

  def _ensure_station_proxies(self, station_id: str) -> Tuple[str, str]:
    """Starts per-station bound data.sock and allowlisted control.sock."""
    with self._lock:
      existing_data = self._station_data_proxies.get(station_id)
      existing_ctrl = self._station_control_proxies.get(station_id)
      if existing_data is not None and existing_ctrl is not None:
        return existing_data.sock_path, existing_ctrl.sock_path
      sock_dir = self._container_socket_dir(station_id)
      data_sock = os.path.join(sock_dir, 'data.sock')
      ctrl_sock = os.path.join(sock_dir, 'control.sock')
      data_proxy = UnixToTcpProxy(
          data_sock,
          self.host,
          self.data_port,
          bidirectional=True,
          io_timeout_s=None,
          backlog=16,
          name=f'vwifi-data-{station_id}',
          bound_handshake_id=station_id,
      )
      ctrl_proxy = UnixToTcpProxy(
          ctrl_sock,
          self.host,
          self.control_port,
          backlog=16,
          name=f'vwifi-ctrl-{station_id}',
          allowed_rpc_cmds=frozenset({'list_aps'}),
      )
      data_proxy.start()
      try:
        ctrl_proxy.start()
      except BaseException:
        data_proxy.stop()
        raise
      self._station_data_proxies[station_id] = data_proxy
      self._station_control_proxies[station_id] = ctrl_proxy
      return data_sock, ctrl_sock

  def get_container_mounts(self, station_id: str) -> List[str]:
    """Returns per-container bind mounts for data.sock and control.sock."""
    data_sock, ctrl_sock = self._ensure_station_proxies(station_id)
    return [
        f'{data_sock}:/dev/virtual_wifi/data.sock',
        f'{ctrl_sock}:/dev/virtual_wifi/control.sock',
    ]

  def add_station_state_callback(
      self, callback: Callable[[str, str, Dict[str, object]], None]
  ) -> None:
    """Registers a callback invoked on out-of-band station state changes."""
    with self._lock:
      if callback not in self._station_state_callbacks:
        self._station_state_callbacks.append(callback)

  def remove_station_state_callback(
      self, callback: Callable[[str, str, Dict[str, object]], None]
  ) -> None:
    """Unregisters a station state change callback."""
    with self._lock:
      if callback in self._station_state_callbacks:
        self._station_state_callbacks.remove(callback)

  def _notify_station_state(
      self,
      station_id: str,
      new_state: str,
      ap_info: Optional[Dict[str, object]] = None,
  ) -> None:
    with self._lock:
      callbacks = list(self._station_state_callbacks)
    payload = dict(ap_info or {})
    for cb in callbacks:
      try:
        cb(station_id, new_state, payload)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning('Station state callback failed: %s', exc)

  def _ensure_ap_services(
      self,
      ap_state: object,
      *,
      start_if_running: bool = True,
      start_ra: bool = True,
      wait_ready: bool = False,
  ) -> Optional[Tuple[VirtualDhcpServer, VirtualRaServer]]:
    """Ensures per-AP VirtualDhcpServer and VirtualRaServer exist and run."""
    ap_id = getattr(ap_state, 'ap_id', None)
    if not isinstance(ap_id, str) or not ap_id:
      return None
    v4_sub = getattr(ap_state, 'ipv4_subnet', '10.0.1.0/24')
    v4_gw = getattr(ap_state, 'ipv4_gateway', None) or getattr(
        ap_state, 'ipv4_addr', '10.0.1.1'
    )
    v6_pfx = getattr(ap_state, 'ipv6_prefix', 'fd11:22::/64')
    bssid = getattr(ap_state, 'bssid', '02:00:00:00:01:01')
    if not all(isinstance(x, str) for x in (v4_sub, v4_gw, v6_pfx, bssid)):
      return None

    with self._lock:
      if self._primary_ap_id is None:
        self._primary_ap_id = ap_id
        dhcp = self.dhcp_server
        ra = self.ra_server
        self._dhcp_servers[ap_id] = dhcp
        self._ra_servers[ap_id] = ra
      elif ap_id in self._dhcp_servers:
        dhcp = self._dhcp_servers[ap_id]
        ra = self._ra_servers[ap_id]
      else:
        dhcp = VirtualDhcpServer(
            server_host=self.host,
            data_port=self.data_port,
            server=self.server,
            server_ip=v4_gw,
            server_mac=bssid,
            start_ip=20,
            ap_id=ap_id,
            station_id=f'dhcp_server:{ap_id}',
            subnet=v4_sub,
        )
        ra = VirtualRaServer(
            server_host=self.host,
            data_port=self.data_port,
            server=self.server,
            ap_mac=bssid,
            prefix=v6_pfx,
            ap_id=ap_id,
            station_id=f'ra_server:{ap_id}',
        )
        self._dhcp_servers[ap_id] = dhcp
        self._ra_servers[ap_id] = ra

    dhcp.configure(
        ap_id=ap_id, subnet=v4_sub, server_ip=v4_gw, server_mac=bssid
    )
    ra.configure(ap_id=ap_id, ap_mac=bssid, prefix=v6_pfx)
    if start_if_running and getattr(self.server, '_running', False):
      self._start_ap_services(dhcp, ra, start_ra=start_ra)
      if wait_ready:
        if self.enable_virtual_dhcp:
          dhcp.wait_ready(timeout=2.0)
        if start_ra and self.enable_virtual_ra:
          ra.wait_ready(timeout=2.0)
    return dhcp, ra

  def _start_ap_services(
      self,
      dhcp: VirtualDhcpServer,
      ra: VirtualRaServer,
      *,
      start_ra: bool = True,
  ) -> None:
    """Starts an AP's DHCP and RA servers; stops DHCP again if RA fails."""
    dhcp_was_running = getattr(dhcp, '_running', False)
    if self.enable_virtual_dhcp:
      dhcp.start()
    if not start_ra or not self.enable_virtual_ra:
      return
    try:
      ra.start()
    except BaseException:
      if self.enable_virtual_dhcp and not dhcp_was_running:
        try:
          dhcp.stop()
        except Exception as exc:  # pylint: disable=broad-except
          logger.debug('DHCP rollback failed: %s', exc)
      raise

  def _on_ap_unregistered(self, ap_id: str) -> None:
    """Stops per-AP DHCP and RA servers when an AP is unregistered."""
    with self._lock:
      dhcp = self._dhcp_servers.pop(ap_id, None)
      ra = self._ra_servers.pop(ap_id, None)
      if self._primary_ap_id == ap_id:
        self._primary_ap_id = None
      stale_leases = [k for k in self._ap_leases if k[0] == ap_id]
      for k in stale_leases:
        self._ap_leases.pop(k, None)
    if dhcp is not None:
      dhcp.stop()
    if ra is not None:
      ra.stop()

  def bind_ap_station(self, station_id: str, ap_state: object) -> None:
    """Binds an AP container station to its VirtualWiFiApState and services."""
    ap_id = getattr(ap_state, 'ap_id', '')
    v4_gw = getattr(ap_state, 'ipv4_gateway', None) or getattr(
        ap_state, 'ipv4_addr', '10.0.1.1'
    )
    v6_gw = getattr(ap_state, 'ipv6_gateway', None) or getattr(
        ap_state, 'ipv6_addr', 'fd11:22::1'
    )
    bssid = getattr(ap_state, 'bssid', '02:00:00:00:01:01')
    with self._lock:
      self._station_ips[station_id] = (v4_gw, v6_gw)
      self._station_is_ap[station_id] = True
    self.server.register_station(
        station_id=station_id,
        ifname='wlan0',
        mac_addr=bssid,
        ipv4_addr=v4_gw,
        ipv6_addr=v6_gw,
        is_ap_bridge=True,
        ap_id=ap_id or None,
    )
    services = self._ensure_ap_services(
        ap_state, start_if_running=False, wait_ready=False
    )
    if services is not None:
      dhcp, ra = services
      self._start_ap_services(dhcp, ra)

  def register_station(
      self,
      station_id: str,
      idx: int,
      is_ap: bool = False,
      mac_addr: str = '',
  ) -> Tuple[str, str, str]:
    """Allocates MAC, IPv4, and IPv6 addresses for a virtual Wi-Fi interface."""
    with self._lock:
      # Snapshot so a failed registration restores, never drops, prior state.
      prev_state = [
          (table, table.get(station_id, _UNSET))
          for table in (
              self._station_indices,
              self._station_ips,
              self._station_is_ap,
          )
      ]
      self._station_indices[station_id] = idx
      if is_ap:
        mac = mac_addr or f'02:00:00:00:01:{idx + 1:02x}'
        ipv4 = '10.0.1.1'
        ipv6 = 'fd11:22::1'
      else:
        host_num = 10 + idx
        mac = mac_addr or f'02:00:00:00:02:{host_num:02x}'
        ipv4 = f'10.0.1.{host_num}'
        ipv6 = ''
      self._station_ips[station_id] = (ipv4, ipv6)
      self._station_is_ap[station_id] = is_ap
    dhcp_was_running = getattr(self.dhcp_server, '_running', False)
    ra_was_running = getattr(self.ra_server, '_running', False)
    prev_lease = (
        None
        if (is_ap or not self.enable_virtual_dhcp)
        else self.dhcp_server.get_lease(mac)
    )
    try:
      if is_ap:
        if self.enable_virtual_dhcp:
          self.dhcp_server.start()
        if self.enable_virtual_ra:
          self.ra_server.start()
      elif self.enable_virtual_dhcp:
        self.dhcp_server.reserve_lease(mac, ipv4)
      self.server.register_station(
          station_id=station_id,
          ifname='wlan0',
          mac_addr=mac,
          ipv4_addr=ipv4,
          ipv6_addr=ipv6,
          is_ap_bridge=is_ap,
      )
    except BaseException:
      if is_ap:
        # Stop only the shared services this call started.
        for svc, was_running, enabled in (
            (self.ra_server, ra_was_running, self.enable_virtual_ra),
            (self.dhcp_server, dhcp_was_running, self.enable_virtual_dhcp),
        ):
          if not enabled or was_running:
            continue
          try:
            svc.stop()
          except Exception as exc:  # pylint: disable=broad-except
            logger.debug('Service rollback failed: %s', exc)
      self._rollback_register_station(
          station_id, prev_state, mac=mac, prev_lease=prev_lease, is_ap=is_ap
      )
      raise
    return mac, ipv4, ipv6

  def _rollback_register_station(
      self,
      station_id: str,
      prev_state: List[Tuple[Dict[str, Any], Any]],
      *,
      mac: str,
      prev_lease: Optional[str],
      is_ap: bool,
  ) -> None:
    """Restores station tables and, for a client, the lease of `mac`."""
    if not is_ap and self.enable_virtual_dhcp:
      try:
        if prev_lease is None:
          self.dhcp_server.release_lease(mac)
        else:
          self.dhcp_server.reserve_lease(mac, prev_lease)
      except Exception as exc:  # pylint: disable=broad-except
        logger.debug('Lease rollback failed: %s', exc)
    with self._lock:
      for table, value in prev_state:
        if value is _UNSET:
          table.pop(station_id, None)
        else:
          table[station_id] = value

  @staticmethod
  def parse_accept_ra_sysctls(sysctls: Optional[object]) -> Optional[bool]:
    """Parses IPv6 accept_ra policy from a node sysctls mapping."""
    if not isinstance(sysctls, dict):
      return None
    for key in (
        'net.ipv6.conf.wlan0.accept_ra',
        'net.ipv6.conf.all.accept_ra',
        'net.ipv6.conf.default.accept_ra',
    ):
      if key in sysctls:
        return str(sysctls[key]).strip().lower() not in ('0', 'false')
    return None

  @staticmethod
  def _node_accept_ra(docker_node: Optional[object]) -> Optional[bool]:
    """Infers IPv6 RA policy from explicit node sysctls or WiFiCapability."""
    if docker_node is None:
      return None
    parsed = DockerVirtualWiFiManager.parse_accept_ra_sysctls(
        getattr(docker_node, 'sysctls', None)
    )
    if parsed is not None:
      return parsed
    caps = getattr(docker_node, 'capabilities', None)
    if isinstance(caps, (list, tuple)):
      for cap in caps:
        if getattr(cap, 'name', '') == 'WiFi' and isinstance(
            getattr(cap, 'accept_ra', None), bool
        ):
          return cap.accept_ra
    return None

  def _resolve_station_accept_ra(
      self,
      station_id: str,
      docker_node: Optional[object],
      accept_ra: Optional[bool] = None,
      *,
      record: bool = False,
  ) -> bool:
    """Resolves whether IPv6 RA / ULA assignment is enabled for a station."""
    with self._lock:
      if accept_ra is not None:
        resolved = bool(accept_ra)
      elif station_id in self._station_accept_ra:
        resolved = self._station_accept_ra[station_id]
      else:
        inferred = self._node_accept_ra(docker_node)
        resolved = True if inferred is None else inferred
      if record:
        self._station_accept_ra[station_id] = resolved
      return resolved

  def setup_container_interface(
      self,
      station_id: str,
      docker_node: object,
      mac_addr: str,
      ipv4_addr: str = '',
      ipv6_addr: str = '',
      auto_connect: bool = False,
      accept_ra: Optional[bool] = None,
  ) -> None:
    """Creates wlan0<->vwifi_phy veth inside container and starts L2 relay."""
    station_accept_ra = self._resolve_station_accept_ra(
        station_id, docker_node, accept_ra, record=True
    )
    with self._lock:
      self._station_nodes[station_id] = docker_node
      aps_snapshot = (
          self.server.list_aps() if hasattr(self.server, 'list_aps') else []
      )
      is_ap = (
          self._station_is_ap.get(station_id, False)
          or getattr(docker_node, 'type', '') == 'wifi_ap'
          or ipv4_addr == '10.0.1.1'
          or any(
              getattr(ap, 'ipv4_addr', '') == ipv4_addr and bool(ipv4_addr)
              for ap in aps_snapshot
          )
      )
      if station_id not in self._station_ips:
        self._station_ips[station_id] = (
            ipv4_addr or '10.0.1.5',
            ipv6_addr or '',
        )
      elif ipv4_addr or ipv6_addr:
        old_v4, old_v6 = self._station_ips[station_id]
        self._station_ips[station_id] = (
            ipv4_addr or old_v4,
            ipv6_addr or old_v6,
        )
      reg_v4, reg_v6 = self._station_ips[station_id]
    existing_st = (
        self.server.get_station(station_id)
        if hasattr(self.server, 'get_station')
        else None
    )
    bound_ap_id = (
        existing_st.associated_ap_id
        if (
            existing_st is not None
            and isinstance(existing_st.associated_ap_id, str)
        )
        else ''
    )
    if hasattr(self.server, 'register_station'):
      self.server.register_station(
          station_id=station_id,
          ifname='wlan0',
          mac_addr=mac_addr,
          ipv4_addr=reg_v4,
          ipv6_addr=reg_v6,
          is_ap_bridge=is_ap,
          ap_id=bound_ap_id or None,
      )
    if is_ap and bound_ap_id:
      ap_obj = next(
          (
              a
              for a in aps_snapshot
              if getattr(a, 'ap_id', '') == bound_ap_id
          ),
          None,
      )
      if ap_obj is not None:
        self._ensure_ap_services(
            ap_obj, start_if_running=True, start_ra=True, wait_ready=False
        )
    container = getattr(docker_node, 'container', None)
    if container is None:
      return

    if self._is_tap_node(docker_node):
      raw_tap = getattr(docker_node, 'tap_interface', None)
      tap_dev = _validate_interface_name(
          raw_tap if isinstance(raw_tap, str) and raw_tap else 'cirque_tap0'
      )
      # Keep IPv6 enabled with its fe80 link-local address: QEMU resolves its
      # ::1 chardevs with AI_ADDRCONFIG, and Docker disables IPv6 on eth0 of
      # IPv4-only networks. Silence autoconf/RA to keep the kernel quiet on TAP.
      tap_script = (
          'ip link set dev "$1" up 2>/dev/null || '
          '(ip tuntap add dev "$1" mode tap && '
          'ip link set dev "$1" up);'
          ' ip link set dev "$1" promisc on 2>/dev/null || true;'
          ' sysctl -w "net.ipv6.conf.$1.accept_ra=0"'
          ' "net.ipv6.conf.$1.autoconf=0"'
          ' "net.ipv6.conf.$1.router_solicitations=0"'
          ' >/dev/null 2>&1 || true;'
          ' ethtool -K "$1" tx off rx off >/dev/null 2>&1 || true;'
          ' pkill -9 -f "[v]wifi_l2_agent.py" || true'
      )
      container.exec_run(['sh', '-c', tap_script, '_', tap_dev])
      time.sleep(0.2)
      container.exec_run(
          [
              'python3',
              '/dev/virtual_wifi/bin/vwifi_l2_agent.py',
              str(station_id),
              tap_dev,
              '/dev/virtual_wifi/data.sock',
          ],
          detach=True,
      )
      if auto_connect:
        self._handle_auto_connect(
            station_id=station_id,
            docker_node=docker_node,
            container=None,
        )
      return

    validated_mac = _validate_mac_addr(mac_addr)
    peer_mac = '02:00:00:00:fe:' + validated_mac.split(':')[-1]
    sh_args = [validated_mac, peer_mac]
    cmds = [
        'chmod 0666 /run/dbus/system_bus_socket 2>/dev/null || true',
        (
            'mkdir -p /etc/wpa_supplicant && touch'
            ' /etc/wpa_supplicant/wpa_supplicant.conf'
        ),
        'ip link del wlan0 2>/dev/null || true',
        'ip link add wlan0 type veth peer name vwifi_phy',
        'ip link set dev wlan0 address "$1"',
        'ip link set dev vwifi_phy address "$2"',
        'ip link set dev wlan0 multicast on',
        'ip link set dev vwifi_phy promisc on up',
        'ip link set dev wlan0 up',
        'sysctl -w net.ipv6.conf.wlan0.disable_ipv6=0 >/dev/null 2>&1 || true',
        'sysctl -w net.ipv6.conf.all.disable_ipv6=0 >/dev/null 2>&1 || true',
        (
            'sysctl -w net.ipv6.conf.vwifi_phy.disable_ipv6=1 '
            '>/dev/null 2>&1 || true'
        ),
        'ip addr flush dev vwifi_phy 2>/dev/null || true',
        'sysctl -w net.ipv6.conf.wlan0.forwarding=0 >/dev/null 2>&1 || true',
    ]
    if station_accept_ra:
      cmds.extend([
          'sysctl -w net.ipv6.conf.wlan0.accept_ra=2 >/dev/null 2>&1 || true',
          'sysctl -w net.ipv6.conf.wlan0.autoconf=1 >/dev/null 2>&1 || true',
          'sysctl -w net.ipv6.conf.all.accept_ra=2 >/dev/null 2>&1 || true',
      ])
    else:
      cmds.extend([
          'sysctl -w net.ipv6.conf.wlan0.accept_ra=0 >/dev/null 2>&1 || true',
          'sysctl -w net.ipv6.conf.wlan0.autoconf=0 >/dev/null 2>&1 || true',
          (
              'sysctl -w net.ipv6.conf.wlan0.router_solicitations=0 '
              '>/dev/null 2>&1 || true'
          ),
          'sysctl -w net.ipv6.conf.all.accept_ra=0 >/dev/null 2>&1 || true',
      ])
    cmds.extend([
        'ethtool -K wlan0 tx off rx off >/dev/null 2>&1 || true',
        'ethtool -K vwifi_phy tx off rx off >/dev/null 2>&1 || true',
    ])
    with self._lock:
      is_ap = (
          self._station_is_ap.get(station_id, False)
          or getattr(docker_node, 'type', '') == 'wifi_ap'
          or ipv4_addr == '10.0.1.1'
          or any(
              getattr(ap, 'ipv4_addr', '') == reg_v4 and bool(reg_v4)
              for ap in aps_snapshot
          )
      )
    if is_ap:
      matching_ap = next(
          (
              ap
              for ap in aps_snapshot
              if (bound_ap_id and ap.ap_id == bound_ap_id)
              or (reg_v4 and ap.ipv4_addr == reg_v4)
          ),
          None,
      )
      v4_plen = (
          ipaddress.IPv4Network(matching_ap.ipv4_subnet, strict=False).prefixlen
          if matching_ap is not None
          else 24
      )
      v6_plen = (
          ipaddress.IPv6Network(matching_ap.ipv6_prefix, strict=False).prefixlen
          if matching_ap is not None
          else 64
      )
      if reg_v4:
        validated_v4 = _validate_ipv4_addr(reg_v4)
        sh_args.append(f'{validated_v4}/{v4_plen}')
        cmds.append(f'ip addr replace "${len(sh_args)}" dev wlan0')
      if reg_v6:
        validated_v6 = _validate_ipv6_addr(reg_v6)
        sh_args.append(f'{validated_v6}/{v6_plen}')
        cmds.append(f'ip -6 addr replace "${len(sh_args)}" dev wlan0 nodad')
    else:
      with self._lock:
        self._station_last_l3.pop(station_id, None)
        self._pending_l3_flush.discard(station_id)
        self._l3_disconnect_gen.pop(station_id, None)
      cmds.append(
          'if [ ! -L /var/run ]; then '
          'rm -rf /var/run/wpa_supplicant 2>/dev/null || true; '
          'ln -sfn /run/wpa_supplicant /var/run/wpa_supplicant; fi'
      )
      cmds.append(
          'which dhcpcd >/dev/null 2>&1 && '
          'dhcpcd -b -4 --noipv4ll --nohook resolv.conf wlan0 || true'
      )
    container.exec_run(['sh', '-c', ' && '.join(cmds), '_'] + sh_args)
    container.exec_run(
        [
            'python3',
            '/dev/virtual_wifi/bin/vwifi_l2_agent.py',
            str(station_id),
            'vwifi_phy',
            '/dev/virtual_wifi/data.sock',
        ],
        detach=True,
    )
    if auto_connect and not is_ap:
      self._handle_auto_connect(
          station_id=station_id,
          docker_node=docker_node,
          container=container,
      )

  def _handle_auto_connect(
      self,
      station_id: str,
      docker_node: object,
      container: Optional[object] = None,
  ) -> None:
    """Connects station to target AP, or defers until an AP registers.

    # SIMULATION-DISCLOSURE: auto_connect retrieves the station's configured
    # SSID/PSK from the node configuration when present. If the target AP is not
    # yet registered, auto_connect defers association and registers a listener
    # that fires as soon as the matching AP is registered on VirtualWiFiServer.
    """
    node_ssid = getattr(docker_node, 'wifi_ssid', None) or getattr(
        docker_node, 'ssid', None
    )
    node_psk = getattr(docker_node, 'wifi_psk', None) or getattr(
        docker_node, 'psk', None
    )
    with self._lock:
      aps = self.server.list_aps()
      matching_ap = None
      if node_ssid:
        matching_ap = next((ap for ap in aps if ap.ssid == node_ssid), None)
      elif aps:
        matching_ap = aps[0]
      if matching_ap is not None:
        target_ssid = matching_ap.ssid
        target_psk = node_psk if node_psk is not None else matching_ap.psk
      else:
        logger.info(
            'auto-connect deferred for station %s (ssid: %s)',
            station_id,
            node_ssid or '<any>',
        )
        self._deferred_auto_connect[station_id] = {
            'ssid': node_ssid,
            'psk': node_psk,
            'container': container,
        }
        return

    res = self.connect_station_to_ap(station_id, target_ssid, target_psk)
    if res.get('ok') and container is not None:
      try:
        container.exec_run(
            '/usr/sbin/dhcpcd -1 -4 --noipv4ll --nohook resolv.conf wlan0',
            detach=True,
        )
      except Exception as e:
        logger.warning('Failed to run dhcpcd on %s: %s', station_id, e)

  def _on_ap_registered(self, ap_state: object) -> None:
    """Ensures per-AP DHCP/RA objects exist without premature RA beacons."""
    self._ensure_ap_services(
        ap_state, start_if_running=True, start_ra=False, wait_ready=True
    )
    actual_ssid = getattr(ap_state, 'ssid', '')
    ap_psk = getattr(ap_state, 'psk', '')
    to_connect: List[Tuple[str, Dict[str, object]]] = []
    with self._lock:
      for station_id in list(self._deferred_auto_connect):
        entry = self._deferred_auto_connect[station_id]
        req_ssid = entry.get('ssid')
        if req_ssid and req_ssid != actual_ssid:
          continue
        to_connect.append(
            (station_id, self._deferred_auto_connect.pop(station_id))
        )
    # Entries were claimed under the lock so a concurrent callback cannot fire
    # the same station twice. If an attempt raises, the stations that have not
    # been attempted yet are put back so a later AP registration retries them
    # instead of silently dropping them.
    for idx, (station_id, entry) in enumerate(to_connect):
      try:
        self._fire_deferred_auto_connect(
            station_id, entry, actual_ssid, ap_psk
        )
      except BaseException:
        self._restore_deferred_auto_connect(to_connect[idx + 1 :])
        raise

  def _fire_deferred_auto_connect(
      self,
      station_id: str,
      entry: Dict[str, object],
      actual_ssid: str,
      ap_psk: str,
  ) -> None:
    """Connects one previously deferred station to the registered AP."""
    req_psk = entry.get('psk')
    target_psk = req_psk if req_psk is not None else ap_psk
    logger.info(
        'auto-connect fired for station %s (ssid: %s)',
        station_id,
        actual_ssid,
    )
    res = self.connect_station_to_ap(station_id, actual_ssid, target_psk)
    container = entry.get('container')
    if res.get('ok') and container is not None:
      try:
        container.exec_run(
            '/usr/sbin/dhcpcd -1 -4 --noipv4ll --nohook resolv.conf wlan0',
            detach=True,
        )
      except Exception as e:
        logger.warning('Failed to run dhcpcd on %s: %s', station_id, e)

  def _restore_deferred_auto_connect(
      self, entries: List[Tuple[str, Dict[str, object]]]
  ) -> None:
    """Re-defers unattempted stations without clobbering newer entries.

    Stations unregistered while the callback was running are not resurrected.
    """
    restored: List[str] = []
    with self._lock:
      for station_id, entry in entries:
        if station_id not in self._station_indices:
          continue
        self._deferred_auto_connect.setdefault(station_id, entry)
        restored.append(station_id)
    if restored:
      logger.warning(
          'auto-connect aborted; re-deferred %d station(s): %s',
          len(restored),
          ', '.join(restored),
      )

  def register_ap(
      self,
      ssid: str,
      psk: str,
      ap_id: Optional[str] = None,
      *,
      frequency: int = 2437,
      channel: int = 6,
      signal: int = -40,
      bssid: Optional[str] = None,
      ipv4_subnet: Optional[str] = None,
      ipv4_addr: Optional[str] = None,
      ipv4_gateway: Optional[str] = None,
      ipv6_prefix: Optional[str] = None,
      ipv6_addr: Optional[str] = None,
      ipv6_gateway: Optional[str] = None,
  ) -> object:
    """Registers an AP on the underlying VirtualWiFiServer."""
    return self.server.register_ap(
        ssid,
        psk,
        ap_id=ap_id,
        frequency=frequency,
        channel=channel,
        signal=signal,
        bssid=bssid,
        ipv4_subnet=ipv4_subnet,
        ipv4_addr=ipv4_addr,
        ipv4_gateway=ipv4_gateway,
        ipv6_prefix=ipv6_prefix,
        ipv6_addr=ipv6_addr,
        ipv6_gateway=ipv6_gateway,
    )

  @staticmethod
  def _is_tap_node(docker_node: Optional[object]) -> bool:
    if docker_node is None:
      return False
    tap_dev = getattr(docker_node, 'tap_interface', None)
    return (isinstance(tap_dev, str) and bool(tap_dev)) or (
        getattr(docker_node, 'is_tap_station', False) is True
    )

  @staticmethod
  def _flush_station_l3_state(
      container: Optional[object],
      is_tap: bool,
      old_ipv6_prefix: str = '',
  ) -> None:
    """Kills stale dhcpcd, deletes lease files, and flushes L3 routes/addrs."""
    if container is None or is_tap:
      return
    cmds = [
        'dhcpcd -k -4 wlan0 2>/dev/null || true',
        'dhcpcd -k wlan0 2>/dev/null || true',
        'pkill -9 -x dhcpcd 2>/dev/null || true',
        'rm -f /var/lib/dhcpcd/*wlan0* /run/dhcpcd*wlan0* '
        '/var/db/dhcpcd*wlan0* 2>/dev/null || true',
        'ip -4 addr flush dev wlan0 2>/dev/null || true',
        'ip -4 route flush dev wlan0 2>/dev/null || true',
        'ip -6 addr flush dev wlan0 scope global 2>/dev/null || true',
        'ip neigh flush dev wlan0 2>/dev/null || true',
    ]
    sh_args: List[str] = []
    if old_ipv6_prefix:
      validated_prefix = _validate_ipv6_network(old_ipv6_prefix)
      sh_args.append(validated_prefix)
      cmds.append('ip -6 route del "$1" dev wlan0 2>/dev/null || true')
    container.exec_run(['sh', '-c', '; '.join(cmds), '_'] + sh_args)

  def connect_station_to_ap(
      self,
      station_id: str,
      ssid: str,
      psk: str,
      on_state_change: Optional[Callable[[str], None]] = None,
      ap_id: Optional[str] = None,
      notify_listeners: bool = True,
      bssid: Optional[str] = None,
  ) -> Dict[str, object]:
    """Drives genuine WPA2 4-way EAPOL handshake to authenticate station.

    # SIMULATION-DISCLOSURE: The WPA2 supplicant state machine runs in the
    # host-side manager rather than inside the container. EAPOL-Key frames
    # (0x888E) are exchanged over the TCP data socket directly between the
    # host-side supplicant and the VirtualWiFiServer AP authenticator, rather
    # than crossing container wlan0. The container wlan0 interface receives
    # standard L2 data frames once authentication completes.
    """
    with self._lock:
      station_ips = self._station_ips.get(station_id)
    if not station_ips:
      server_st = self.server.get_station(station_id)
      if server_st is None:
        return {
            'ok': False,
            'reason': f'station_{station_id}_not_registered',
            'status_code': 1,
        }
      fetched_ips = (
          server_st.ipv4_addr or '10.0.1.10',
          server_st.ipv6_addr or '',
      )
      with self._lock:
        station_ips = self._station_ips.setdefault(station_id, fetched_ips)
    with self._lock:
      docker_node = self._station_nodes.get(station_id)
      ipv4_addr, ipv6_addr = station_ips
      station_idx = self._station_indices.get(station_id)
      last_ap_id, last_v6_prefix = self._station_last_l3.get(
          station_id, ('', '')
      )
      was_pending_flush = station_id in self._pending_l3_flush
      disconnect_gen = self._l3_disconnect_gen.get(station_id, 0)
    st = self.server.get_station(station_id)
    if st is None:
      st = self.server.register_station(station_id)
    station_mac = st.mac_addr
    cur_ap_id = getattr(st, 'associated_ap_id', '')
    if not isinstance(cur_ap_id, str):
      cur_ap_id = ''
    prev_ap_id = last_ap_id or cur_ap_id
    prev_v6_prefix = last_v6_prefix
    if not prev_v6_prefix and prev_ap_id:
      prev_ap = next(
          (a for a in self.server.list_aps() if a.ap_id == prev_ap_id), None
      )
      if prev_ap is not None:
        prev_v6_prefix = prev_ap.ipv6_prefix

    container = (
        getattr(docker_node, 'container', None) if docker_node else None
    )
    is_tap = self._is_tap_node(docker_node)

    def _clear_pending_l3_on_match() -> None:
      with self._lock:
        if self._l3_disconnect_gen.get(station_id, 0) == disconnect_gen:
          self._pending_l3_flush.discard(station_id)
          self._station_last_l3.pop(station_id, None)

    def _abort_pre_handshake(reason: str) -> Dict[str, object]:
      if was_pending_flush:
        with self._lock:
          self._station_ips[station_id] = ('', '')
        if docker_node is not None:
          docker_node.wifi_ipv4 = ''
          docker_node.wifi_ipv6 = ''
        if container is not None:
          self._flush_station_l3_state(
              container, is_tap=is_tap, old_ipv6_prefix=prev_v6_prefix
          )
        _clear_pending_l3_on_match()
      return {'ok': False, 'reason': reason, 'status_code': 1}

    if container is not None and isinstance(
        getattr(container, 'id', None), str
    ):
      try:
        container.exec_run(
            ['sh', '-c', 'pkill -9 -f "[v]wifi_l2_agent.py" || true']
        )
        time.sleep(0.05)
      except Exception as e:  # pylint: disable=broad-exception-caught
        logger.debug('Cleanup of prior vwifi_l2_agent encountered: %s', e)

    # Step 1: Connect data socket and send greeting for station_id
    try:
      data_sock = socket.create_connection(
          (self.host, self.data_port), timeout=3.0
      )
      data_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
      sid_bytes = station_id.encode('utf-8')
      data_sock.sendall(struct.pack('!H', len(sid_bytes)) + sid_bytes)
      time.sleep(0.02)
    except OSError as e:
      logger.error('Failed to connect to data port for %s: %s', station_id, e)
      return _abort_pre_handshake('data_socket_failed')

    # Step 2: Send CONNECT RPC on control_port (zero PSK leakage)
    try:
      with socket.create_connection(
          (self.host, self.control_port), timeout=3.0
      ) as ctrl_sock:
        req: Dict[str, object] = {
            'cmd': 'CONNECT',
            'station_id': station_id,
            'ssid': ssid,
        }
        if ap_id:
          req['ap_id'] = ap_id
        if bssid:
          req['bssid'] = bssid
        ctrl_sock.sendall((json.dumps(req) + '\n').encode('utf-8'))
        resp_line = ctrl_sock.makefile('r', encoding='utf-8').readline()
        if not resp_line:
          data_sock.close()
          return _abort_pre_handshake('control_socket_eof')
        ctrl_resp = json.loads(resp_line)
    except Exception as e:
      data_sock.close()
      logger.error('Failed to send CONNECT RPC for %s: %s', station_id, e)
      return _abort_pre_handshake('control_rpc_failed')

    if not ctrl_resp.get('ok'):
      data_sock.close()
      return _abort_pre_handshake(
          ctrl_resp.get('reason', 'connect_rejected')
      )

    target_ap = ctrl_resp.get('ap', {})
    ap_bssid = target_ap.get('bssid', '')
    if not ap_bssid:
      data_sock.close()
      return _abort_pre_handshake('missing_ap_bssid')

    # Step 3: Initialize station-side Wpa2SupplicantStateMachine
    supplicant_frames: List[bytes] = []

    def _supplicant_state_cb(new_state: str) -> None:
      if on_state_change and new_state != 'completed':
        on_state_change(new_state)

    supplicant = Wpa2SupplicantStateMachine(
        station_mac=station_mac,
        on_send_frame=supplicant_frames.append,
        on_state_change=_supplicant_state_cb,
    )
    supplicant.start_association(ssid=ssid, passphrase=psk, ap_bssid=ap_bssid)

    ap_mac_bytes = bytes.fromhex(ap_bssid.replace(':', ''))
    sta_mac_bytes = bytes.fromhex(station_mac.replace(':', ''))

    def _recv_next_eapol(
        sock: socket.socket, timeout: float = 2.0
    ) -> Optional[bytes]:
      sock.settimeout(timeout)
      deadline = time.monotonic() + timeout
      while time.monotonic() < deadline:
        hdr = _recv_exact(sock, 2)
        if not hdr:
          return None
        flen = struct.unpack('!H', hdr)[0]
        if flen == 0:
          continue
        frame = _recv_exact(sock, flen)
        if not frame:
          return None
        if len(frame) >= 14 and frame[12:14] == b'\x88\x8e':
          return frame[14:]
      return None

    def _abort_handshake(reason: str) -> Dict[str, object]:
      data_sock.close()
      if prev_ap_id or was_pending_flush:
        with self._lock:
          self._station_ips[station_id] = ('', '')
        if docker_node is not None:
          docker_node.wifi_ipv4 = ''
          docker_node.wifi_ipv6 = ''
        if container is not None:
          self._flush_station_l3_state(
              container, is_tap=is_tap, old_ipv6_prefix=prev_v6_prefix
          )
        _clear_pending_l3_on_match()
      if on_state_change:
        on_state_change('disconnected')
      elif notify_listeners:
        self._notify_station_state(station_id, 'disconnected', {})
      return {'ok': False, 'reason': reason, 'status_code': 15}

    eapol_captured_frames: List[Tuple[float, bytes]] = []
    try:
      # Step 4: Receive Msg1 and send Msg2
      msg1_eapol = _recv_next_eapol(data_sock, timeout=2.0)
      if (
          not msg1_eapol
          or not supplicant.handle_eapol_frame(msg1_eapol)
          or not supplicant_frames
      ):
        return _abort_handshake('msg1_processing_failed')

      eth_msg1 = (
          sta_mac_bytes
          + ap_mac_bytes
          + struct.pack('!H', 0x888E)
          + msg1_eapol
      )
      eapol_captured_frames.append((time.time(), eth_msg1))

      msg2_bytes = supplicant_frames.pop(0)
      eth_msg2 = (
          ap_mac_bytes
          + sta_mac_bytes
          + struct.pack('!H', 0x888E)
          + msg2_bytes
      )
      eapol_captured_frames.append((time.time(), eth_msg2))
      data_sock.sendall(struct.pack('!H', len(eth_msg2)) + eth_msg2)

      # Step 5: Receive Msg3 and send Msg4
      msg3_eapol = _recv_next_eapol(data_sock, timeout=1.5)
      if (
          not msg3_eapol
          or not supplicant.handle_eapol_frame(msg3_eapol)
          or not supplicant_frames
      ):
        return _abort_handshake('auth_failed')

      eth_msg3 = (
          sta_mac_bytes
          + ap_mac_bytes
          + struct.pack('!H', 0x888E)
          + msg3_eapol
      )
      eapol_captured_frames.append((time.time(), eth_msg3))

      msg4_bytes = supplicant_frames.pop(0)
      eth_msg4 = (
          ap_mac_bytes
          + sta_mac_bytes
          + struct.pack('!H', 0x888E)
          + msg4_bytes
      )
      eapol_captured_frames.append((time.time(), eth_msg4))
      data_sock.sendall(struct.pack('!H', len(eth_msg4)) + eth_msg4)

      # Step 6: Verify station-side supplicant reached completed state
      if supplicant.state != 'completed':
        return _abort_handshake('handshake_incomplete')

      # Wait up to 1.0s for AP server thread to process Msg4 from the socket
      # and transition station.state to 'completed'.
      ap_completed = False
      deadline = time.monotonic() + 1.0
      while time.monotonic() < deadline:
        st = self.server.get_station(station_id)
        if st is not None and st.state == 'completed':
          ap_completed = True
          break
        time.sleep(0.01)

      if not ap_completed:
        return _abort_handshake('ap_handshake_incomplete')

      eapol_tap_path = os.environ.get('CIRQUE_EAPOL_TAP_PATH')
      if not eapol_tap_path:
        evidence_dir = os.environ.get('CIRQUE_EVIDENCE_DIR')
        if evidence_dir and os.path.isdir(evidence_dir):
          eapol_tap_path = os.path.join(evidence_dir, 'oracle_b_eapol.pcap')
      if eapol_tap_path:
        try:
          os.makedirs(
              os.path.dirname(os.path.abspath(eapol_tap_path)), exist_ok=True
          )
          _write_pcap_frames(eapol_tap_path, eapol_captured_frames)
        except Exception as pcap_err:
          logger.warning('Failed to write EAPOL TAP pcap: %s', pcap_err)
    finally:
      try:
        data_sock.close()
      except OSError:
        pass

    target_ap_id = str(target_ap.get('ap_id', ''))
    target_v6_prefix = str(target_ap.get('ipv6_prefix', 'fd11:22::/64'))
    if target_ap_id:
      ap_obj = next(
          (a for a in self.server.list_aps() if a.ap_id == target_ap_id), None
      )
      if ap_obj is not None:
        self._ensure_ap_services(
            ap_obj, start_if_running=True, wait_ready=True
        )

    station_accept_ra = self._resolve_station_accept_ra(
        station_id, docker_node
    )
    raw_v6 = (
        target_v6_prefix
        if '/' in target_v6_prefix
        else f'{target_v6_prefix}/64'
    )
    net6 = ipaddress.IPv6Network(raw_v6, strict=False)
    v6_plen = net6.prefixlen
    ula_ipv6 = ''
    if station_accept_ra:
      if ipv6_addr:
        try:
          if ipaddress.IPv6Address(ipv6_addr) in net6:
            ula_ipv6 = ipv6_addr
        except ValueError:
          ula_ipv6 = ''
      if not ula_ipv6:
        ula_ipv6 = eui64_ipv6_address(str(net6), station_mac)

    with self._lock:
      target_dhcp = (
          self._dhcp_servers.get(target_ap_id)
          if target_ap_id
          else self.dhcp_server
      )
      if target_dhcp is None:
        target_dhcp = self.dhcp_server
    reserved_v4 = ''
    if target_dhcp is not None and self.enable_virtual_dhcp:
      existing_v4 = target_dhcp.get_lease(station_mac, ap_id=target_ap_id)
      if existing_v4:
        reserved_v4 = existing_v4
      elif station_idx is not None:
        host_offset = 10 + station_idx
        cand_addr = target_dhcp._network.network_address + host_offset
        if (
            target_dhcp._network.network_address
            < cand_addr
            < target_dhcp._network.broadcast_address
            and str(cand_addr) != target_dhcp.server_ip
        ):
          reserved_v4 = (
              target_dhcp.try_reserve_lease(
                  station_mac, str(cand_addr), ap_id=target_ap_id
              )
              or ''
          )
    resolved_v4 = reserved_v4
    if not resolved_v4 and ipv4_addr:
      if target_dhcp is None:
        resolved_v4 = ipv4_addr
      else:
        try:
          if ipaddress.IPv4Address(ipv4_addr) in target_dhcp._network:
            resolved_v4 = ipv4_addr
        except ValueError:
          resolved_v4 = ''
    with self._lock:
      if target_ap_id:
        self._ap_leases[(target_ap_id, station_mac)] = (
            resolved_v4,
            ula_ipv6,
        )
      self._station_ips[station_id] = (resolved_v4, ula_ipv6)
    latest_st = self.server.get_station(station_id)
    if latest_st is not None:
      latest_st.ipv6_addr = ula_ipv6
      latest_st.ipv4_addr = resolved_v4
    if docker_node is not None:
      docker_node.wifi_ipv6 = ula_ipv6
      docker_node.wifi_ipv4 = resolved_v4

    # Step 7: Configure container link and restart vwifi_l2_agent.py
    if container is not None:
      tap_dev = getattr(docker_node, 'tap_interface', None)
      pre_gen = (
          self.server.get_data_client_gen(station_id)
          if hasattr(self.server, 'get_data_client_gen')
          else 0
      )
      if is_tap:
        tap_dev = _validate_interface_name(
            tap_dev if isinstance(tap_dev, str) and tap_dev else 'cirque_tap0'
        )
        container.exec_run([
            'sh',
            '-c',
            'ip link set dev "$1" up 2>/dev/null || true; '
            'pkill -9 -f "[v]wifi_l2_agent.py" || true',
            '_',
            tap_dev,
        ])
        time.sleep(0.2)
        container.exec_run(
            [
                'python3',
                '/dev/virtual_wifi/bin/vwifi_l2_agent.py',
                str(station_id),
                tap_dev,
                '/dev/virtual_wifi/data.sock',
            ],
            detach=True,
        )
      else:
        need_l3_flush = was_pending_flush or (
            bool(prev_ap_id) and prev_ap_id != target_ap_id
        )
        if need_l3_flush:
          self._flush_station_l3_state(
              container, is_tap=False, old_ipv6_prefix=prev_v6_prefix
          )
        cmds = [
            'sysctl -w net.ipv6.conf.vwifi_phy.disable_ipv6=1'
            ' >/dev/null 2>&1 || true',
            'ip addr flush dev vwifi_phy 2>/dev/null || true',
            'ip link set dev vwifi_phy up',
            'ip link set dev wlan0 up',
        ]
        sh_args: List[str] = []
        if station_accept_ra:
          validated_v6 = _validate_ipv6_addr(ula_ipv6)
          validated_net6 = _validate_ipv6_network(str(net6))
          cmds.extend([
              'ip -6 addr replace "$1" dev wlan0 nodad',
              'ip -6 route replace "$2" dev wlan0 2>/dev/null || true',
          ])
          sh_args.extend([f'{validated_v6}/{v6_plen}', validated_net6])
        else:
          cmds.extend([
              'sysctl -w net.ipv6.conf.wlan0.accept_ra=0'
              ' >/dev/null 2>&1 || true',
              'sysctl -w net.ipv6.conf.wlan0.autoconf=0'
              ' >/dev/null 2>&1 || true',
          ])
        cmds.append('pkill -9 -f "[v]wifi_l2_agent.py" || true')
        exec_argv = ['sh', '-c', ' && '.join(cmds)]
        if sh_args:
          exec_argv.extend(['_', *sh_args])
        container.exec_run(exec_argv)
        time.sleep(0.2)
        container.exec_run(
            [
                'python3',
                '/dev/virtual_wifi/bin/vwifi_l2_agent.py',
                str(station_id),
                'vwifi_phy',
                '/dev/virtual_wifi/data.sock',
            ],
            detach=True,
        )
      if (
          getattr(self.server, '_running', False)
          and isinstance(getattr(container, 'id', None), str)
      ):
        wait_deadline = time.monotonic() + 1.5
        while time.monotonic() < wait_deadline:
          if hasattr(self.server, 'get_data_client_gen'):
            if self.server.get_data_client_gen(station_id) > pre_gen:
              break
          elif station_id in getattr(self.server, '_data_clients', {}):
            break
          time.sleep(0.02)
      if not is_tap:
        self.start_station_dhcpcd(station_id)

    with self._lock:
      if target_ap_id:
        self._station_last_l3[station_id] = (
            target_ap_id,
            str(net6) if station_accept_ra else '',
        )
      else:
        self._station_last_l3.pop(station_id, None)
      if self._l3_disconnect_gen.get(station_id, 0) == disconnect_gen:
        self._pending_l3_flush.discard(station_id)

    if on_state_change:
      on_state_change('completed')
    elif notify_listeners:
      self._notify_station_state(station_id, 'completed', target_ap)

    return {
        'ok': True,
        'status': 'completed',
        'ap': target_ap,
        'station': {
            'station_id': station_id,
            'state': 'completed',
            'associated_ssid': ssid,
            'associated_bssid': ap_bssid,
            'ipv4_addr': resolved_v4,
            'ipv6_addr': ula_ipv6,
        },
    }

  def _resolve_station_l3_context(
      self, station_id: str
  ) -> Tuple[str, str, str]:
    """Reads live server association and state without holding self._lock."""
    st = (
        self.server.get_station(station_id)
        if hasattr(self.server, 'get_station')
        else None
    )
    cur_ap_id = (
        st.associated_ap_id
        if st is not None and isinstance(st.associated_ap_id, str)
        else ''
    )
    cur_state = (
        getattr(st, 'state', 'disconnected')
        if st is not None
        else 'disconnected'
    )
    cur_v6_prefix = ''
    if cur_ap_id and hasattr(self.server, 'list_aps'):
      cur_ap = next(
          (a for a in self.server.list_aps() if a.ap_id == cur_ap_id), None
      )
      if cur_ap is not None:
        cur_v6_prefix = cur_ap.ipv6_prefix
    return cur_ap_id, cur_v6_prefix, str(cur_state or 'disconnected')

  def has_pending_l3_flush(self, station_id: str) -> bool:
    """Returns True if a prior disconnect still owes an L3 flush."""
    with self._lock:
      return station_id in self._pending_l3_flush

  def begin_station_disconnect(self, station_id: str) -> None:
    """Snapshots L3 context and marks pending flush before server teardown."""
    cur_ap_id, cur_v6_prefix, cur_state = self._resolve_station_l3_context(
        station_id
    )
    with self._lock:
      existing_ap_id, existing_v6_prefix = self._station_last_l3.get(
          station_id, ('', '')
      )
      if cur_ap_id:
        if station_id in self._pending_l3_flush and existing_ap_id:
          last_ap_id = existing_ap_id
        else:
          last_ap_id = cur_ap_id
          self._station_last_l3[station_id] = (cur_ap_id, cur_v6_prefix)
      else:
        last_ap_id = existing_ap_id
      if last_ap_id or cur_state != 'disconnected':
        self._pending_l3_flush.add(station_id)
      self._l3_disconnect_gen[station_id] = (
          self._l3_disconnect_gen.get(station_id, 0) + 1
      )
    self.server.disconnect_station(station_id)

  def disconnect_station(
      self, station_id: str, *, notify_listeners: bool = True
  ) -> None:
    cur_ap_id, cur_v6_prefix, _ = self._resolve_station_l3_context(station_id)
    with self._lock:
      last_ap_id, last_v6_prefix = self._station_last_l3.get(
          station_id, ('', '')
      )
      disconnect_gen = self._l3_disconnect_gen.get(station_id, 0)
      docker_node = self._station_nodes.get(station_id)
    prev_ap_id = cur_ap_id or last_ap_id
    prev_v6_prefix = cur_v6_prefix or last_v6_prefix
    if not prev_v6_prefix and prev_ap_id and hasattr(self.server, 'list_aps'):
      prev_ap = next(
          (a for a in self.server.list_aps() if a.ap_id == prev_ap_id), None
      )
      if prev_ap is not None:
        prev_v6_prefix = prev_ap.ipv6_prefix
    self.server.disconnect_station(station_id)
    if docker_node is not None:
      docker_node.wifi_ipv4 = ''
      docker_node.wifi_ipv6 = ''
    container = getattr(docker_node, 'container', None) if docker_node else None
    self._flush_station_l3_state(
        container,
        is_tap=self._is_tap_node(docker_node),
        old_ipv6_prefix=prev_v6_prefix,
    )
    with self._lock:
      if self._l3_disconnect_gen.get(station_id, 0) == disconnect_gen:
        self._pending_l3_flush.discard(station_id)
        self._station_last_l3.pop(station_id, None)
    if notify_listeners:
      self._notify_station_state(station_id, 'disconnected', {})

  def unregister_station(self, station_id: str) -> None:
    with self._lock:
      self._station_nodes.pop(station_id, None)
      self._station_ips.pop(station_id, None)
      self._station_indices.pop(station_id, None)
      self._station_is_ap.pop(station_id, None)
      self._station_accept_ra.pop(station_id, None)
      self._station_last_l3.pop(station_id, None)
      self._pending_l3_flush.discard(station_id)
      self._l3_disconnect_gen.pop(station_id, None)
      self._deferred_auto_connect.pop(station_id, None)
      data_proxy = self._station_data_proxies.pop(station_id, None)
      ctrl_proxy = self._station_control_proxies.pop(station_id, None)
      tmp_sock_dir = self._tmp_sock_dirs.pop(station_id, None)
    if data_proxy is not None:
      data_proxy.stop()
    if ctrl_proxy is not None:
      ctrl_proxy.stop()
    if tmp_sock_dir is not None:
      shutil.rmtree(tmp_sock_dir, ignore_errors=True)
    self.server.unregister_station(station_id)

  def start_station_dhcpcd(self, station_id: str) -> bool:
    """Starts/signals dhcpcd on wlan0 for the given station container."""
    with self._lock:
      docker_node = self._station_nodes.get(station_id)
    container = getattr(docker_node, 'container', None) if docker_node else None
    if container is None:
      return False
    cmd = (
        'sh -c "dhcpcd -n -4 wlan0 2>/dev/null || '
        'dhcpcd -1 -4 --noipv4ll --nohook resolv.conf wlan0 2>/dev/null || '
        'dhcpcd -b -4 --noipv4ll --nohook resolv.conf wlan0 2>/dev/null || '
        'true"'
    )
    container.exec_run(cmd, detach=True)
    return True

  def stop_all(self) -> None:
    if hasattr(self.server, 'remove_ap_registered_callback'):
      self.server.remove_ap_registered_callback(self._on_ap_registered)
    if hasattr(self.server, 'remove_ap_unregistered_callback'):
      self.server.remove_ap_unregistered_callback(self._on_ap_unregistered)
    with self._lock:
      dhcps = list(self._dhcp_servers.values())
      ras = list(self._ra_servers.values())
      extra_wpa_dirs = list(self._extra_wpa_dirs)
      extra_sock_dirs = list(self._extra_sock_dirs)
      station_proxies = list(self._station_data_proxies.values()) + list(
          self._station_control_proxies.values()
      )
      self._dhcp_servers.clear()
      self._ra_servers.clear()
      self._extra_wpa_dirs.clear()
      self._tmp_wpa_dirs.clear()
      self._extra_sock_dirs.clear()
      self._tmp_sock_dirs.clear()
      self._station_data_proxies.clear()
      self._station_control_proxies.clear()
      self._station_accept_ra.clear()
      self._primary_ap_id = None
    if self.dhcp_server not in dhcps:
      dhcps.append(self.dhcp_server)
    if self.ra_server not in ras:
      ras.append(self.ra_server)
    for d in dhcps:
      d.stop()
    for r in ras:
      r.stop()
    for p in station_proxies:
      p.stop()
    self._control_proxy.stop()
    self._data_proxy.stop()
    for wpa_dir in extra_wpa_dirs:
      shutil.rmtree(wpa_dir, ignore_errors=True)
    for sock_dir in extra_sock_dirs:
      shutil.rmtree(sock_dir, ignore_errors=True)
    if self._owns_runtime_dir:
      shutil.rmtree(self.runtime_dir, ignore_errors=True)
