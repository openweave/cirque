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
"""fi.w1.wpa_supplicant1 D-Bus & ctrl_iface service backed by VirtualWiFiServer.

Implements the exact D-Bus object hierarchy, methods, properties, signals, and
UNIX datagram ctrl_iface protocol consumed by unmodified Matter Linux
`ConnectivityManagerImpl`, `NetworkCommissioningWiFiDriver`, and test scripts.

# SIMULATION-DISCLOSURE: Association state and EAPOL-Key exchanges (0x888E)
# are handled over VirtualWiFiServer's virtual TCP channels between the
# bridge authenticator and virtual station instances; container wlan0 receives
# standard L2 data frames once 4-way handshake completes.
"""

import argparse
from dataclasses import dataclass, field, fields
import json
import logging
import os
import queue
import re
import shutil
import signal
import socket
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from cirque.common.docker_transport import wait_for_socket_file
from cirque.virtual_wifi.docker_wifi_bridge import DockerVirtualWiFiManager
from cirque.virtual_wifi.server import (
    VirtualWiFiApState,
    VirtualWiFiServer,
    VirtualWiFiStationState,
)
from cirque.virtual_wifi.wpa_ctrl_socket import (
    WpaCtrlIfaceServer,
    decode_wpa_ssid,
    is_raw_hex_pmk,
)

try:
  from gi.repository import Gio
except ImportError:
  Gio = None
try:
  from gi.repository import GLib
except ImportError:
  GLib = None


@dataclass
class _WpaStationState:
  """Typed station state for fi.w1.wpa_supplicant1 D-Bus & ctrl_iface."""

  state: str = 'disconnected'
  scanning: bool = False
  current_bss: str = '/'
  current_network: str = '/'
  current_auth_mode: str = 'WPA2-PSK'
  bss_paths: List[str] = field(default_factory=list)
  bsss: Dict[str, Dict[str, object]] = field(default_factory=dict)
  bssid_to_bss_path: Dict[str, str] = field(default_factory=dict)
  next_bss_idx: int = 0
  network_paths: List[str] = field(default_factory=list)
  networks: Dict[str, Dict[str, object]] = field(default_factory=dict)
  next_net_idx: int = 0
  disconnect_reason: int = 0
  auth_status_code: int = 0
  assoc_status_code: int = 0
  op_seq: int = 0
  connecting_net_path: str = ''
  saved_networks: List[Dict[str, object]] = field(default_factory=list)
  country: str = 'US'

  def get(self, key: str, default: object = None) -> object:
    return getattr(self, key, default)

  def __getitem__(self, key: str) -> object:
    return getattr(self, key)

  def __setitem__(self, key: str, val: object) -> None:
    setattr(self, key, val)

  def update(self, mapping: Dict[str, object]) -> None:
    for k, v in mapping.items():
      setattr(self, k, v)


logger = logging.getLogger('VirtualWiFiWpaDbus')

WPA_INTROSPECT_XML = """<node>
  <interface name="fi.w1.wpa_supplicant1">
    <method name="CreateInterface">
      <arg name="args" type="a{sv}" direction="in"/>
      <arg name="path" type="o" direction="out"/>
    </method>
    <method name="RemoveInterface">
      <arg name="path" type="o" direction="in"/>
    </method>
    <method name="GetInterface">
      <arg name="ifname" type="s" direction="in"/>
      <arg name="path" type="o" direction="out"/>
    </method>
    <signal name="PropertiesChanged">
      <arg name="properties" type="a{sv}"/>
    </signal>
    <property name="Interfaces" type="ao" access="read"/>
  </interface>
  <interface name="fi.w1.wpa_supplicant1.Interface">
    <method name="Scan">
      <arg name="args" type="a{sv}" direction="in"/>
    </method>
    <method name="Disconnect"/>
    <method name="RemoveAllNetworks"/>
    <method name="SaveConfig"/>
    <method name="AddNetwork">
      <arg name="args" type="a{sv}" direction="in"/>
      <arg name="path" type="o" direction="out"/>
    </method>
    <method name="RemoveNetwork">
      <arg name="path" type="o" direction="in"/>
    </method>
    <method name="SelectNetwork">
      <arg name="path" type="o" direction="in"/>
    </method>
    <signal name="ScanDone">
      <arg name="success" type="b"/>
    </signal>
    <signal name="PropertiesChanged">
      <arg name="properties" type="a{sv}"/>
    </signal>
    <property name="State" type="s" access="read"/>
    <property name="Scanning" type="b" access="read"/>
    <property name="CurrentBSS" type="o" access="read"/>
    <property name="CurrentNetwork" type="o" access="read"/>
    <property name="CurrentAuthMode" type="s" access="read"/>
    <property name="BSSs" type="ao" access="read"/>
    <property name="Networks" type="ao" access="read"/>
    <property name="DisconnectReason" type="i" access="read"/>
    <property name="AuthStatusCode" type="i" access="read"/>
    <property name="AssocStatusCode" type="i" access="read"/>
  </interface>
  <interface name="fi.w1.wpa_supplicant1.BSS">
    <signal name="PropertiesChanged">
      <arg name="properties" type="a{sv}"/>
    </signal>
    <property name="SSID" type="ay" access="read"/>
    <property name="BSSID" type="ay" access="read"/>
    <property name="WPA" type="a{sv}" access="read"/>
    <property name="RSN" type="a{sv}" access="read"/>
    <property name="WPS" type="a{sv}" access="read"/>
    <property name="Frequency" type="q" access="read"/>
    <property name="Signal" type="n" access="read"/>
    <property name="Rates" type="au" access="read"/>
  </interface>
  <interface name="fi.w1.wpa_supplicant1.Network">
    <signal name="PropertiesChanged">
      <arg name="properties" type="a{sv}"/>
    </signal>
    <property name="Properties" type="a{sv}" access="read"/>
    <property name="Enabled" type="b" access="readwrite"/>
  </interface>
</node>"""

WPA_ROOT_PATH = '/fi/w1/wpa_supplicant1'
WPA_IFACE_PATH = '/fi/w1/wpa_supplicant1/Interfaces/0'

_CTRL_STATE_MAP = {
    'disconnected': 'DISCONNECTED',
    'scanning': 'SCANNING',
    'authenticating': 'AUTHENTICATING',
    'associating': 'ASSOCIATING',
    'associated': 'ASSOCIATED',
    '4way_handshake': '4WAY_HANDSHAKE',
    'group_handshake': 'GROUP_HANDSHAKE',
    'completed': 'COMPLETED',
}


def _decode_dbus_bytes_or_str(raw_value: object) -> str:
  """Normalizes a D-Bus byte array, list of ints, or quoted string."""
  if isinstance(raw_value, (bytes, bytearray)):
    return bytes(raw_value).decode('utf-8', errors='replace')
  if isinstance(raw_value, list):
    return bytes(int(b) & 0xFF for b in raw_value).decode(
        'utf-8', errors='replace'
    )
  text = str(raw_value)
  if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
    return text[1:-1]
  return text


def _unquote_string(raw_value: str) -> str:
  """Strips surrounding quotes from a wpa_supplicant ctrl_iface value."""
  val = raw_value.strip()
  if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
    return val[1:-1]
  return val


def _unquote_or_hex(raw_value: str) -> str:
  """Decodes a wpa_supplicant ctrl_iface quoted string or hex SSID value."""
  val = raw_value.strip()
  if len(val) >= 2 and val.startswith('"') and val.endswith('"'):
    return val[1:-1]
  if val and len(val) % 2 == 0:
    try:
      return bytes.fromhex(val).decode('utf-8')
    except ValueError as exc:
      logger.debug('Could not decode hex value %r: %s', val, exc)
  return val


def _net_id_from_path(net_path: str) -> str:
  return net_path.rsplit('/', 1)[-1]


def _match_ap(
    aps: Sequence[object], *, bssid: str = '', ssid: str = ''
) -> Optional[object]:
  """Matches an AP by BSSID first, falling back to SSID."""
  norm_bssid = bssid.strip().lower()
  if norm_bssid:
    matched = next(
        (
            ap
            for ap in aps
            if str(getattr(ap, 'bssid', '')).strip().lower() == norm_bssid
        ),
        None,
    )
    if matched is not None:
      return matched
  if ssid:
    return next((ap for ap in aps if getattr(ap, 'ssid', '') == ssid), None)
  return None


def _resolve_security_mode(
    net_info: Dict[str, object], matched_ap: Optional[object]
) -> Tuple[str, str]:
  """Maps configured key_mgmt (and AP capabilities) to STATUS cipher/mgmt."""
  raw_km = str(net_info.get('key_mgmt', '') or '')
  tokens = {tok.upper() for tok in raw_km.split() if tok}
  if tokens == {'NONE'}:
    return 'NONE', 'NONE'
  ap_sec = str(getattr(matched_ap, 'security', '') or '').upper()
  if 'SAE' in tokens and (
      'WPA-PSK' not in tokens or 'SAE' in ap_sec or 'WPA3' in ap_sec
  ):
    return 'CCMP', 'SAE'
  if 'WPA-PSK-SHA256' in tokens and 'WPA-PSK' not in tokens:
    return 'CCMP', 'WPA-PSK-SHA256'
  return 'CCMP', 'WPA2-PSK'


def _ap_scan_flags(ap: object) -> str:
  security = str(getattr(ap, 'security', '') or '').upper()
  psk = str(getattr(ap, 'psk', '') or '')
  if security in ('NONE', 'OPEN'):
    return '[ESS]'
  if 'SAE' in security or 'WPA3' in security:
    return '[WPA2-PSK-CCMP][WPA2-PSK+SAE-CCMP][ESS]'
  if (
      not psk
      and 'WPA' not in security
      and 'SAE' not in security
      and 'PSK' not in security
  ):
    return '[ESS]'
  return '[WPA2-PSK-CCMP][ESS]'


_BSSID_RE = re.compile(r'^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$')


def _parse_bssid_bytes(bssid: str) -> List[int]:
  """Validates a colon-separated 6-octet BSSID and parses it to byte ints."""
  cleaned = bssid.strip()
  if not _BSSID_RE.fullmatch(cleaned):
    return []
  return [int(octet, 16) for octet in cleaned.split(':')]


class WpaSupplicantDbusService:
  """Exposes fi.w1.wpa_supplicant1 D-Bus and UNIX ctrl_iface endpoints."""

  def __init__(self, docker_manager: DockerVirtualWiFiManager):
    self.docker_manager = docker_manager
    self._running = False
    self._loop: Optional[GLib.MainLoop] = None
    self._thread: Optional[threading.Thread] = None
    self._lock = threading.RLock()
    self._conns: Dict[str, object] = {}
    self._conn_station: Dict[int, str] = {}
    self._exported_by_conn: Dict[int, set] = {}
    self._owner_ids: List[int] = []
    self._reg_ids: List[int] = []
    self._owner_ids_by_conn: Dict[int, List[int]] = {}
    self._reg_ids_by_conn: Dict[int, List[int]] = {}
    self._station_state: Dict[str, _WpaStationState] = {}
    self._station_op_locks: Dict[str, threading.Lock] = {}
    self._station_workers: Dict[
        str, Tuple[queue.Queue, threading.Thread]
    ] = {}
    self._scan_timers: Dict[str, List[int]] = {}
    self._ctrl_server = WpaCtrlIfaceServer(self._handle_ctrl_command)
    if hasattr(self.docker_manager, 'add_station_state_callback'):
      self.docker_manager.add_station_state_callback(
          self._on_manager_station_state
      )

  def start(self) -> bool:
    """Starts the background GLib main loop and ctrl_iface threads."""
    with self._lock:
      if self._running:
        return True
      if GLib is None:
        logger.info(
            'PyGObject GLib not installed; skipping wpa_supplicant1 D-Bus loop'
        )
        return False
      loop = GLib.MainLoop()
      self._loop = loop
      self._running = True

      def _run_loop() -> None:
        if not self._running:
          return
        loop.run()

      self._thread = threading.Thread(
          target=_run_loop, name='virtual-wifi-wpa-dbus', daemon=True
      )
      self._thread.start()
      return True

  def stop(self) -> None:
    """Stops GLib loop, ctrl_iface server, and all station workers cleanly."""
    with self._lock:
      self._running = False
    if hasattr(self.docker_manager, 'remove_station_state_callback'):
      self.docker_manager.remove_station_state_callback(
          self._on_manager_station_state
      )
    self._ctrl_server.stop()
    with self._lock:
      station_ids = list(
          set(self._conns.keys())
          | set(self._station_workers.keys())
          | set(self._scan_timers.keys())
      )
    for sid in station_ids:
      self.detach_station(sid)
    with self._lock:
      loop = self._loop
      self._loop = None
      thread = self._thread
      self._thread = None
    if loop is not None:
      if GLib is not None:
        try:
          GLib.idle_add(loop.quit)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.debug('GLib.idle_add(loop.quit) failed: %s', exc)
      loop.quit()
    if thread is not None and thread is not threading.current_thread():
      thread.join(timeout=2.0)

  def _get_or_create_station_dict(self, station_id: str) -> _WpaStationState:
    with self._lock:
      st = self._station_state.get(station_id)
      if st is None:
        st = _WpaStationState()
        self._station_state[station_id] = st
      return st

  def _get_station_op_lock(self, station_id: str) -> threading.Lock:
    with self._lock:
      lock = self._station_op_locks.get(station_id)
      if lock is None:
        lock = threading.Lock()
        self._station_op_locks[station_id] = lock
      return lock

  def _ensure_station_worker(self, station_id: str) -> queue.Queue:
    with self._lock:
      existing = self._station_workers.get(station_id)
      if existing is not None:
        return existing[0]
      op_q: queue.Queue = queue.Queue()
      op_lock = self._get_station_op_lock(station_id)

      def _worker_loop() -> None:
        while True:
          task = op_q.get()
          if task is None:
            return
          try:
            with op_lock:
              task()
          except Exception as exc:  # pylint: disable=broad-exception-caught
            logger.warning(
                'Station worker op failed for %s: %s', station_id, exc
            )

      worker = threading.Thread(
          target=_worker_loop,
          name=f'vwifi-wpa-op-{station_id}',
          daemon=True,
      )
      worker.start()
      self._station_workers[station_id] = (op_q, worker)
      return op_q

  def _enqueue_station_op(
      self, station_id: str, fn: Callable[[], None]
  ) -> None:
    op_q = self._ensure_station_worker(station_id)
    op_q.put(fn)

  def wait_for_pending_ops(
      self, station_id: str, timeout_s: float = 5.0
  ) -> bool:
    """Blocks until all queued operations for station_id complete."""
    with self._lock:
      existing = self._station_workers.get(station_id)
    if existing is None:
      return True
    done = threading.Event()
    existing[0].put(done.set)
    return done.wait(timeout=timeout_s)

  def _is_op_current(self, station_id: str, expected_seq: int) -> bool:
    with self._lock:
      st = self._station_state.get(station_id)
      return st is not None and st.op_seq == expected_seq

  def attach_ctrl_iface(
      self,
      station_id: str,
      host_wpa_dir: str,
      ifname: str = 'wlan0',
      chmod_dir: Optional[bool] = None,
  ) -> str:
    """Exposes UNIX datagram ctrl_iface at <host_wpa_dir>/<ifname>."""
    self._get_or_create_station_dict(station_id)
    return self._ctrl_server.attach(
        station_id, host_wpa_dir, ifname=ifname, chmod_dir=chmod_dir
    )

  @staticmethod
  def _close_dbus_conn(
      station_id: str,
      conn: object,
      reg_ids: List[int],
      owner_ids: List[int],
  ) -> None:
    for rid in reg_ids:
      try:
        conn.unregister_object(rid)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug('unregister_object(%s) failed: %s', rid, exc)
    if Gio is not None:
      for oid in owner_ids:
        try:
          Gio.bus_unown_name(oid)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.debug('bus_unown_name(%s) failed: %s', oid, exc)
    try:
      if Gio is not None and isinstance(conn, Gio.DBusConnection):
        if not conn.is_closed():
          conn.close_sync(None)
      else:
        conn.close(None)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug('conn.close() failed for %s: %s', station_id, exc)

  def _pop_conn_locked(
      self, station_id: str
  ) -> Tuple[Optional[object], List[int], List[int]]:
    conn = self._conns.pop(station_id, None)
    reg_ids: List[int] = []
    owner_ids: List[int] = []
    if conn is not None:
      cid = id(conn)
      self._conn_station.pop(cid, None)
      self._exported_by_conn.pop(cid, None)
      reg_ids = self._reg_ids_by_conn.pop(cid, [])
      owner_ids = self._owner_ids_by_conn.pop(cid, [])
      if reg_ids:
        reg_set = set(reg_ids)
        self._reg_ids = [r for r in self._reg_ids if r not in reg_set]
      if owner_ids:
        owner_set = set(owner_ids)
        self._owner_ids = [o for o in self._owner_ids if o not in owner_set]
    return conn, reg_ids, owner_ids

  def detach_station(self, station_id: str) -> None:
    """Detaches D-Bus, ctrl_iface, GLib timers, and worker for station_id."""
    self._ctrl_server.detach(station_id)
    with self._lock:
      timers = self._scan_timers.pop(station_id, [])
      conn, reg_ids, owner_ids = self._pop_conn_locked(station_id)
      worker_entry = self._station_workers.pop(station_id, None)
    if GLib is not None:
      for tid in timers:
        try:
          GLib.source_remove(tid)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.debug('GLib.source_remove(%s) failed: %s', tid, exc)
    if conn is not None:
      self._close_dbus_conn(station_id, conn, reg_ids, owner_ids)
    if worker_entry is not None:
      op_q, worker = worker_entry
      op_q.put(None)
      if worker is not threading.current_thread():
        worker.join(timeout=2.0)

  def attach_bus_address(
      self,
      station_id: str,
      dbus_addr: str,
      psk_hint: str = '',
  ) -> bool:
    """Attaches fi.w1.wpa_supplicant1 onto an arbitrary D-Bus address."""
    if Gio is None or GLib is None:
      logger.info(
          'PyGObject Gio/GLib not installed; skipping wpa_supplicant1 D-Bus'
          ' attach for %s',
          station_id,
      )
      return False
    if not self._running:
      self.start()
    try:
      flags = (
          Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
          | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
      )
      conn = Gio.DBusConnection.new_for_address_sync(
          dbus_addr, flags, None, None
      )
      old_conn: Optional[object] = None
      old_regs: List[int] = []
      old_owners: List[int] = []
      pending_signals: List[Tuple[str, Dict[str, object]]] = []
      with self._lock:
        if not self._running:
          stale_conn = conn
          conn = None
        else:
          stale_conn = None
          old_conn, old_regs, old_owners = self._pop_conn_locked(station_id)
          self._conns[station_id] = conn
          self._conn_station[id(conn)] = station_id
          self._get_or_create_station_dict(station_id)
          self._register_wpa_objects_on_conn(conn)
          self._refresh_bsss_for_station(conn, station_id)
          pending_signals = self._sync_station_from_server_locked(
              conn, station_id, psk_hint=psk_hint
          )
      if stale_conn is not None:
        self._close_dbus_conn(station_id, stale_conn, [], [])
        return False
      if old_conn is not None:
        self._close_dbus_conn(station_id, old_conn, old_regs, old_owners)
      self._emit_pending_signals(conn, pending_signals)
      return True
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.warning(
          'Failed to attach wpa_supplicant1 for %s: %s', station_id, exc
      )
      return False

  def attach_container_bus(
      self,
      station_id: str,
      socket_path: str,
      timeout_s: float = 8.0,
      psk_hint: str = '',
  ) -> bool:
    """Attaches fi.w1.wpa_supplicant1 onto a container's D-Bus socket."""
    if Gio is None or GLib is None:
      logger.info(
          'PyGObject Gio/GLib not installed; skipping wpa_supplicant1 D-Bus'
          ' attach for %s',
          station_id,
      )
      return False
    if not self._running:
      self.start()
    if not wait_for_socket_file(socket_path, timeout_s=timeout_s):
      logger.warning('Container D-Bus socket not found: %s', socket_path)
      return False
    return self.attach_bus_address(
        station_id, f'unix:path={socket_path}', psk_hint=psk_hint
    )

  def _on_manager_station_state(
      self,
      station_id: str,
      new_state: str,
      ap_info: Dict[str, object],
  ) -> None:
    del new_state, ap_info
    pending_signals: List[Tuple[str, Dict[str, object]]] = []
    conn = None
    with self._lock:
      if (
          station_id not in self._station_state
          and station_id not in self._conns
      ):
        return
      conn = self._conns.get(station_id)
      pending_signals = self._sync_station_from_server_locked(conn, station_id)
    if conn is not None:
      self._emit_pending_signals(conn, pending_signals)

  def _sync_station_from_server_locked(
      self,
      conn,
      station_id: str,
      psk_hint: str = '',
  ) -> List[Tuple[str, Dict[str, object]]]:
    """Synchronizes _WpaStationState with VirtualWiFiServer under self._lock."""
    server = self.docker_manager.server
    server_st = server.get_station(station_id) if server is not None else None
    if server_st is None:
      return []
    st = self._get_or_create_station_dict(station_id)
    pending: List[Tuple[str, Dict[str, object]]] = []
    if server_st.state == 'completed' and server_st.associated_ssid:
      self._refresh_bsss_for_station(conn, station_id)
      bss_path = self._find_bss_path(
          st,
          target_bssid=server_st.associated_bssid,
          target_ssid=server_st.associated_ssid,
      )
      net_path = ''
      for cand_path in st.network_paths:
        info = st.networks.get(cand_path, {})
        if info.get('ssid') == server_st.associated_ssid:
          net_path = cand_path
          break
      if not net_path:
        net_path = self._create_network_entry_locked(
            conn,
            st,
            ssid=server_st.associated_ssid,
            psk=psk_hint,
            bssid=server_st.associated_bssid,
            enabled=True,
        )
      else:
        st.networks[net_path]['enabled'] = True
      st.state = 'completed'
      st.current_network = net_path
      st.current_bss = bss_path
      st.current_auth_mode = 'WPA2-PSK'
      st.disconnect_reason = 0
      st.auth_status_code = 0
      st.assoc_status_code = 0
      if conn is not None and GLib is not None:
        pending.append((
            WPA_IFACE_PATH,
            {
                'State': GLib.Variant('s', 'completed'),
                'Networks': GLib.Variant('ao', list(st.network_paths)),
                'CurrentNetwork': GLib.Variant('o', net_path),
                'CurrentBSS': GLib.Variant('o', bss_path),
                'CurrentAuthMode': GLib.Variant('s', 'WPA2-PSK'),
                'BSSs': GLib.Variant('ao', list(st.bss_paths)),
            },
        ))
    elif server_st.state == 'disconnected' and st.state != 'disconnected':
      st.state = 'disconnected'
      st.current_bss = '/'
      if conn is not None and GLib is not None:
        pending.append((
            WPA_IFACE_PATH,
            {
                'State': GLib.Variant('s', 'disconnected'),
                'CurrentBSS': GLib.Variant('o', '/'),
            },
        ))
    return pending

  def _create_network_entry_locked(
      self,
      conn,
      st: _WpaStationState,
      *,
      ssid: str = '',
      psk: str = '',
      bssid: str = '',
      enabled: bool = False,
  ) -> str:
    idx = int(st.next_net_idx)
    st.next_net_idx = idx + 1
    net_path = f'{WPA_IFACE_PATH}/Networks/{idx}'
    if conn is not None:
      self._export_obj(conn, net_path, 'fi.w1.wpa_supplicant1.Network')
    net_props: Dict[str, object] = {}
    if GLib is not None:
      net_props = {
          'ssid': GLib.Variant('s', f'"{ssid}"'),
          'key_mgmt': GLib.Variant('s', 'WPA-PSK'),
      }
      if psk:
        net_props['psk'] = GLib.Variant('s', f'"{psk}"')
    st.networks[net_path] = {
        'ssid': ssid,
        'psk': psk,
        'bssid': bssid,
        'enabled': enabled,
        'properties': net_props,
    }
    if net_path not in st.network_paths:
      st.network_paths.append(net_path)
    return net_path

  def _export_obj(self, conn, obj_path: str, iface_name: str) -> None:
    if conn is None or Gio is None:
      return
    cid = id(conn)
    exported = self._exported_by_conn.setdefault(cid, set())
    if obj_path not in exported:
      node_info = Gio.DBusNodeInfo.new_for_xml(WPA_INTROSPECT_XML)
      reg_id = conn.register_object(
          obj_path,
          node_info.lookup_interface(iface_name),
          self._handle_method_call,
          self._handle_get_property,
          self._handle_set_property,
      )
      self._reg_ids.append(reg_id)
      self._reg_ids_by_conn.setdefault(cid, []).append(reg_id)
      exported.add(obj_path)

  def _register_wpa_objects_on_conn(self, conn) -> None:
    self._export_obj(conn, WPA_ROOT_PATH, 'fi.w1.wpa_supplicant1')
    self._export_obj(conn, WPA_IFACE_PATH, 'fi.w1.wpa_supplicant1.Interface')
    flags = (
        Gio.BusNameOwnerFlags.ALLOW_REPLACEMENT | Gio.BusNameOwnerFlags.REPLACE
    )
    owner_id = Gio.bus_own_name_on_connection(
        conn, 'fi.w1.wpa_supplicant1', flags, None, None
    )
    self._owner_ids.append(owner_id)
    self._owner_ids_by_conn.setdefault(id(conn), []).append(owner_id)

  def _refresh_bsss_for_station(
      self, conn, station_id: str, filter_ssids: Optional[List[str]] = None
  ) -> List[str]:
    server = self.docker_manager.server
    aps = server.list_aps()
    st = self._get_or_create_station_dict(station_id)
    allowed = set(filter_ssids) if filter_ssids is not None else None
    visible_paths: List[str] = []
    updated_bsss: Dict[str, Dict[str, object]] = {}
    if st.current_bss and st.current_bss != '/' and st.current_bss in st.bsss:
      updated_bsss[st.current_bss] = st.bsss[st.current_bss]
    for ap in aps:
      norm_bssid = ap.bssid.strip().lower() or f'ap:{ap.ap_id}'
      bpath = st.bssid_to_bss_path.get(norm_bssid)
      if bpath is None:
        bpath = f'{WPA_IFACE_PATH}/BSSs/{st.next_bss_idx}'
        st.next_bss_idx += 1
        st.bssid_to_bss_path[norm_bssid] = bpath
      updated_bsss[bpath] = {
          'ssid': ap.ssid,
          'bssid': ap.bssid,
          'frequency': ap.frequency,
          'signal': server.scan_signal_dbm(station_id, ap),
      }
      if conn is not None:
        self._export_obj(conn, bpath, 'fi.w1.wpa_supplicant1.BSS')
      if allowed is None or ap.ssid in allowed:
        visible_paths.append(bpath)
    st.update({'bss_paths': visible_paths, 'bsss': updated_bsss})
    return visible_paths

  @staticmethod
  def _find_bss_path(
      st: object,
      target_bssid: str = '',
      target_ssid: str = '',
      fallback_bsss: Optional[Dict[str, Dict[str, object]]] = None,
  ) -> str:
    bsss = st.get('bsss') or fallback_bsss or {}
    bss_paths = st.get('bss_paths') or []
    norm_bssid = target_bssid.strip().lower()
    if norm_bssid:
      for bpath, info in bsss.items():
        if str(info.get('bssid', '')).strip().lower() == norm_bssid:
          return bpath
    if target_ssid:
      for bpath in bss_paths:
        info = bsss.get(bpath, {})
        if str(info.get('ssid', '')) == target_ssid:
          return bpath
      for bpath, info in bsss.items():
        if str(info.get('ssid', '')) == target_ssid:
          return bpath
    return '/'

  def _emit_iface_props_changed(self, conn, changed: Dict[str, object]) -> None:
    """Emits both standard freedesktop and legacy wpa_supplicant1 signals."""
    if conn is None or GLib is None:
      return
    iface = 'fi.w1.wpa_supplicant1.Interface'
    conn.emit_signal(
        None,
        WPA_IFACE_PATH,
        'org.freedesktop.DBus.Properties',
        'PropertiesChanged',
        GLib.Variant('(sa{sv}as)', (iface, changed, [])),
    )
    conn.emit_signal(
        None,
        WPA_IFACE_PATH,
        iface,
        'PropertiesChanged',
        GLib.Variant('(a{sv})', (changed,)),
    )

  def _emit_obj_props_changed(
      self,
      conn,
      obj_path: str,
      iface: str,
      changed: Dict[str, object],
  ) -> None:
    if conn is None or GLib is None:
      return
    if obj_path == WPA_IFACE_PATH:
      self._emit_iface_props_changed(conn, changed)
      return
    conn.emit_signal(
        None,
        obj_path,
        'org.freedesktop.DBus.Properties',
        'PropertiesChanged',
        GLib.Variant('(sa{sv}as)', (iface, changed, [])),
    )
    conn.emit_signal(
        None,
        obj_path,
        iface,
        'PropertiesChanged',
        GLib.Variant('(a{sv})', (changed,)),
    )

  def _emit_pending_signals(
      self, conn, pending: List[Tuple[str, Dict[str, object]]]
  ) -> None:
    for obj_path, changed in pending:
      if obj_path == WPA_IFACE_PATH:
        self._emit_iface_props_changed(conn, changed)
      else:
        self._emit_obj_props_changed(
            conn, obj_path, 'fi.w1.wpa_supplicant1.Network', changed
        )

  @staticmethod
  def _extract_scan_filter_ssids(params) -> Optional[List[str]]:
    """Extracts the optional SSIDs filter list from a D-Bus Scan(a{sv}) call."""
    if params is None:
      return None
    try:
      args_dict = params.unpack()[0]
      if isinstance(args_dict, dict) and 'SSIDs' in args_dict:
        return [
            _decode_dbus_bytes_or_str(s) for s in args_dict['SSIDs']
        ]
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug('Could not parse scan filter args: %s', exc)
    return None

  def _schedule_scan_done(self, conn, station_id: str) -> None:
    tid_holder: List[int] = []

    def _emit_scan_done() -> bool:
      if not self._running and conn is None and not self._ctrl_server._running:
        return False
      with self._lock:
        if tid_holder:
          timers = self._scan_timers.get(station_id)
          if timers and tid_holder[0] in timers:
            timers.remove(tid_holder[0])
        st_cur = self._station_state.get(station_id)
        if st_cur is None:
          return False
        st_cur.scanning = False
      if conn is not None and GLib is not None:
        self._emit_iface_props_changed(
            conn, {'Scanning': GLib.Variant('b', False)}
        )
        conn.emit_signal(
            None,
            WPA_IFACE_PATH,
            'fi.w1.wpa_supplicant1.Interface',
            'ScanDone',
            GLib.Variant('(b)', (True,)),
        )
      self._ctrl_server.broadcast_event(
          station_id, '<3>CTRL-EVENT-SCAN-RESULTS'
      )
      return False

    if self._running and GLib is not None:
      tid = GLib.timeout_add(20, _emit_scan_done)
      tid_holder.append(tid)
      with self._lock:
        self._scan_timers.setdefault(station_id, []).append(tid)
    else:
      timer = threading.Timer(0.02, _emit_scan_done)
      timer.daemon = True
      timer.start()

  def _handle_scan_method(
      self,
      conn,
      station_id: str,
      st: _WpaStationState,
      invocation,
      params=None,
      reply_fn: Optional[Callable[[object], None]] = None,
  ) -> None:
    reply = (
        reply_fn
        if reply_fn is not None
        else (invocation.return_value if invocation is not None else None)
    )
    filter_ssids = self._extract_scan_filter_ssids(params)
    with self._lock:
      bss_paths = self._refresh_bsss_for_station(
          conn, station_id, filter_ssids=filter_ssids
      )
      st.scanning = True
    if conn is not None and GLib is not None:
      self._emit_iface_props_changed(
          conn,
          {
              'BSSs': GLib.Variant('ao', bss_paths),
              'Scanning': GLib.Variant('b', True),
          },
      )
    if reply is not None:
      reply(GLib.Variant('()', ()))
    self._schedule_scan_done(conn, station_id)

  def _handle_add_network(
      self,
      conn,
      st: _WpaStationState,
      params,
      invocation,
      reply_fn: Optional[Callable[[object], None]] = None,
  ) -> None:
    reply = (
        reply_fn
        if reply_fn is not None
        else (invocation.return_value if invocation is not None else None)
    )
    args_dict = params.unpack()[0] if params is not None else {}
    ssid_str = _decode_dbus_bytes_or_str(args_dict.get('ssid', ''))
    psk_str = _decode_dbus_bytes_or_str(args_dict.get('psk', ''))
    bssid_str = _decode_dbus_bytes_or_str(args_dict.get('bssid', ''))
    with self._lock:
      net_path = self._create_network_entry_locked(
          conn,
          st,
          ssid=ssid_str,
          psk=psk_str,
          bssid='' if bssid_str.lower() == 'any' else bssid_str.lower(),
          enabled=True,
      )
      net_paths = list(st['network_paths'])
    if conn is not None:
      self._emit_iface_props_changed(
          conn, {'Networks': GLib.Variant('ao', net_paths)}
      )
    if reply is not None:
      reply(GLib.Variant('(o)', (net_path,)))

  def _handle_remove_network(
      self,
      conn,
      station_id: str,
      st: _WpaStationState,
      params,
      invocation,
      reply_fn: Optional[Callable[[object], None]] = None,
  ) -> None:
    reply = (
        reply_fn
        if reply_fn is not None
        else (invocation.return_value if invocation is not None else None)
    )
    net_path = params.unpack()[0]
    changed: Dict[str, object] = {}
    need_disconnect = False
    was_completed = False
    dseq = 0
    with self._lock:
      st['networks'].pop(net_path, None)
      if net_path in st['network_paths']:
        st['network_paths'].remove(net_path)
      changed['Networks'] = GLib.Variant('ao', list(st['network_paths']))
      if st['current_network'] == net_path:
        st['current_network'] = '/'
        st['connecting_net_path'] = ''
        st['op_seq'] = int(st.get('op_seq', 0)) + 1
        dseq = st['op_seq']
        changed['CurrentNetwork'] = GLib.Variant('o', '/')
        if st['state'] != 'disconnected':
          was_completed = st['state'] == 'completed'
          st['state'] = 'disconnected'
          st['current_bss'] = '/'
          changed['State'] = GLib.Variant('s', 'disconnected')
          changed['CurrentBSS'] = GLib.Variant('o', '/')
          need_disconnect = True
    if need_disconnect or (dseq and self._has_pending_l3_flush(station_id)):
      self._schedule_disconnect_cleanup(station_id, dseq)
    if was_completed:
      self._ctrl_server.broadcast_event(
          station_id,
          '<3>CTRL-EVENT-DISCONNECTED reason=3 locally_generated=1',
      )
    if conn is not None:
      self._emit_iface_props_changed(conn, changed)
    if reply is not None:
      reply(GLib.Variant('()', ()))

  def _complete_network_selection(
      self,
      conn,
      station_id: str,
      st: Dict[str, object],
      net_path: str,
      expected_seq: Optional[int] = None,
  ) -> bool:
    """Validates WPA2 PSK, unlocks L2 switch, and emits State signals."""
    with self._lock:
      if expected_seq is not None and st.get('op_seq') != expected_seq:
        return False
      net_info = dict(
          st.get('networks', {}).get(net_path, {'ssid': '', 'psk': ''})
      )
      self._refresh_bsss_for_station(conn, station_id)
      station_obj = self._get_or_create_station_dict(station_id)
      bss_path = self._find_bss_path(
          st,
          target_bssid=str(net_info.get('bssid', '')),
          target_ssid=str(net_info.get('ssid', '')),
          fallback_bsss=station_obj.bsss,
      )
      bss_bssid = str(st.get('bsss', {}).get(bss_path, {}).get('bssid', ''))

    server = getattr(self.docker_manager, 'server', None)
    initial_matched_ap = None
    if server is not None:
      initial_matched_ap = _match_ap(
          server.list_aps(),
          bssid=str(net_info.get('bssid', '')) or bss_bssid,
          ssid=str(net_info.get('ssid', '')),
      )
    _, resolved_key_mgmt = _resolve_security_mode(net_info, initial_matched_ap)

    emitted_states: List[str] = []

    def on_state_change(new_state: str) -> None:
      emitted_states.append(new_state)
      with self._lock:
        if expected_seq is not None and st.get('op_seq') != expected_seq:
          return
        st['state'] = new_state
        if new_state in ('associated', 'completed'):
          st['current_bss'] = bss_path
          st['current_auth_mode'] = resolved_key_mgmt
        elif new_state == 'disconnected':
          st['current_bss'] = '/'
      if conn is not None and GLib is not None:
        props = {'State': GLib.Variant('s', new_state)}
        if new_state in ('associated', 'completed'):
          props.update({
              'CurrentBSS': GLib.Variant('o', bss_path),
              'CurrentNetwork': GLib.Variant('o', net_path),
              'CurrentAuthMode': GLib.Variant('s', resolved_key_mgmt),
          })
        elif new_state == 'disconnected':
          props['CurrentBSS'] = GLib.Variant('o', '/')
        self._emit_iface_props_changed(conn, props)

    try:
      res = self.docker_manager.connect_station_to_ap(
          station_id,
          str(net_info.get('ssid', '')),
          str(net_info.get('psk', '')),
          on_state_change=on_state_change,
          bssid=str(net_info.get('bssid', '')) or None,
      )
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.warning(
          'connect_station_to_ap(%s) raised exception: %s', station_id, exc
      )
      res = {'ok': False, 'reason': 'connect_exception', 'status_code': 1}
    if not isinstance(res, dict):
      res = {'ok': False, 'reason': 'connect_failed', 'status_code': 1}
    net_id = _net_id_from_path(net_path)
    if res.get('ok') and 'completed' in emitted_states:
      ap_info = res.get('ap') or {}
      ap_bssid = str(ap_info.get('bssid', ''))
      ap_ssid = str(ap_info.get('ssid', '') or net_info.get('ssid', ''))
      matched_ap = None
      server = getattr(self.docker_manager, 'server', None)
      if server is not None:
        matched_ap = _match_ap(
            server.list_aps(), bssid=ap_bssid, ssid=ap_ssid
        )
      _, key_mgmt = _resolve_security_mode(net_info, matched_ap)
      emit_bss_fix = False
      final_bss_path = bss_path
      with self._lock:
        if expected_seq is not None and st.get('op_seq') != expected_seq:
          return False
        self._refresh_bsss_for_station(conn, station_id)
        station_obj = self._get_or_create_station_dict(station_id)
        resolved = self._find_bss_path(
            st,
            target_bssid=ap_bssid,
            target_ssid=ap_ssid,
            fallback_bsss=station_obj.bsss,
        )
        if resolved != '/':
          final_bss_path = resolved
        if not ap_bssid:
          ap_bssid = str(
              st.get('bsss', {}).get(final_bss_path, {}).get('bssid', '')
              or '02:00:00:00:01:00'
          )
        st.update({
            'state': 'completed',
            'current_bss': final_bss_path,
            'current_auth_mode': key_mgmt,
            'assoc_status_code': 0,
            'auth_status_code': 0,
            'disconnect_reason': 0,
            'connecting_net_path': '',
        })
        emit_bss_fix = (
            final_bss_path != bss_path and conn is not None and GLib is not None
        )
      if emit_bss_fix:
        self._emit_iface_props_changed(
            conn, {'CurrentBSS': GLib.Variant('o', final_bss_path)}
        )
      self._ctrl_server.broadcast_event(
          station_id,
          f'<3>CTRL-EVENT-CONNECTED - Connection to {ap_bssid} completed'
          f' [id={net_id} id_str=]',
      )
      return False

    if res.get('ok') and 'completed' not in emitted_states:
      with self._lock:
        if expected_seq is not None and st.get('op_seq') != expected_seq:
          return False
      logger.error(
          'connect_station_to_ap reported ok but supplicant state machine'
          ' never emitted completed state for %s',
          station_id,
      )
      reason = -15
    else:
      code = int(res.get('status_code', 15))
      reason = -15 if code == 15 else -code

    with self._lock:
      if expected_seq is not None and st.get('op_seq') != expected_seq:
        return False
      st.update({
          'state': 'disconnected',
          'current_bss': '/',
          'assoc_status_code': 0,
          'disconnect_reason': reason,
          'connecting_net_path': '',
      })
    if conn is not None and GLib is not None:
      self._emit_iface_props_changed(
          conn,
          {
              'State': GLib.Variant('s', 'disconnected'),
              'CurrentBSS': GLib.Variant('o', '/'),
              'AssocStatusCode': GLib.Variant('i', 0),
              'DisconnectReason': GLib.Variant('i', reason),
          },
      )
    reason_str = str(res.get('reason', 'connect_failed')).lower()
    if (
        any(
            tok in reason_str
            for tok in ('mic', 'psk', 'auth', 'key', '4way', 'eapol')
        )
        or int(res.get('status_code', 0)) == 15
    ):
      ssid_str = str(net_info.get('ssid', ''))
      self._ctrl_server.broadcast_event(
          station_id,
          f'<3>CTRL-EVENT-SSID-TEMP-DISABLED id={net_id}'
          f' ssid="{ssid_str}" auth_failures=1 duration=10 reason=WRONG_KEY',
      )
    else:
      self._ctrl_server.broadcast_event(
          station_id, '<3>CTRL-EVENT-ASSOC-REJECT status_code=1'
      )
    return False

  def _dispatch_select_network(
      self,
      conn,
      station_id: str,
      st: _WpaStationState,
      net_path: str,
      invocation=None,
      *,
      force_async: bool = False,
      reply_fn: Optional[Callable[[object], None]] = None,
  ) -> None:
    reply = (
        reply_fn
        if reply_fn is not None
        else (invocation.return_value if invocation is not None else None)
    )
    with self._lock:
      for p, info in st.networks.items():
        info['enabled'] = p == net_path
      st.op_seq += 1
      my_seq = st.op_seq
      st.current_network = net_path
      st.connecting_net_path = net_path
      st.state = 'associating'
      st.current_bss = '/'
    if conn is not None and GLib is not None:
      self._emit_iface_props_changed(
          conn,
          {
              'State': GLib.Variant('s', 'associating'),
              'CurrentNetwork': GLib.Variant('o', net_path),
              'CurrentBSS': GLib.Variant('o', '/'),
          },
      )
    is_real_gio = (
        Gio is not None and isinstance(invocation, Gio.DBusMethodInvocation)
    )
    if force_async or is_real_gio:
      if reply is not None:
        reply(GLib.Variant('()', ()))

      def _async_task() -> None:
        if self._is_op_current(station_id, my_seq):
          self._complete_network_selection(
              conn, station_id, st, net_path, expected_seq=my_seq
          )

      self._enqueue_station_op(station_id, _async_task)
      return

    op_lock = self._get_station_op_lock(station_id)
    with op_lock:
      if self._is_op_current(station_id, my_seq):
        self._complete_network_selection(
            conn, station_id, st, net_path, expected_seq=my_seq
        )
    if reply is not None:
      reply(GLib.Variant('()', ()))

  def _dispatch_disconnect(
      self,
      conn,
      station_id: str,
      st: _WpaStationState,
      invocation=None,
      *,
      force_async: bool = False,
      reply_fn: Optional[Callable[[object], None]] = None,
  ) -> None:
    reply = (
        reply_fn
        if reply_fn is not None
        else (invocation.return_value if invocation is not None else None)
    )
    with self._lock:
      was_connected = st.state == 'completed'
      st.op_seq += 1
      dseq = st.op_seq
      st.connecting_net_path = ''
      st.state = 'disconnected'
      st.current_bss = '/'
    self._begin_station_disconnect(station_id)
    if conn is not None and GLib is not None:
      self._emit_iface_props_changed(
          conn,
          {
              'State': GLib.Variant('s', 'disconnected'),
              'CurrentBSS': GLib.Variant('o', '/'),
          },
      )
    if was_connected:
      self._ctrl_server.broadcast_event(
          station_id,
          '<3>CTRL-EVENT-DISCONNECTED reason=3 locally_generated=1',
      )
    is_real_gio = (
        Gio is not None and isinstance(invocation, Gio.DBusMethodInvocation)
    )
    if force_async or is_real_gio:
      if reply is not None:
        reply(GLib.Variant('()', ()))

      def _async_disc() -> None:
        if self._is_op_current(station_id, dseq):
          self.docker_manager.disconnect_station(
              station_id, notify_listeners=False
          )

      self._enqueue_station_op(station_id, _async_disc)
      return

    op_lock = self._get_station_op_lock(station_id)
    with op_lock:
      if self._is_op_current(station_id, dseq):
        self.docker_manager.disconnect_station(
            station_id, notify_listeners=False
        )
    if reply is not None:
      reply(GLib.Variant('()', ()))

  @staticmethod
  def _first_enabled_network_path(st: _WpaStationState) -> str:
    return next(
        (
            p
            for p in st.network_paths
            if st.networks.get(p, {}).get('enabled')
        ),
        '',
    )

  def _begin_station_disconnect(self, station_id: str) -> None:
    if callable(
        getattr(type(self.docker_manager), 'begin_station_disconnect', None)
    ):
      self.docker_manager.begin_station_disconnect(station_id)
    else:
      self.docker_manager.server.disconnect_station(station_id)

  def _has_pending_l3_flush(self, station_id: str) -> bool:
    if callable(
        getattr(type(self.docker_manager), 'has_pending_l3_flush', None)
    ):
      return bool(self.docker_manager.has_pending_l3_flush(station_id))
    return False

  def _schedule_disconnect_cleanup(self, station_id: str, dseq: int) -> None:
    self._begin_station_disconnect(station_id)
    self._enqueue_station_op(
        station_id,
        lambda: (
            self.docker_manager.disconnect_station(
                station_id, notify_listeners=False
            )
            if self._is_op_current(station_id, dseq)
            else None
        ),
    )

  @staticmethod
  def _snapshot_saved_networks(st: _WpaStationState) -> List[Dict[str, object]]:
    """Snapshots configured networks as plain-Python dicts (no GLib.Variant)."""
    snapshot: List[Dict[str, object]] = []
    for p in st.network_paths:
      info = st.networks.get(p)
      if info is None:
        continue
      entry: Dict[str, object] = {
          'ssid': '' if info.get('ssid') is None else str(info.get('ssid')),
          'psk': '' if info.get('psk') is None else str(info.get('psk')),
          'bssid': '' if info.get('bssid') is None else str(info.get('bssid')),
          'enabled': bool(info.get('enabled', False)),
      }
      for opt_key in (
          'key_mgmt',
          'proto',
          'pairwise',
          'group',
          'scan_ssid',
          'ieee80211w',
      ):
        if opt_key in info:
          entry[opt_key] = str(info[opt_key])
      snapshot.append(entry)
    return snapshot

  def _handle_method_call(
      self,
      conn: object,
      sender: str,
      obj_path: str,
      iface_name: str,
      method_name: str,
      params: object,
      invocation: object,
      *user_data: object,
  ) -> None:
    del sender, obj_path, user_data
    replied = False

    def _reply_value(val: object) -> None:
      nonlocal replied
      if invocation is not None and not replied:
        replied = True
        invocation.return_value(val)

    try:
      with self._lock:
        station_id = self._conn_station.get(id(conn), 'wifi0')
        st = self._get_or_create_station_dict(station_id)

      if iface_name == 'fi.w1.wpa_supplicant1':
        if method_name in ('GetInterface', 'CreateInterface'):
          with self._lock:
            self._refresh_bsss_for_station(conn, station_id)
          _reply_value(GLib.Variant('(o)', (WPA_IFACE_PATH,)))
          return
        _reply_value(GLib.Variant('()', ()))
        return

      if iface_name == 'fi.w1.wpa_supplicant1.Interface':
        if method_name == 'Scan':
          self._handle_scan_method(
              conn, station_id, st, invocation, params, reply_fn=_reply_value
          )
          return
        if method_name == 'AddNetwork':
          self._handle_add_network(
              conn, st, params, invocation, reply_fn=_reply_value
          )
          return
        if method_name == 'RemoveNetwork':
          self._handle_remove_network(
              conn, station_id, st, params, invocation, reply_fn=_reply_value
          )
          return
        if method_name == 'RemoveAllNetworks':
          need_disc = False
          dseq = 0
          with self._lock:
            st['networks'].clear()
            st['network_paths'].clear()
            st['current_network'] = '/'
            st['connecting_net_path'] = ''
            st['op_seq'] = int(st.get('op_seq', 0)) + 1
            dseq = st['op_seq']
            changed = {
                'Networks': GLib.Variant('ao', []),
                'CurrentNetwork': GLib.Variant('o', '/'),
            }
            if st['state'] != 'disconnected':
              st['state'] = 'disconnected'
              st['current_bss'] = '/'
              changed['State'] = GLib.Variant('s', 'disconnected')
              changed['CurrentBSS'] = GLib.Variant('o', '/')
              need_disc = True
          if need_disc or self._has_pending_l3_flush(station_id):
            self._schedule_disconnect_cleanup(station_id, dseq)
          self._emit_iface_props_changed(conn, changed)
          _reply_value(GLib.Variant('()', ()))
          return
        if method_name == 'SelectNetwork':
          net_path = params.unpack()[0]
          self._dispatch_select_network(
              conn, station_id, st, net_path, invocation, reply_fn=_reply_value
          )
          return
        if method_name == 'Disconnect':
          self._dispatch_disconnect(
              conn, station_id, st, invocation, reply_fn=_reply_value
          )
          return
        if method_name == 'SaveConfig':
          with self._lock:
            st.saved_networks = self._snapshot_saved_networks(st)
      _reply_value(GLib.Variant('()', ()))
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.exception(
          'Unhandled error in D-Bus method %s.%s', iface_name, method_name
      )
      if invocation is not None and not replied:
        replied = True
        if callable(getattr(invocation, 'return_dbus_error', None)):
          invocation.return_dbus_error(
              'org.freedesktop.DBus.Error.Failed', str(exc)
          )

  def _handle_ctrl_command(self, station_id: str, cmd_line: str) -> str:
    """Executes a wpa_supplicant ctrl_iface command against shared state."""
    stripped = cmd_line.strip()
    if not stripped:
      return 'UNKNOWN COMMAND\n'
    parts = stripped.split(None, 3)
    verb = parts[0].upper()

    if verb == 'PING':
      return 'PONG\n'

    if verb in ('STATUS', 'STATUS-NO_EVENTS', 'STATUS-VERBOSE'):
      return self._ctrl_status(station_id)

    if verb == 'SIGNAL_POLL':
      return self._ctrl_signal_poll(station_id)

    if verb == 'SCAN':
      with self._lock:
        conn = self._conns.get(station_id)
        st = self._get_or_create_station_dict(station_id)
        bss_paths = self._refresh_bsss_for_station(conn, station_id)
        st.scanning = True
      if conn is not None and GLib is not None:
        self._emit_iface_props_changed(
            conn,
            {
                'BSSs': GLib.Variant('ao', bss_paths),
                'Scanning': GLib.Variant('b', True),
            },
        )
      self._schedule_scan_done(conn, station_id)
      return 'OK\n'

    if verb == 'SCAN_RESULTS':
      return self._ctrl_scan_results(station_id)

    if verb == 'ADD_NETWORK':
      with self._lock:
        conn = self._conns.get(station_id)
        st = self._get_or_create_station_dict(station_id)
        net_path = self._create_network_entry_locked(conn, st, enabled=False)
        net_paths = list(st.network_paths)
      if conn is not None and GLib is not None:
        self._emit_iface_props_changed(
            conn, {'Networks': GLib.Variant('ao', net_paths)}
        )
      return f'{_net_id_from_path(net_path)}\n'

    if verb == 'SET_NETWORK':
      return self._ctrl_set_network(station_id, parts)

    if verb == 'GET_NETWORK':
      return self._ctrl_get_network(station_id, parts)

    if verb == 'ENABLE_NETWORK':
      return self._ctrl_enable_network(station_id, parts)

    if verb == 'DISABLE_NETWORK':
      return self._ctrl_disable_network(station_id, parts)

    if verb == 'SELECT_NETWORK':
      return self._ctrl_select_network(station_id, parts)

    if verb == 'REMOVE_NETWORK':
      return self._ctrl_remove_network(station_id, parts)

    if verb == 'LIST_NETWORKS':
      return self._ctrl_list_networks(station_id)

    if verb == 'DISCONNECT':
      with self._lock:
        conn = self._conns.get(station_id)
        st = self._get_or_create_station_dict(station_id)
      self._dispatch_disconnect(conn, station_id, st, force_async=True)
      return 'OK\n'

    if verb in ('REASSOCIATE', 'RECONNECT'):
      return self._ctrl_reassociate(station_id)

    if verb == 'SAVE_CONFIG':
      with self._lock:
        st = self._get_or_create_station_dict(station_id)
        st.saved_networks = self._snapshot_saved_networks(st)
      return 'OK\n'

    if verb == 'SET' and len(parts) >= 3 and parts[1].lower() == 'country':
      code = parts[2].strip().upper()
      if len(code) != 2 or not code.isalpha():
        return 'FAIL\n'
      with self._lock:
        st = self._get_or_create_station_dict(station_id)
        st.country = code
      return 'OK\n'

    if verb == 'GET' and len(parts) >= 2 and parts[1].lower() == 'country':
      with self._lock:
        st = self._get_or_create_station_dict(station_id)
        return f'{st.country}\n'

    return 'UNKNOWN COMMAND\n'

  def _ctrl_signal_poll(self, station_id: str) -> str:
    server = self.docker_manager.server
    with self._lock:
      st = self._get_or_create_station_dict(station_id)
      if st.state.lower() != 'completed':
        return 'FAIL\n'
      bss_info = st.bsss.get(st.current_bss, {})
      net_info = st.networks.get(st.current_network, {})
      cur_bssid = str(bss_info.get('bssid') or net_info.get('bssid') or '')
      cur_ssid = str(net_info.get('ssid') or bss_info.get('ssid') or '')
      freq = int(bss_info.get('frequency', 2437))
    rssi = -45
    if server is not None:
      try:
        matched_ap = _match_ap(
            server.list_aps(), bssid=cur_bssid, ssid=cur_ssid
        )
        if matched_ap is not None:
          rssi = int(server.scan_signal_dbm(station_id, matched_ap))
          freq = int(getattr(matched_ap, 'frequency', freq))
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug('SIGNAL_POLL lookup failed: %s', exc)
    return (
        f'RSSI={rssi}\n'
        'LINKSPEED=72\n'
        'NOISE=9999\n'
        f'FREQUENCY={freq}\n'
    )

  def _ctrl_status(self, station_id: str) -> str:
    server = self.docker_manager.server
    server_st = server.get_station(station_id) if server is not None else None
    with self._lock:
      st = self._get_or_create_station_dict(station_id)
      state_key = st.state.lower()
      if state_key == 'disconnected' and st.scanning:
        wpa_state = 'SCANNING'
      else:
        wpa_state = _CTRL_STATE_MAP.get(state_key, st.state.upper())
      cur_bss = st.current_bss
      cur_net = st.current_network
      bss_info = st.bsss.get(cur_bss, {})
      net_info = st.networks.get(cur_net, {})
      lines = []
      if state_key in (
          'associated',
          '4way_handshake',
          'group_handshake',
          'completed',
      ):
        bssid = str(
            bss_info.get('bssid')
            or (server_st.associated_bssid if server_st else '')
        )
        ssid = str(
            net_info.get('ssid')
            or bss_info.get('ssid')
            or (server_st.associated_ssid if server_st else '')
        )
        freq = int(bss_info.get('frequency', 2437))
        if bssid:
          lines.append(f'bssid={bssid}')
        lines.append(f'freq={freq}')
        if ssid:
          lines.append(f'ssid={ssid}')
        if cur_net and cur_net != '/':
          lines.append(f'id={_net_id_from_path(cur_net)}')
        matched_ap = None
        if server is not None:
          matched_ap = _match_ap(
              server.list_aps(), bssid=bssid, ssid=ssid
          )
        pairwise, key_mgmt = _resolve_security_mode(net_info, matched_ap)
        lines.extend([
            'mode=station',
            f'pairwise_cipher={pairwise}',
            f'group_cipher={pairwise}',
            f'key_mgmt={key_mgmt}',
        ])
      lines.append(f'wpa_state={wpa_state}')
      if (
          server_st is not None
          and server_st.ipv4_addr
          and state_key == 'completed'
      ):
        lines.append(f'ip_address={server_st.ipv4_addr}')
      if server_st is not None and server_st.mac_addr:
        lines.append(f'address={server_st.mac_addr}')
      return '\n'.join(lines) + '\n'

  def _ctrl_scan_results(self, station_id: str) -> str:
    server = self.docker_manager.server
    ap_by_bssid = {}
    if server is not None:
      ap_by_bssid = {str(ap.bssid).lower(): ap for ap in server.list_aps()}
    with self._lock:
      conn = self._conns.get(station_id)
      st = self._get_or_create_station_dict(station_id)
      self._refresh_bsss_for_station(conn, station_id)
      rows = ['bssid / frequency / signal level / flags / ssid']
      for bpath in st.bss_paths:
        info = st.bsss.get(bpath, {})
        bssid = str(info.get('bssid', ''))
        freq = int(info.get('frequency', 2437))
        sig = int(info.get('signal', -40))
        ssid = str(info.get('ssid', ''))
        ap_obj = ap_by_bssid.get(bssid.lower())
        flags = (
            _ap_scan_flags(ap_obj)
            if ap_obj is not None
            else '[WPA2-PSK-CCMP][ESS]'
        )
        rows.append(f'{bssid}\t{freq}\t{sig}\t{flags}\t{ssid}')
      return '\n'.join(rows) + '\n'

  def _ctrl_set_network(self, station_id: str, parts: List[str]) -> str:
    if len(parts) < 4:
      return 'FAIL\n'
    net_id, var_name, raw_val = parts[1], parts[2].lower(), parts[3]
    net_path = f'{WPA_IFACE_PATH}/Networks/{net_id}'
    with self._lock:
      st = self._get_or_create_station_dict(station_id)
      net_entry = st.networks.get(net_path)
      if net_entry is None:
        return 'FAIL\n'
      props = net_entry.setdefault('properties', {})
      if var_name == 'ssid':
        ssid_val = decode_wpa_ssid(raw_val)
        if ssid_val is None:
          return 'FAIL\n'
        net_entry['ssid'] = ssid_val
        if GLib is not None:
          try:
            props['ssid'] = GLib.Variant('s', f'"{ssid_val}"')
          except (TypeError, UnicodeEncodeError):
            pass
      elif var_name in ('psk', 'sae_password'):
        if is_raw_hex_pmk(raw_val):
          return 'FAIL\n'
        psk_val = _unquote_string(raw_val)
        net_entry['psk'] = psk_val
        if GLib is not None:
          props['psk'] = GLib.Variant('s', f'"{psk_val}"')
      elif var_name == 'bssid':
        val = raw_val.strip().lower()
        net_entry['bssid'] = '' if val == 'any' else val
      elif var_name == 'disabled':
        net_entry['enabled'] = raw_val.strip() == '0'
      elif var_name in (
          'key_mgmt',
          'proto',
          'pairwise',
          'group',
          'scan_ssid',
          'ieee80211w',
          'priority',
      ):
        clean_val = _unquote_string(raw_val)
        net_entry[var_name] = clean_val
        if var_name == 'key_mgmt' and clean_val.upper() == 'NONE':
          net_entry['psk'] = ''
        if GLib is not None:
          props[var_name] = GLib.Variant('s', clean_val)
      else:
        return 'FAIL\n'
    return 'OK\n'

  def _ctrl_get_network(self, station_id: str, parts: List[str]) -> str:
    if len(parts) < 3:
      return 'FAIL\n'
    net_id, var_name = parts[1].strip(), parts[2].strip().lower()
    net_path = f'{WPA_IFACE_PATH}/Networks/{net_id}'
    with self._lock:
      st = self._get_or_create_station_dict(station_id)
      net_entry = st.networks.get(net_path)
      if net_entry is None:
        return 'FAIL\n'
      if var_name == 'ssid':
        return f'"{net_entry.get("ssid", "")}"\n'
      if var_name == 'key_mgmt':
        return f'{net_entry.get("key_mgmt", "WPA-PSK")}\n'
    return 'FAIL\n'

  def _ctrl_disable_network(self, station_id: str, parts: List[str]) -> str:
    if len(parts) < 2:
      return 'FAIL\n'
    target = parts[1].strip()
    changed_paths: List[str] = []
    iface_changed: Dict[str, object] = {}
    need_disc = False
    was_completed = False
    dseq = 0
    with self._lock:
      conn = self._conns.get(station_id)
      st = self._get_or_create_station_dict(station_id)
      if target.lower() == 'all':
        for p in st.network_paths:
          if p in st.networks:
            st.networks[p]['enabled'] = False
            changed_paths.append(p)
      else:
        net_path = f'{WPA_IFACE_PATH}/Networks/{target}'
        if net_path not in st.networks:
          return 'FAIL\n'
        st.networks[net_path]['enabled'] = False
        changed_paths.append(net_path)
      if st.current_network in changed_paths and st.state != 'disconnected':
        was_completed = st.state == 'completed'
        st.op_seq += 1
        dseq = st.op_seq
        st.connecting_net_path = ''
        st.state = 'disconnected'
        st.current_bss = '/'
        if GLib is not None:
          iface_changed['State'] = GLib.Variant('s', 'disconnected')
          iface_changed['CurrentBSS'] = GLib.Variant('o', '/')
        need_disc = True
    if need_disc or (dseq and self._has_pending_l3_flush(station_id)):
      self._schedule_disconnect_cleanup(station_id, dseq)
    if was_completed:
      self._ctrl_server.broadcast_event(
          station_id,
          '<3>CTRL-EVENT-DISCONNECTED reason=3 locally_generated=1',
      )
    if conn is not None and GLib is not None:
      for p in changed_paths:
        self._emit_obj_props_changed(
            conn,
            p,
            'fi.w1.wpa_supplicant1.Network',
            {'Enabled': GLib.Variant('b', False)},
        )
      if iface_changed:
        self._emit_iface_props_changed(conn, iface_changed)
    return 'OK\n'

  def _ctrl_enable_network(self, station_id: str, parts: List[str]) -> str:
    if len(parts) < 2:
      return 'FAIL\n'
    target = parts[1].strip()
    changed_paths: List[str] = []
    with self._lock:
      conn = self._conns.get(station_id)
      st = self._get_or_create_station_dict(station_id)
      if target.lower() == 'all':
        for p in st.network_paths:
          if p in st.networks:
            st.networks[p]['enabled'] = True
            changed_paths.append(p)
      else:
        net_path = f'{WPA_IFACE_PATH}/Networks/{target}'
        if net_path not in st.networks:
          return 'FAIL\n'
        st.networks[net_path]['enabled'] = True
        changed_paths.append(net_path)
    if conn is not None and GLib is not None:
      for p in changed_paths:
        self._emit_obj_props_changed(
            conn,
            p,
            'fi.w1.wpa_supplicant1.Network',
            {'Enabled': GLib.Variant('b', True)},
        )
    return 'OK\n'

  def _ctrl_select_network(self, station_id: str, parts: List[str]) -> str:
    if len(parts) < 2:
      return 'FAIL\n'
    target = parts[1].strip()
    with self._lock:
      conn = self._conns.get(station_id)
      st = self._get_or_create_station_dict(station_id)
      if target.lower() == 'any':
        net_path = self._first_enabled_network_path(st)
        if not net_path:
          return 'FAIL\n'
      else:
        net_path = f'{WPA_IFACE_PATH}/Networks/{target}'
        if net_path not in st.networks:
          return 'FAIL\n'
    self._dispatch_select_network(
        conn, station_id, st, net_path, force_async=True
    )
    return 'OK\n'

  def _ctrl_remove_network(self, station_id: str, parts: List[str]) -> str:
    if len(parts) < 2:
      return 'FAIL\n'
    target = parts[1].strip()
    changed: Dict[str, object] = {}
    need_disc = False
    was_completed = False
    dseq = 0
    with self._lock:
      conn = self._conns.get(station_id)
      st = self._get_or_create_station_dict(station_id)
      if target.lower() == 'all':
        removed = list(st.network_paths)
        st.networks.clear()
        st.network_paths.clear()
      else:
        net_path = f'{WPA_IFACE_PATH}/Networks/{target}'
        if net_path not in st.networks:
          return 'FAIL\n'
        st.networks.pop(net_path, None)
        if net_path in st.network_paths:
          st.network_paths.remove(net_path)
        removed = [net_path]
      if GLib is not None:
        changed['Networks'] = GLib.Variant('ao', list(st.network_paths))
      if st.current_network in removed:
        st.current_network = '/'
        st.connecting_net_path = ''
        st.op_seq += 1
        dseq = st.op_seq
        if GLib is not None:
          changed['CurrentNetwork'] = GLib.Variant('o', '/')
        if st.state != 'disconnected':
          was_completed = st.state == 'completed'
          st.state = 'disconnected'
          st.current_bss = '/'
          if GLib is not None:
            changed['State'] = GLib.Variant('s', 'disconnected')
            changed['CurrentBSS'] = GLib.Variant('o', '/')
          need_disc = True
    if need_disc or (dseq and self._has_pending_l3_flush(station_id)):
      self._schedule_disconnect_cleanup(station_id, dseq)
    if was_completed:
      self._ctrl_server.broadcast_event(
          station_id,
          '<3>CTRL-EVENT-DISCONNECTED reason=3 locally_generated=1',
      )
    if conn is not None and changed:
      self._emit_iface_props_changed(conn, changed)
    return 'OK\n'

  def _ctrl_list_networks(self, station_id: str) -> str:
    with self._lock:
      st = self._get_or_create_station_dict(station_id)
      rows = ['network id / ssid / bssid / flags']
      for p in st.network_paths:
        info = st.networks.get(p)
        if info is None:
          continue
        nid = _net_id_from_path(p)
        ssid = str(info.get('ssid', ''))
        bssid = str(info.get('bssid', '')) or 'any'
        if p == st.current_network and st.state == 'completed':
          flags = '[CURRENT]'
        elif not info.get('enabled', False):
          flags = '[DISABLED]'
        else:
          flags = ''
        rows.append(f'{nid}\t{ssid}\t{bssid}\t{flags}')
      return '\n'.join(rows) + '\n'

  def _ctrl_reassociate(self, station_id: str) -> str:
    with self._lock:
      conn = self._conns.get(station_id)
      st = self._get_or_create_station_dict(station_id)
      target_path = ''
      if st.current_network in st.networks and st.networks[
          st.current_network
      ].get('enabled', False):
        target_path = st.current_network
      else:
        target_path = self._first_enabled_network_path(st)
      if not target_path:
        return 'OK\n'
      if st.connecting_net_path == target_path and st.state in (
          'associating',
          'authenticating',
          'associated',
          '4way_handshake',
          'group_handshake',
      ):
        return 'OK\n'
    self._dispatch_select_network(
        conn, station_id, st, target_path, force_async=True
    )
    return 'OK\n'

  def _get_interface_property(
      self, conn, station_id: str, st: Dict[str, object], prop_name: str
  ):
    if prop_name == 'BSSs':
      self._refresh_bsss_for_station(conn, station_id)
      return GLib.Variant('ao', list(st['bss_paths']))
    prop_map = {
        'State': ('s', str(st['state'])),
        'Scanning': ('b', bool(st['scanning'])),
        'CurrentBSS': ('o', str(st['current_bss'])),
        'CurrentNetwork': ('o', str(st['current_network'])),
        'CurrentAuthMode': ('s', str(st['current_auth_mode'])),
        'Networks': ('ao', list(st['network_paths'])),
        'DisconnectReason': ('i', int(st['disconnect_reason'])),
        'AuthStatusCode': ('i', int(st['auth_status_code'])),
        'AssocStatusCode': ('i', int(st['assoc_status_code'])),
    }
    if prop_name in prop_map:
      vtype, vval = prop_map[prop_name]
      return GLib.Variant(vtype, vval)
    return None

  def _get_bss_property(
      self, st: Dict[str, object], obj_path: str, prop_name: str
  ):
    if obj_path not in st['bsss']:
      return None
    bss_info = st['bsss'][obj_path]
    ssid = str(bss_info.get('ssid', ''))
    bssid = str(bss_info.get('bssid', ''))
    bssid_bytes = _parse_bssid_bytes(bssid)
    bss_map = {
        'SSID': ('ay', list(ssid.encode('utf-8'))),
        'BSSID': ('ay', bssid_bytes),
        'Frequency': ('q', int(bss_info.get('frequency', 2437))),
        'Signal': ('n', int(bss_info.get('signal', -40))),
        'Rates': ('au', [54000000, 48000000, 36000000, 24000000]),
        'WPA': ('a{sv}', {'KeyMgmt': GLib.Variant('as', ['wpa-psk'])}),
        'RSN': ('a{sv}', {'KeyMgmt': GLib.Variant('as', ['wpa-psk'])}),
        'WPS': ('a{sv}', {}),
    }
    if prop_name in bss_map:
      vtype, vval = bss_map[prop_name]
      return GLib.Variant(vtype, vval)
    return None

  def _get_network_property(
      self, st: Dict[str, object], obj_path: str, prop_name: str
  ):
    net_info = st['networks'].get(obj_path, {})
    if prop_name == 'Enabled':
      return GLib.Variant('b', bool(net_info.get('enabled', True)))
    if prop_name == 'Properties':
      default_props = {
          'ssid': GLib.Variant('s', '""'),
          'key_mgmt': GLib.Variant('s', 'WPA-PSK'),
      }
      return GLib.Variant('a{sv}', net_info.get('properties', default_props))
    return None

  def _handle_get_property(
      self,
      conn: object,
      sender: str,
      obj_path: str,
      iface_name: str,
      prop_name: str,
      *user_data: object,
  ) -> object:
    del sender, user_data
    try:
      with self._lock:
        station_id = self._conn_station.get(id(conn), 'wifi0')
        st = self._get_or_create_station_dict(station_id)
        if iface_name == 'fi.w1.wpa_supplicant1' and prop_name == 'Interfaces':
          return GLib.Variant('ao', [WPA_IFACE_PATH])
        if iface_name == 'fi.w1.wpa_supplicant1.Interface':
          return self._get_interface_property(
              conn, station_id, st, str(prop_name)
          )
        if iface_name == 'fi.w1.wpa_supplicant1.BSS':
          return self._get_bss_property(st, obj_path, str(prop_name))
        if iface_name == 'fi.w1.wpa_supplicant1.Network':
          return self._get_network_property(st, obj_path, str(prop_name))
        return None
    except Exception:  # pylint: disable=broad-exception-caught
      logger.exception(
          'Unhandled error in D-Bus GetProperty %s.%s', iface_name, prop_name
      )
      return None

  def _handle_set_property(
      self,
      conn: object,
      sender: str,
      obj_path: str,
      iface_name: str,
      prop_name: str,
      value: object,
      *user_data: object,
  ) -> bool:
    del sender, user_data
    try:
      with self._lock:
        station_id = self._conn_station.get(id(conn), 'wifi0')
        st = self._get_or_create_station_dict(station_id)
        if (
            iface_name == 'fi.w1.wpa_supplicant1.Network'
            and prop_name == 'Enabled'
            and obj_path in st['networks']
        ):
          st['networks'][obj_path]['enabled'] = bool(value.unpack())
        return True
    except Exception:  # pylint: disable=broad-exception-caught
      logger.exception(
          'Unhandled error in D-Bus SetProperty %s.%s', iface_name, prop_name
      )
      return False


class _RemoteVirtualWiFiClient:
  """Client proxy talking to an external VirtualWiFiServer over control_port."""

  def __init__(
      self,
      host: str,
      control_port: int,
      mgmt_port: int = 0,
      data_port: int = 0,
  ):
    self.host = str(host)
    self.control_port = int(control_port)
    self.mgmt_port = int(mgmt_port)
    self.data_port = int(data_port)

  def _rpc(self, payload: Dict[str, Any]) -> Dict[str, Any]:
    with socket.create_connection(
        (self.host, self.control_port), timeout=3.0
    ) as sock:
      sock.sendall((json.dumps(payload) + '\n').encode('utf-8'))
      with sock.makefile('r', encoding='utf-8') as reader:
        line = reader.readline()
      if not line:
        return {'ok': False, 'reason': 'control_socket_eof'}
      return json.loads(line)

  def add_ap_registered_callback(self, _cb) -> None:
    return None

  def remove_ap_registered_callback(self, _cb) -> None:
    return None

  def list_aps(self) -> List[VirtualWiFiApState]:
    resp = self._rpc({'cmd': 'list_aps'})
    aps: List[VirtualWiFiApState] = []
    for ap_dict in resp.get('aps', []):
      if not isinstance(ap_dict, dict):
        continue
      aps.append(
          VirtualWiFiApState(
              ap_id=str(ap_dict.get('ap_id', 'ap0')),
              ssid=str(ap_dict.get('ssid', '')),
              psk='',
              bssid=str(ap_dict.get('bssid', '02:00:00:00:01:00')),
              frequency=int(ap_dict.get('frequency', 2437)),
              channel=int(ap_dict.get('channel', 6)),
              signal=int(ap_dict.get('signal', -40)),
              security=str(ap_dict.get('security', 'WPA2-PSK')),
              ipv4_addr=str(ap_dict.get('ipv4_addr', '10.0.1.1')),
              ipv6_addr=str(ap_dict.get('ipv6_addr', 'fd11:22::1')),
          )
      )
    return aps

  def scan_signal_dbm(self, _station_id: str, ap: VirtualWiFiApState) -> int:
    return int(getattr(ap, 'signal', -40))

  def register_ap(
      self,
      ssid: str,
      psk: str,
      ap_id: Optional[str] = None,
      *,
      frequency: int = 2437,
      channel: int = 6,
      signal_dbm: int = -40,
  ) -> VirtualWiFiApState:
    req: Dict[str, Any] = {
        'cmd': 'register_ap',
        'ssid': ssid,
        'psk': psk,
        'frequency': frequency,
        'channel': channel,
        'signal': signal_dbm,
    }
    if ap_id is not None:
      req['ap_id'] = ap_id
    resp = self._rpc(req)
    ap_dict = resp.get('ap', {}) if isinstance(resp, dict) else {}
    return VirtualWiFiApState(
        ap_id=str(ap_dict.get('ap_id', ap_id or 'ap0')),
        ssid=str(ap_dict.get('ssid', ssid)),
        psk='',
        bssid=str(ap_dict.get('bssid', '02:00:00:00:01:00')),
        frequency=int(ap_dict.get('frequency', frequency)),
        channel=int(ap_dict.get('channel', channel)),
        signal=int(ap_dict.get('signal', signal_dbm)),
    )

  def register_station(
      self,
      station_id: str,
      ifname: str = 'wlan0',
      mac_addr: Optional[str] = None,
      *,
      ipv4_addr: str = '',
      ipv6_addr: str = '',
      is_ap_bridge: bool = False,
  ) -> VirtualWiFiStationState:
    del ifname
    req: Dict[str, Any] = {
        'cmd': 'register_station',
        'station_id': station_id,
        'ipv4_addr': ipv4_addr,
        'ipv6_addr': ipv6_addr,
        'is_ap_bridge': bool(is_ap_bridge),
    }
    if mac_addr:
      req['mac_addr'] = mac_addr
    resp = self._rpc(req)
    st_dict = resp.get('station', {}) if isinstance(resp, dict) else {}
    return self._station_from_dict(station_id, st_dict)

  def get_station(self, station_id: str) -> Optional[VirtualWiFiStationState]:
    resp = self._rpc({'cmd': 'get_state', 'station_id': station_id})
    if not resp.get('ok'):
      return None
    st_dict = resp.get('station', {})
    if not isinstance(st_dict, dict) or not st_dict:
      return None
    return self._station_from_dict(station_id, st_dict)

  def disconnect_station(self, station_id: str) -> Dict[str, Any]:
    return self._rpc({'cmd': 'disconnect_station', 'station_id': station_id})

  def unregister_station(self, station_id: str) -> None:
    try:
      self.disconnect_station(station_id)
    except OSError as exc:
      logger.debug(
          'Ignoring remote disconnect failure for %s: %s', station_id, exc
      )

  @staticmethod
  def _station_from_dict(
      station_id: str, st_dict: Dict[str, Any]
  ) -> VirtualWiFiStationState:
    valid_fields = {f.name for f in fields(VirtualWiFiStationState)}
    filtered = {k: v for k, v in st_dict.items() if k in valid_fields}
    filtered.setdefault('station_id', station_id)
    return VirtualWiFiStationState(**filtered)


def _can_reach_control_port(
    host: str, port: int, timeout_s: float = 0.5
) -> bool:
  """Returns True if an existing VirtualWiFiServer answers on (host, port)."""
  if port <= 0:
    return False
  try:
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
      sock.sendall(b'{"cmd": "list_aps"}\n')
      with sock.makefile('r', encoding='utf-8') as reader:
        line = reader.readline()
      if not line:
        return False
      parsed = json.loads(line)
      return isinstance(parsed, dict) and bool(parsed.get('ok'))
  except Exception:  # pylint: disable=broad-exception-caught
    return False


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
  """Parses CLI arguments for the standalone wpa_supplicant1 D-Bus service."""
  parser = argparse.ArgumentParser(
      description=(
          'Standalone Cirque virtual fi.w1.wpa_supplicant1 D-Bus daemon.'
      )
  )
  parser.add_argument(
      '--dbus-address',
      default='',
      help=(
          'Target D-Bus address (defaults to DBUS_SYSTEM_BUS_ADDRESS or'
          ' unix:path=/var/run/dbus/system_bus_socket).'
      ),
  )
  parser.add_argument(
      '--station-id',
      default='matter-sta',
      help='Virtual Wi-Fi station ID (default: matter-sta).',
  )
  parser.add_argument(
      '--mac-addr',
      default='02:00:00:00:03:01',
      help='Station MAC address (default: 02:00:00:00:03:01).',
  )
  parser.add_argument(
      '--ssid',
      default='',
      help='Optional virtual AP SSID to pre-register for Wi-Fi scans.',
  )
  parser.add_argument(
      '--psk',
      default='',
      help='Optional WPA2 PSK for the pre-registered virtual AP.',
  )
  parser.add_argument(
      '--wifi-host',
      default='127.0.0.1',
      help=(
          'VirtualWiFiServer bind or remote host (default: 127.0.0.1;'
          " pass '0.0.0.0' to bind externally or an external host to attach)."
      ),
  )
  parser.add_argument(
      '--wifi-control-port',
      type=int,
      default=0,
      help='VirtualWiFiServer control port (default: 0).',
  )
  parser.add_argument(
      '--wifi-mgmt-port',
      type=int,
      default=0,
      help='VirtualWiFiServer management port (default: 0).',
  )
  parser.add_argument(
      '--wifi-data-port',
      type=int,
      default=0,
      help='VirtualWiFiServer L2 data port (default: 0).',
  )
  parser.add_argument(
      '--disable-virtual-dhcp',
      action='store_true',
      help=(
          'Disable the embedded VirtualDhcpServer (e.g. when bridged to'
          ' virtual_ap dnsmasq).'
      ),
  )
  parser.add_argument(
      '--runtime-dir',
      default='',
      help='Optional runtime directory for virtual Wi-Fi sockets.',
  )
  parser.add_argument(
      '--ctrl-socket',
      default='',
      help=(
          'Optional POSIX wpa_supplicant UNIX SOCK_DGRAM control socket path '
          'backed by the same VirtualWiFiServer station.'
      ),
  )
  parser.add_argument(
      '--log-level',
      default='INFO',
      help='Python logging level (default: INFO).',
  )
  return parser.parse_args(argv)


def _wait_for_bus_name_owner(
    conn, bus_name: str, timeout_s: float = 3.0
) -> bool:
  """Waits until `bus_name` has an owner on the D-Bus connection."""
  if conn is None or GLib is None:
    return False
  deadline = time.monotonic() + timeout_s
  while time.monotonic() < deadline:
    try:
      res = conn.call_sync(
          'org.freedesktop.DBus',
          '/org/freedesktop/DBus',
          'org.freedesktop.DBus',
          'NameHasOwner',
          GLib.Variant('(s)', (bus_name,)),
          GLib.VariantType('(b)'),
          0,
          500,
          None,
      )
      if res is not None and bool(res.unpack()[0]):
        return True
    except (getattr(GLib, 'Error', OSError), OSError) as exc:
      logger.debug('NameHasOwner(%s) check failed: %s', bus_name, exc)
    time.sleep(0.05)
  return False


def main(argv: Optional[Sequence[str]] = None) -> int:
  """CLI entrypoint owning `fi.w1.wpa_supplicant1` on the target D-Bus bus."""
  args = parse_args(argv)
  logging.basicConfig(
      level=getattr(logging, str(args.log_level).upper(), logging.INFO),
      format='%(asctime)s %(name)s %(levelname)s %(message)s',
  )
  dbus_addr = (
      args.dbus_address.strip()
      or os.environ.get('DBUS_SYSTEM_BUS_ADDRESS', '').strip()
      or 'unix:path=/var/run/dbus/system_bus_socket'
  )

  temp_runtime_dir = ''
  runtime_dir = args.runtime_dir.strip()
  if not runtime_dir:
    temp_runtime_dir = tempfile.mkdtemp(prefix='cirque_wpa_dbus_')
    runtime_dir = temp_runtime_dir

  server: Optional[VirtualWiFiServer] = None
  manager: Optional[DockerVirtualWiFiManager] = None
  service: Optional[WpaSupplicantDbusService] = None
  stop_event = threading.Event()

  def _handle_signal(_signum, _frame):
    stop_event.set()

  prev_sigint = signal.getsignal(signal.SIGINT)
  prev_sigterm = signal.getsignal(signal.SIGTERM)
  signal.signal(signal.SIGINT, _handle_signal)
  signal.signal(signal.SIGTERM, _handle_signal)

  try:
    wifi_host = str(args.wifi_host).strip() or '127.0.0.1'
    wifi_control_port = int(args.wifi_control_port)
    wifi_mgmt_port = int(args.wifi_mgmt_port)
    wifi_data_port = int(args.wifi_data_port)

    attach_as_client = False
    if wifi_host not in ('0.0.0.0', '::') and (
        wifi_control_port > 0 or wifi_data_port > 0
    ):
      if wifi_host not in ('127.0.0.1', 'localhost', '::1'):
        attach_as_client = True
      elif wifi_control_port > 0 and _can_reach_control_port(
          wifi_host, wifi_control_port
      ):
        attach_as_client = True

    if attach_as_client:
      if wifi_control_port <= 0 or wifi_data_port <= 0:
        logger.error(
            'Client mode requires positive --wifi-control-port and'
            ' --wifi-data-port (got %d, %d)',
            wifi_control_port,
            wifi_data_port,
        )
        return 1
      server_or_client = _RemoteVirtualWiFiClient(
          host=wifi_host,
          control_port=wifi_control_port,
          mgmt_port=wifi_mgmt_port,
          data_port=wifi_data_port,
      )
      enable_virtual_dhcp = False
      enable_virtual_ra = False
    else:
      server = VirtualWiFiServer(
          host=wifi_host,
          control_port=wifi_control_port,
          mgmt_port=wifi_mgmt_port,
          data_port=wifi_data_port,
      )
      server.start()
      server_or_client = server
      enable_virtual_dhcp = not bool(args.disable_virtual_dhcp)
      enable_virtual_ra = True

    if args.ssid:
      server_or_client.register_ap(args.ssid, args.psk)
    manager = DockerVirtualWiFiManager(
        server=server_or_client,
        runtime_dir=runtime_dir,
        enable_virtual_dhcp=enable_virtual_dhcp,
        enable_virtual_ra=enable_virtual_ra,
    )
    manager.register_station(
        args.station_id, idx=0, is_ap=False, mac_addr=args.mac_addr
    )
    service = WpaSupplicantDbusService(manager)
    if not service.start() or not service.attach_bus_address(
        args.station_id, dbus_addr
    ):
      logger.error(
          'Failed to start fi.w1.wpa_supplicant1 service on %s', dbus_addr
      )
      return 1
    conn = service._conns.get(args.station_id)
    owned = _wait_for_bus_name_owner(
        conn, 'fi.w1.wpa_supplicant1', timeout_s=3.0
    )
    ctrl_socket_path = str(args.ctrl_socket).strip()
    if ctrl_socket_path:
      ctrl_dir = os.path.dirname(ctrl_socket_path) or runtime_dir
      ctrl_ifname = os.path.basename(ctrl_socket_path) or 'wlan0'
      service.attach_ctrl_iface(
          args.station_id,
          ctrl_dir,
          ifname=ctrl_ifname,
          chmod_dir=False if os.path.exists(ctrl_dir) else None,
      )
    print(
        json.dumps({
            'status': 'running',
            'bus_name': 'fi.w1.wpa_supplicant1',
            'owned': owned,
            'station_id': args.station_id,
            'object_path': WPA_ROOT_PATH,
            'dbus_address': dbus_addr,
            'ctrl_socket': ctrl_socket_path,
            'wifi_host': wifi_host,
            'control_port': server_or_client.control_port,
            'mgmt_port': server_or_client.mgmt_port,
            'data_port': server_or_client.data_port,
            'mode': 'client' if attach_as_client else 'server',
        }),
        flush=True,
    )
    while not stop_event.is_set():
      stop_event.wait(0.25)
    return 0
  finally:
    signal.signal(signal.SIGINT, prev_sigint)
    signal.signal(signal.SIGTERM, prev_sigterm)
    if service is not None:
      service.stop()
    if manager is not None:
      manager.stop_all()
    if server is not None:
      server.stop()
    if temp_runtime_dir:
      shutil.rmtree(temp_runtime_dir, ignore_errors=True)


if __name__ == '__main__':
  sys.exit(main())
