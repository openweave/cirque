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
"""Virtual Bluetooth LE Controller state machine over H4 and Link Layer PHY."""

import logging
import struct
import threading
import time
from typing import Callable, Dict, List, Optional, Tuple

from cirque.virtual_bt.hci_h4 import (
    AdvertisingSetState,
    H4Packet,
    H4PacketType,
    HciOpcode,
    MAX_EXTENDED_ADV_DATA_LEN,
    MAX_SUPPORTED_ADV_SETS,
    STATUS_ONLY_HCI_OPCODES,
    VirtualControllerState,
    bdaddr_bytes_to_str,
    build_command_complete_event,
    build_command_status_event,
    build_disconnection_complete_event,
    build_le_advertising_report_event,
    build_le_connection_complete_event,
    build_le_connection_update_complete_event,
    build_le_enhanced_connection_complete_event,
    build_le_extended_advertising_report_event,
    build_le_read_remote_features_complete_event,
    build_number_of_completed_packets_event,
    build_read_remote_version_info_complete_event,
    build_static_hci_reply,
    controller_state_to_dict,
)
from cirque.virtual_bt.link_layer import (
    LinkLayerFrame,
    LinkLayerHub,
    LinkLayerPduType,
)

logger = logging.getLogger('VirtualBtController')


class VirtualBluetoothController:
  """Emulates a Bluetooth LE Controller over H4 and Link Layer PHY."""

  def __init__(
      self,
      controller_id: str,
      bd_addr: str,
      phy_hub: LinkLayerHub,
      local_name: str = 'CirqueVirtualBT',
      acl_mtu: int = 1024,
      acl_max_pkt: int = 16,
      sco_mtu: int = 64,
      sco_max_pkt: int = 8,
      manufacturer_id: int = 0x00E0,
  ):
    self.state = VirtualControllerState(
        controller_id=controller_id,
        bd_addr=bd_addr.upper(),
        local_name=local_name,
        acl_mtu=acl_mtu,
        acl_max_pkt=acl_max_pkt,
        sco_mtu=sco_mtu,
        sco_max_pkt=sco_max_pkt,
        manufacturer_id=manufacturer_id,
    )
    self.phy_hub = phy_hub
    self._lock = threading.RLock()
    self._h4_sinks: List[Callable[[bytes], None]] = []
    self._next_handle: int = 0x0040
    self._peer_to_handle: Dict[str, int] = {}
    # Host-to-controller ACL fragments (PB=0b01) pending a full L2CAP PDU.
    self._acl_rx_reassembly: Dict[int, bytearray] = {}
    self._adv_thread: Optional[threading.Thread] = None
    self._adv_stop_event = threading.Event()
    self.dedicated_hci_port: int = 0
    self._pcap_writer = None
    self.phy_hub.register_local_endpoint(self.state.bd_addr, self.on_phy_frame)

  @property
  def pcap_writer(self):
    return self._pcap_writer

  def set_pcap_writer(self, writer) -> None:
    with self._lock:
      self._pcap_writer = writer

  def _effective_bd_addr(self) -> str:
    with self._lock:
      if (
          self.state.own_addr_type == 0x01
          and self.state.random_addr
          and self.state.random_addr != '00:00:00:00:00:00'
      ):
        return self.state.random_addr.upper()
      return self.state.bd_addr.upper()

  def _all_registered_random_addrs(self) -> List[str]:
    with self._lock:
      random_addr = self.state.random_addr
      adv_rand_addrs = [s.random_addr for s in self.state.adv_sets.values()]
      conn_local_addrs = [
          str(c.get('local_bd_addr', ''))
          for c in self.state.connections.values()
      ]
    addrs: List[str] = []
    bd_upper = self.state.bd_addr.upper()
    for candidate in (random_addr, *adv_rand_addrs, *conn_local_addrs):
      addr_upper = candidate.upper()
      if (
          addr_upper
          and addr_upper != '00:00:00:00:00:00'
          and addr_upper != bd_upper
          and addr_upper not in addrs
      ):
        addrs.append(addr_upper)
    return addrs

  def _unregister_unused_random_addr(self, addr: str) -> None:
    addr_upper = addr.upper()
    if (
        not addr_upper
        or addr_upper == '00:00:00:00:00:00'
        or addr_upper == self.state.bd_addr.upper()
    ):
      return
    with self._lock:
      still_used = (
          self.state.random_addr.upper() == addr_upper
          or any(
              s.random_addr.upper() == addr_upper
              for s in self.state.adv_sets.values()
          )
          or any(
              str(c.get('local_bd_addr', '')).upper() == addr_upper
              for c in self.state.connections.values()
          )
      )
    if not still_used:
      self.phy_hub.unregister_local_endpoint(addr_upper)

  def _effective_adv_set_addr(self, adv_set: AdvertisingSetState) -> str:
    if adv_set.own_addr_type == 0x01:
      if adv_set.random_addr and adv_set.random_addr != '00:00:00:00:00:00':
        return adv_set.random_addr.upper()
      return self._effective_bd_addr()
    return self.state.bd_addr.upper()

  def _get_active_adv_sets(self) -> List[Tuple[str, int, bytes, bytes]]:
    """Returns active (src_addr, addr_type, adv_data, scan_rsp_data) tuples."""
    with self._lock:
      active: List[Tuple[str, int, bytes, bytes]] = []
      for adv_set in self.state.adv_sets.values():
        if adv_set.enabled:
          active.append((
              self._effective_adv_set_addr(adv_set),
              adv_set.own_addr_type,
              adv_set.adv_data,
              adv_set.scan_rsp_data,
          ))
      if not active and self.state.adv_enabled:
        active.append((
            self._effective_bd_addr(),
            self.state.own_addr_type,
            self.state.adv_data,
            self.state.scan_rsp_data,
        ))
      return active

  def close(self) -> None:
    self._adv_stop_event.set()
    self.phy_hub.unregister_local_endpoint(self.state.bd_addr)
    for addr in self._all_registered_random_addrs():
      if addr != self.state.bd_addr.upper():
        self.phy_hub.unregister_local_endpoint(addr)
    if self._pcap_writer is not None:
      self._pcap_writer.close()
      self._pcap_writer = None

  def add_h4_sink(self, sink: Callable[[bytes], None]) -> None:
    with self._lock:
      self._h4_sinks.append(sink)

  def remove_h4_sink(self, sink: Callable[[bytes], None]) -> None:
    with self._lock:
      if sink in self._h4_sinks:
        self._h4_sinks.remove(sink)

  def emit_h4(self, packet: H4Packet) -> None:
    """Serializes `packet` and dispatches it to all registered H4 TCP sinks."""
    raw = packet.to_bytes()
    if self._pcap_writer is not None:
      # Direction 1 = Controller to Host (Received by Host)
      self._pcap_writer.write_frame(struct.pack('!I', 1) + raw)
    # Snapshot `_h4_sinks` under lock and invoke callbacks outside lock so a
    # disconnecting TCP client can safely call `remove_h4_sink()` without
    # deadlocking against an incoming PHY frame.
    with self._lock:
      if packet.packet_type in (H4PacketType.EVENT, H4PacketType.ACL_DATA):
        self.state.tx_packets += 1
      sinks = list(self._h4_sinks)
    for sink in sinks:
      try:
        sink(raw)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning('Error dispatching H4 packet to sink: %s', exc)

  def broadcast_advertising_once(self) -> None:
    """Broadcasts ADV_IND frames for all enabled advertising sets onto PHY."""
    active_sets = self._get_active_adv_sets()
    if not active_sets:
      return
    for src_addr, addr_type, adv_payload, _ in active_sets:
      self.phy_hub.transmit(
          LinkLayerFrame(
              pdu_type=LinkLayerPduType.ADV_IND.value,
              src_bd_addr=src_addr,
              dst_bd_addr='FF:FF:FF:FF:FF:FF',
              src_addr_type=addr_type,
              payload_hex=adv_payload.hex(),
          )
      )

  def _adv_beacon_loop(self) -> None:
    """Periodically rebroadcasts `ADV_IND` while advertising is enabled.

    This ensures a Central controller that enables scanning *after* the
    Peripheral called `LE_Set_Advertising_Enable(1)` still discovers the
    peripheral without waiting for an explicit `SCAN_REQ`.
    """
    while not self._adv_stop_event.is_set():
      if not self._get_active_adv_sets():
        break
      self.broadcast_advertising_once()
      self._adv_stop_event.wait(0.8)

  def _start_adv_beacon_loop(self) -> None:
    if self._adv_thread and self._adv_thread.is_alive():
      return
    self._adv_stop_event.clear()
    self._adv_thread = threading.Thread(
        target=self._adv_beacon_loop, daemon=True
    )
    self._adv_thread.start()

  def process_h4_packet(self, packet: H4Packet) -> None:
    """Processes an incoming H4 packet from the Host over the HCI TCP channel."""
    if self._pcap_writer is not None:
      # Direction 0 = Host to Controller (Sent by Host)
      self._pcap_writer.write_frame(struct.pack('!I', 0) + packet.to_bytes())
    with self._lock:
      if packet.packet_type in (H4PacketType.COMMAND, H4PacketType.ACL_DATA):
        self.state.rx_packets += 1
    if packet.packet_type == H4PacketType.COMMAND:
      self._handle_hci_command(packet.payload)
    elif packet.packet_type == H4PacketType.ACL_DATA:
      self._handle_hci_acl_data(packet.payload)

  def reset_state(self) -> None:
    """Clears controller advertising, scanning, initiation, filter, and links."""
    with self._lock:
      old_rand = self.state.random_addr
      old_set_addrs = [
          s.random_addr for s in self.state.adv_sets.values() if s.random_addr
      ]
      old_conn_addrs = [
          str(c.get('local_bd_addr', ''))
          for c in self.state.connections.values()
          if c.get('local_bd_addr')
      ]
      self.state.random_addr = ''
      self.state.adv_sets.clear()
      self.state.adv_enabled = False
      self.state.scan_enabled = False
      self.state.initiating = False
      self.state.initiating_params.clear()
      self.state.filter_accept_list.clear()
      self.state.connections.clear()
      self._peer_to_handle.clear()
      self._acl_rx_reassembly.clear()
      self._next_handle = 0x0040
    for addr in {a for a in (old_rand, *old_set_addrs, *old_conn_addrs) if a}:
      self._unregister_unused_random_addr(addr)

  def _handle_info_or_baseband_command(
      self, opcode: int, params: bytes
  ) -> bool:
    """Handles informational, baseband, and LE capability read HCI opcodes."""
    if opcode == HciOpcode.RESET:
      self.reset_state()
      self.emit_h4(build_command_complete_event(opcode, 0x00))
      return True
    if opcode == HciOpcode.READ_LOCAL_EXT_FEATURES:
      page = params[0] if params else 0
      if page == 0:
        ext_feats = bytes([0, 0, 0, 0, 0x60, 0, 0x08, 0x80])
      elif page == 1:
        host_byte = 0x01 | (0x02 if self.state.le_host_support else 0x00)
        ext_feats = bytes([host_byte, 0, 0, 0, 0, 0, 0, 0])
      else:
        ext_feats = bytes(8)
      self.emit_h4(
          build_command_complete_event(
              opcode, 0x00, struct.pack('<BB8s', page, 1, ext_feats)
          )
      )
      return True
    reply = build_static_hci_reply(opcode, self.state)
    if reply is not None:
      self.emit_h4(build_command_complete_event(opcode, 0x00, reply))
      return True
    if opcode == HciOpcode.SET_EVENT_MASK and len(params) >= 8:
      self.state.event_mask = params[:8]
    elif opcode == HciOpcode.WRITE_LOCAL_NAME:
      self.state.local_name = params.split(b'\x00', 1)[0].decode(
          'utf-8', errors='ignore'
      )
    elif opcode == HciOpcode.WRITE_LE_HOST_SUPPORT and params:
      self.state.le_host_support = params[0]
    elif opcode == HciOpcode.LE_SET_EVENT_MASK and len(params) >= 8:
      self.state.le_event_mask = params[:8]
    elif opcode not in (
        HciOpcode.SET_EVENT_MASK,
        HciOpcode.WRITE_EXTENDED_INQUIRY_RESPONSE,
        HciOpcode.WRITE_LE_HOST_SUPPORT,
        HciOpcode.LE_SET_EVENT_MASK,
    ):
      return False
    self.emit_h4(build_command_complete_event(opcode, 0x00))
    return True

  def _get_or_create_adv_set(
      self, handle: int
  ) -> Optional[AdvertisingSetState]:
    adv_set = self.state.adv_sets.get(handle)
    if adv_set is not None:
      return adv_set
    if len(self.state.adv_sets) >= MAX_SUPPORTED_ADV_SETS:
      return None
    adv_set = AdvertisingSetState(handle=handle)
    self.state.adv_sets[handle] = adv_set
    return adv_set

  def _update_extended_adv_buffer(
      self, handle: int, op: int, chunk: bytes, attr_name: str
  ) -> int:
    """Updates adv_data or scan_rsp_data on handle with length validation."""
    with self._lock:
      existing = self.state.adv_sets.get(handle)
      base = getattr(existing, attr_name) if existing is not None else b''
      if op in (0x01, 0x03):
        new_data = chunk
      elif op in (0x00, 0x02):
        new_data = base + chunk
      elif op == 0x04:
        new_data = base
      else:
        return 0x12
      if len(new_data) > MAX_EXTENDED_ADV_DATA_LEN:
        return 0x07
      adv_set = self._get_or_create_adv_set(handle)
      if adv_set is None:
        return 0x07
      setattr(adv_set, attr_name, new_data)
      if handle == 0:
        setattr(self.state, attr_name, new_data)
      return 0x00

  def _handle_le_adv_or_scan_command(self, opcode: int, params: bytes) -> bool:
    """Handles LE advertising and scanning configuration HCI opcodes."""
    if opcode == HciOpcode.LE_SET_RANDOM_ADDRESS and len(params) >= 6:
      new_rand = bdaddr_bytes_to_str(params[:6]).upper()
      with self._lock:
        old_rand = self.state.random_addr.upper()
        self.state.random_addr = new_rand
      self._unregister_unused_random_addr(old_rand)
      if new_rand and new_rand != '00:00:00:00:00:00':
        self.phy_hub.register_local_endpoint(new_rand, self.on_phy_frame)
    elif opcode == HciOpcode.LE_SET_ADVERTISING_SET_RANDOM_ADDRESS:
      if len(params) < 7:
        self.emit_h4(build_command_complete_event(opcode, 0x12))
        return True
      handle = params[0]
      new_rand = bdaddr_bytes_to_str(params[1:7]).upper()
      old_addrs: List[str] = []
      with self._lock:
        adv_set = self._get_or_create_adv_set(handle)
        if adv_set is not None:
          if adv_set.random_addr:
            old_addrs.append(adv_set.random_addr.upper())
          if handle == 0 and self.state.random_addr:
            old_addrs.append(self.state.random_addr.upper())
          adv_set.random_addr = new_rand
          if handle == 0:
            self.state.random_addr = new_rand
      if adv_set is None:
        self.emit_h4(build_command_complete_event(opcode, 0x07))
        return True
      for old_addr in set(old_addrs):
        self._unregister_unused_random_addr(old_addr)
      if new_rand and new_rand != '00:00:00:00:00:00':
        self.phy_hub.register_local_endpoint(new_rand, self.on_phy_frame)
    elif opcode == HciOpcode.LE_SET_ADVERTISING_PARAMETERS:
      if len(params) < 15:
        self.emit_h4(build_command_complete_event(opcode, 0x12))
        return True
      with self._lock:
        self.state.adv_params = params
        # Byte 5 of LE_Set_Advertising_Parameters is Own_Address_Type.
        self.state.own_addr_type = params[5]
    elif opcode == HciOpcode.LE_SET_EXTENDED_ADVERTISING_PARAMETERS:
      if len(params) < 25:
        self.emit_h4(
            build_command_complete_event(opcode, 0x12, struct.pack('<b', 0))
        )
        return True
      handle = params[0]
      own_addr_type = params[10]
      with self._lock:
        adv_set = self._get_or_create_adv_set(handle)
        if adv_set is not None:
          adv_set.adv_params = params
          adv_set.own_addr_type = own_addr_type
          if handle == 0:
            self.state.adv_params = params
            self.state.own_addr_type = own_addr_type
      if adv_set is None:
        self.emit_h4(
            build_command_complete_event(opcode, 0x07, struct.pack('<b', 0))
        )
        return True
      # Core Spec Vol 4 Part E 7.8.53: returns Status + Selected_Tx_Power (1B).
      self.emit_h4(
          build_command_complete_event(opcode, 0x00, struct.pack('<b', 0))
      )
      return True
    elif opcode == HciOpcode.LE_SET_ADVERTISING_DATA:
      if len(params) >= 1:
        with self._lock:
          self.state.adv_data = params[1 : 1 + min(params[0], len(params) - 1)]
    elif opcode == HciOpcode.LE_SET_EXTENDED_ADVERTISING_DATA:
      if len(params) < 4:
        self.emit_h4(build_command_complete_event(opcode, 0x12))
        return True
      handle, op, _frag_pref, data_len = (
          params[0],
          params[1],
          params[2],
          params[3],
      )
      if data_len > MAX_EXTENDED_ADV_DATA_LEN:
        self.emit_h4(build_command_complete_event(opcode, 0x07))
        return True
      chunk = params[4 : 4 + min(data_len, len(params) - 4)]
      status = self._update_extended_adv_buffer(handle, op, chunk, 'adv_data')
      if status != 0x00:
        self.emit_h4(build_command_complete_event(opcode, status))
        return True
    elif opcode == HciOpcode.LE_SET_SCAN_RESPONSE_DATA:
      if len(params) >= 1:
        with self._lock:
          self.state.scan_rsp_data = params[
              1 : 1 + min(params[0], len(params) - 1)
          ]
    elif opcode == HciOpcode.LE_SET_EXTENDED_SCAN_RESPONSE_DATA:
      if len(params) < 4:
        self.emit_h4(build_command_complete_event(opcode, 0x12))
        return True
      handle, op, _frag_pref, data_len = (
          params[0],
          params[1],
          params[2],
          params[3],
      )
      if data_len > MAX_EXTENDED_ADV_DATA_LEN:
        self.emit_h4(build_command_complete_event(opcode, 0x07))
        return True
      chunk = params[4 : 4 + min(data_len, len(params) - 4)]
      status = self._update_extended_adv_buffer(
          handle, op, chunk, 'scan_rsp_data'
      )
      if status != 0x00:
        self.emit_h4(build_command_complete_event(opcode, status))
        return True
    elif opcode == HciOpcode.LE_REMOVE_ADV_SET:
      if len(params) < 1:
        self.emit_h4(build_command_complete_event(opcode, 0x12))
        return True
      handle = params[0]
      old_rand = ''
      with self._lock:
        removed = self.state.adv_sets.pop(handle, None)
        if removed is not None:
          old_rand = removed.random_addr
          if handle == 0 and self.state.random_addr.upper() == old_rand.upper():
            self.state.random_addr = ''
        self.state.adv_enabled = any(
            s.enabled for s in self.state.adv_sets.values()
        )
      if old_rand:
        self._unregister_unused_random_addr(old_rand)
    elif opcode == HciOpcode.LE_CLEAR_ADV_SETS:
      with self._lock:
        old_addrs = [
            s.random_addr for s in self.state.adv_sets.values() if s.random_addr
        ]
        set_zero = self.state.adv_sets.get(0)
        if (
            set_zero is not None
            and set_zero.random_addr
            and self.state.random_addr.upper() == set_zero.random_addr.upper()
        ):
          self.state.random_addr = ''
        self.state.adv_sets.clear()
        self.state.adv_enabled = False
      for addr in old_addrs:
        self._unregister_unused_random_addr(addr)
    elif opcode in (
        HciOpcode.LE_SET_SCAN_PARAMETERS,
        HciOpcode.LE_SET_EXTENDED_SCAN_PARAMETERS,
    ):
      if params:
        self.state.scan_type = params[0]
    elif opcode in (
        HciOpcode.LE_SET_ADVERTISING_ENABLE,
        HciOpcode.LE_SET_EXTENDED_ADVERTISING_ENABLE,
        HciOpcode.LE_SET_SCAN_ENABLE,
        HciOpcode.LE_SET_EXTENDED_SCAN_ENABLE,
    ):
      return self._handle_le_enable_toggle(opcode, params)
    elif opcode != HciOpcode.LE_SET_RANDOM_ADDRESS:
      return False
    self.emit_h4(build_command_complete_event(opcode, 0x00))
    return True

  def _handle_le_enable_toggle(self, opcode: int, params: bytes) -> bool:
    """Handles LE advertising or scan enable/disable HCI commands."""
    enable = bool(params[0]) if params else False
    is_adv = opcode in (
        HciOpcode.LE_SET_ADVERTISING_ENABLE,
        HciOpcode.LE_SET_EXTENDED_ADVERTISING_ENABLE,
    )
    any_adv_enabled = False
    status = 0x00
    with self._lock:
      if opcode == HciOpcode.LE_SET_EXTENDED_ADVERTISING_ENABLE:
        if len(params) < 2:
          status = 0x12
        else:
          num_sets = params[1]
          if len(params) < 2 + num_sets * 4 or (enable and num_sets == 0):
            status = 0x12
          elif not enable and num_sets == 0:
            for adv_set in self.state.adv_sets.values():
              adv_set.enabled = False
          else:
            handles = [params[2 + i * 4] for i in range(num_sets)]
            new_handles = {
                h for h in handles if h not in self.state.adv_sets
            }
            if (
                len(self.state.adv_sets) + len(new_handles)
                > MAX_SUPPORTED_ADV_SETS
            ):
              status = 0x07
            else:
              for handle in handles:
                adv_set = self._get_or_create_adv_set(handle)
                if adv_set is not None:
                  adv_set.enabled = enable
        if status == 0x00:
          any_adv_enabled = any(s.enabled for s in self.state.adv_sets.values())
          self.state.adv_enabled = any_adv_enabled
      elif is_adv:
        self.state.adv_enabled = enable
        any_adv_enabled = enable
      else:
        self.state.scan_enabled = enable
        self.state.extended_scan = (
            opcode == HciOpcode.LE_SET_EXTENDED_SCAN_ENABLE
        )
    self.emit_h4(build_command_complete_event(opcode, status))
    if status != 0x00:
      return True
    if is_adv and any_adv_enabled:
      self.broadcast_advertising_once()
      self._start_adv_beacon_loop()
    elif not is_adv and enable:
      # When scanning starts, broadcast an immediate SCAN_REQ onto the virtual
      # PHY so any already-advertising peripherals respond immediately with
      # ADV_IND + optional SCAN_RSP.
      self.phy_hub.transmit(
          LinkLayerFrame(
              pdu_type=LinkLayerPduType.SCAN_REQ.value,
              src_bd_addr=self._effective_bd_addr(),
              dst_bd_addr='FF:FF:FF:FF:FF:FF',
              src_addr_type=self.state.own_addr_type,
          )
      )
    return True

  def _handle_le_create_conn(self, opcode: int, params: bytes) -> None:
    """Parses LE_Create_Connection parameters and transmits CONNECT_IND.

    Per Bluetooth Core Spec Vol 4, Part E, Section 7.8.12 and Section 7.8.64:
      1. `LE_Create_Connection` (0x200D) / `LE_Extended_Create_Connection` (0x2043)
      2. If Initiator_Filter_Policy == 0x01, the Filter Accept List is used and
         the Peer_Address / Peer_Address_Type parameters are ignored by the host.
      3. Controller immediately replies with `HCI_Command_Status (0x0F)` (`status=0x00`).
      4. If target peer is known or present in Filter Accept List, transmits `CONNECT_IND`.
      5. Once the peripheral replies with `CONNECT_RSP`, both sides emit connection complete event.
    """
    if opcode == HciOpcode.LE_CREATE_CONNECTION and len(params) >= 12:
      filter_policy = params[4]
      peer_type, peer_addr = params[5], bdaddr_bytes_to_str(params[6:12]).upper()
      interval = (
          struct.unpack_from('<H', params, 13)[0] if len(params) >= 15 else 24
      )
      latency = (
          struct.unpack_from('<H', params, 17)[0] if len(params) >= 19 else 0
      )
      timeout = (
          struct.unpack_from('<H', params, 19)[0] if len(params) >= 21 else 500
      )
    elif len(params) >= 9:
      # LE_Extended_Create_Connection (0x2043) places Initiator_Filter_Policy at
      # byte 0, Own_Address_Type at byte 1, Peer_Address_Type at byte 2,
      # and Peer_Address at bytes 3..9.
      filter_policy = params[0]
      peer_type, peer_addr = params[2], bdaddr_bytes_to_str(params[3:9]).upper()
      interval, latency, timeout = 0x0018, 0x0000, 0x01F4
    else:
      self.emit_h4(build_command_status_event(opcode, 0x12))
      return

    # When Filter Accept List is active (filter_policy == 0x01), resolve target
    # peer address from filter_accept_list if already added by host.
    if filter_policy == 0x01:
      with self._lock:
        if self.state.filter_accept_list:
          first_addr = next(iter(self.state.filter_accept_list))
          peer_addr = first_addr
          peer_type = self.state.filter_accept_list[first_addr]

    direct_connect = bool(peer_addr and peer_addr != '00:00:00:00:00:00')
    with self._lock:
      self.state.extended_conn = (
          opcode == HciOpcode.LE_EXTENDED_CREATE_CONNECTION
      )
      self.state.initiating = not direct_connect
      self.state.initiating_params = {
          'filter_policy': filter_policy,
          'peer_addr': peer_addr,
          'peer_type': peer_type,
          'interval': interval,
          'latency': latency,
          'timeout': timeout,
      }
    self.emit_h4(build_command_status_event(opcode, 0x00))

    if direct_connect:
      self.phy_hub.transmit(
          LinkLayerFrame(
              pdu_type=LinkLayerPduType.CONNECT_IND.value,
              src_bd_addr=self._effective_bd_addr(),
              dst_bd_addr=peer_addr,
              src_addr_type=self.state.own_addr_type,
              dst_addr_type=peer_type,
              conn_interval=interval,
              conn_latency=latency,
              supervision_timeout=timeout,
          )
      )

  def _handle_le_conn_command(self, opcode: int, params: bytes) -> bool:
    """Handles LE connection, disconnection, and RSSI HCI opcodes."""
    if opcode in (
        HciOpcode.LE_CREATE_CONNECTION,
        HciOpcode.LE_EXTENDED_CREATE_CONNECTION,
    ):
      self._handle_le_create_conn(opcode, params)
      return True
    if opcode == HciOpcode.LE_CLEAR_FILTER_ACCEPT_LIST:
      with self._lock:
        self.state.filter_accept_list.clear()
      self.emit_h4(build_command_complete_event(opcode, 0x00))
      return True
    if opcode == HciOpcode.LE_ADD_DEVICE_TO_FILTER_ACCEPT_LIST:
      if len(params) >= 7:
        addr_type = params[0]
        addr = bdaddr_bytes_to_str(params[1:7]).upper()
        with self._lock:
          self.state.filter_accept_list[addr] = addr_type
      self.emit_h4(build_command_complete_event(opcode, 0x00))
      return True
    if opcode == HciOpcode.LE_REMOVE_DEVICE_FROM_FILTER_ACCEPT_LIST:
      if len(params) >= 7:
        addr = bdaddr_bytes_to_str(params[1:7]).upper()
        with self._lock:
          self.state.filter_accept_list.pop(addr, None)
      self.emit_h4(build_command_complete_event(opcode, 0x00))
      return True
    if opcode == HciOpcode.LE_CREATE_CONNECTION_CANCEL:
      with self._lock:
        self.state.initiating = False
      self.emit_h4(build_command_complete_event(opcode, 0x00))
      return True
    if opcode == HciOpcode.LE_READ_REMOTE_FEATURES:
      if len(params) < 2:
        self.emit_h4(build_command_status_event(opcode, 0x12))
        return True
      handle = struct.unpack_from('<H', params, 0)[0]
      self.emit_h4(build_command_status_event(opcode, 0x00))
      self.emit_h4(build_le_read_remote_features_complete_event(handle))
      return True
    if opcode == HciOpcode.READ_REMOTE_VERSION_INFO:
      if len(params) < 2:
        self.emit_h4(build_command_status_event(opcode, 0x12))
        return True
      handle = struct.unpack_from('<H', params, 0)[0]
      self.emit_h4(build_command_status_event(opcode, 0x00))
      self.emit_h4(build_read_remote_version_info_complete_event(handle))
      return True
    if opcode == HciOpcode.LE_CONNECTION_UPDATE:
      if len(params) < 10:
        self.emit_h4(build_command_status_event(opcode, 0x12))
        return True
      handle = struct.unpack_from('<H', params, 0)[0]
      interval_min = struct.unpack_from('<H', params, 2)[0]
      latency = struct.unpack_from('<H', params, 6)[0]
      timeout = struct.unpack_from('<H', params, 8)[0]
      self.emit_h4(build_command_status_event(opcode, 0x00))
      self.emit_h4(
          build_le_connection_update_complete_event(
              handle,
              conn_interval=interval_min,
              conn_latency=latency,
              supervision_timeout=timeout,
          )
      )
      return True
    if opcode == HciOpcode.DISCONNECT:
      handle, reason = (
          struct.unpack_from('<HB', params, 0)
          if len(params) >= 3
          else (0x0040, 0x13)
      )
      self.emit_h4(build_command_status_event(opcode, 0x00))
      with self._lock:
        conn = self.state.connections.pop(handle, None)
        peer_addr = str(conn.get('peer_bd_addr', '')) if conn else ''
        local_addr = str(conn.get('local_bd_addr', '')) if conn else ''
        self._peer_to_handle.pop(peer_addr, None)
        self._acl_rx_reassembly.pop(handle, None)
        if not self.state.connections:
          self._next_handle = 0x0040
      if peer_addr:
        self.phy_hub.transmit(
            LinkLayerFrame(
                pdu_type=LinkLayerPduType.LL_TERMINATE_IND.value,
                src_bd_addr=local_addr or self._effective_bd_addr(),
                dst_bd_addr=peer_addr,
                reason=reason,
            )
        )
      if local_addr:
        self._unregister_unused_random_addr(local_addr)
      self.emit_h4(build_disconnection_complete_event(handle, reason, 0x00))
      return True
    if opcode == HciOpcode.READ_RSSI:
      handle = (
          struct.unpack_from('<H', params, 0)[0] if len(params) >= 2 else 0x0040
      )
      with self._lock:
        conn = self.state.connections.get(handle)
        peer_addr = str(conn.get('peer_bd_addr', '')) if conn else ''
      rssi = (
          self.phy_hub.get_rssi(peer_addr, self.state.bd_addr)
          if peer_addr
          else -45
      )
      self.emit_h4(
          build_command_complete_event(
              opcode, 0x00, struct.pack('<Hb', handle, rssi)
          )
      )
      return True
    if opcode == HciOpcode.LE_SET_DATA_LENGTH:
      # Vol 4 Part E 7.8.33: the Command Complete carries Status and
      # Connection_Handle. The virtual link already runs at the maximum
      # 251-octet / 2120 us payload that LE_Read_Maximum_Data_Length reports,
      # so the request never changes the effective length and no
      # LE_Data_Length_Change event follows.
      handle = struct.unpack_from('<H', params, 0)[0] if len(params) >= 2 else 0
      if len(params) < 6:
        status = 0x12
      else:
        with self._lock:
          status = 0x00 if handle in self.state.connections else 0x02
      self.emit_h4(
          build_command_complete_event(
              opcode, status, struct.pack('<H', handle)
          )
      )
      return True
    return False

  def _handle_hci_command(self, payload: bytes) -> None:
    if len(payload) < 3:
      return
    opcode, param_len = struct.unpack_from('<HB', payload, 0)
    params = payload[3 : 3 + param_len]
    for handler in (
        self._handle_info_or_baseband_command,
        self._handle_le_adv_or_scan_command,
        self._handle_le_conn_command,
    ):
      if handler(opcode, params):
        return
    ogf = opcode >> 10
    if ogf == 0x3F:
      # Vendor-Specific Command (VSC): return Unknown HCI Command (0x01) so
      # the host stack knows this controller implements no proprietary VSCs
      # (for example the Android LE_Get_Vendor_Capabilities command 0xFD53).
      self.emit_h4(build_command_complete_event(opcode, 0x01))
      return
    if opcode in STATUS_ONLY_HCI_OPCODES:
      # SIMULATION-DISCLOSURE: these configuration commands return only a
      # Status. They are acknowledged with Success without changing
      # controller state; the BR/EDR ones configure a transport this LE-only
      # controller does not implement, and the LE ones (default PHY, default
      # data length, resolving list, RPA timeout) have no observable effect
      # on the virtual link layer.
      self.emit_h4(build_command_complete_event(opcode, 0x00))
      return
    # Core Spec Vol 1 Part F, error code 0x01: the controller does not
    # implement the opcode. Answering Unknown HCI Command instead of a
    # fabricated Success keeps the host informed and the capture honest.
    logger.warning(
        'Rejecting unimplemented HCI opcode 0x%04x with Unknown HCI Command',
        opcode,
    )
    self.emit_h4(build_command_complete_event(opcode, 0x01))

  def _update_acl_att_stats(self, payload: bytes) -> None:
    if len(payload) < 9:
      return
    _, cid = struct.unpack_from('<HH', payload, 4)
    if cid != 0x0004:
      return
    opcode = payload[8]
    if opcode in (0x12, 0x52):
      self.state.att_write_packets += 1
    elif opcode == 0x1D:
      self.state.att_indication_packets += 1

  def _handle_hci_acl_data(self, payload: bytes) -> None:
    if len(payload) < 4:
      return
    handle_flags, data_len = struct.unpack_from('<HH', payload, 0)
    handle = handle_flags & 0x0FFF
    pb_flag = (handle_flags >> 12) & 0x03
    data = payload[4 : 4 + data_len]
    with self._lock:
      self.state.acl_tx_packets += 1
      conn = self.state.connections.get(handle)
      peer_addr = str(conn['peer_bd_addr']) if conn else None
      local_addr = str(conn.get('local_bd_addr', '')) if conn else ''
      if pb_flag == 0x01:  # Continuing fragment (Vol 4 Part E 5.4.2).
        buf = self._acl_rx_reassembly.get(handle)
        if buf is None:
          data = b''  # Continuation without a start fragment: drop.
        else:
          buf.extend(data)
          data = bytes(buf)
      else:
        # Start fragment (PB=0b00 or 0b10): replace any stale partial buffer.
        self._acl_rx_reassembly.pop(handle, None)
      l2cap_pdu = None
      if len(data) >= 4:
        l2cap_len = struct.unpack_from('<H', data, 0)[0]
        if len(data) >= 4 + l2cap_len:
          l2cap_pdu = data[: 4 + l2cap_len]
          self._acl_rx_reassembly.pop(handle, None)
        else:
          self._acl_rx_reassembly[handle] = bytearray(data)
      elif data:
        # Buffer < 4-byte start/partial fragments until L2CAP header completes.
        self._acl_rx_reassembly[handle] = bytearray(data)
      if l2cap_pdu is not None:
        self._update_acl_att_stats(payload[:4] + l2cap_pdu)
    self.emit_h4(build_number_of_completed_packets_event(handle, 1))
    if peer_addr and l2cap_pdu is not None:
      self.phy_hub.transmit(
          LinkLayerFrame(
              pdu_type=LinkLayerPduType.LL_DATA.value,
              src_bd_addr=local_addr or self._effective_bd_addr(),
              dst_bd_addr=peer_addr,
              payload_hex=l2cap_pdu.hex(),
          )
      )

  def _allocate_connection(
      self,
      peer_bd_addr: str,
      peer_addr_type: int,
      role: int,
      local_bd_addr: Optional[str] = None,
      local_addr_type: Optional[int] = None,
  ) -> int:
    with self._lock:
      peer_upper = peer_bd_addr.upper()
      bound_addr = (local_bd_addr or self._effective_bd_addr()).upper()
      bound_type = (
          self.state.own_addr_type
          if local_addr_type is None
          else local_addr_type
      )
      if peer_upper in self._peer_to_handle:
        handle = self._peer_to_handle[peer_upper]
        conn = self.state.connections.get(handle)
        if conn is not None:
          conn['local_bd_addr'] = bound_addr
          conn['local_addr_type'] = bound_type
        return handle
      if not self.state.connections:
        self._next_handle = 0x0040
      handle = self._next_handle
      self._next_handle += 1
      self.state.connections[handle] = {
          'handle': handle,
          'peer_bd_addr': peer_upper,
          'peer_addr_type': peer_addr_type,
          'local_bd_addr': bound_addr,
          'local_addr_type': bound_type,
          'role': role,
          'connected_at': time.time(),
      }
      self._peer_to_handle[peer_upper] = handle
      return handle

  def _on_phy_adv_or_scan(self, frame: LinkLayerFrame) -> bool:
    """Processes ADV_IND, SCAN_REQ, and SCAN_RSP frames from the PHY."""
    pdu = frame.pdu_type
    if pdu in (LinkLayerPduType.ADV_IND.value, LinkLayerPduType.SCAN_RSP.value):
      with self._lock:
        scanning, active = self.state.scan_enabled, self.state.scan_type == 0x01
        initiating = getattr(self.state, 'initiating', False)
        init_params = dict(getattr(self.state, 'initiating_params', {}))
        filter_list = dict(self.state.filter_accept_list)
      if initiating and pdu == LinkLayerPduType.ADV_IND.value and init_params:
        match = False
        target_addr = init_params.get('peer_addr', '')
        target_type = init_params.get('peer_type', frame.src_addr_type)
        if init_params.get('filter_policy') == 0x01:
          if frame.src_bd_addr.upper() in filter_list:
            match = True
            target_addr = frame.src_bd_addr.upper()
            target_type = filter_list[target_addr]
        elif target_addr and target_addr == frame.src_bd_addr.upper():
          match = True
        if match:
          with self._lock:
            self.state.initiating = False
          self.phy_hub.transmit(
              LinkLayerFrame(
                  pdu_type=LinkLayerPduType.CONNECT_IND.value,
                  src_bd_addr=self._effective_bd_addr(),
                  dst_bd_addr=target_addr,
                  src_addr_type=self.state.own_addr_type,
                  dst_addr_type=target_type,
                  conn_interval=init_params.get('interval', 24),
                  conn_latency=init_params.get('latency', 0),
                  supervision_timeout=init_params.get('timeout', 500),
              )
          )
      if scanning:
        ev_type = 0x00 if pdu == LinkLayerPduType.ADV_IND.value else 0x04
        if getattr(self.state, 'extended_scan', False):
          ext_ev_type = (
              0x0013 if pdu == LinkLayerPduType.ADV_IND.value else 0x001B
          )
          self.emit_h4(
              build_le_extended_advertising_report_event(
                  ext_ev_type,
                  frame.src_addr_type,
                  frame.src_bd_addr,
                  frame.payload,
                  frame.rssi,
              )
          )
        else:
          self.emit_h4(
              build_le_advertising_report_event(
                  ev_type,
                  frame.src_addr_type,
                  frame.src_bd_addr,
                  frame.payload,
                  frame.rssi,
              )
          )
        if active and ev_type == 0x00:
          self.phy_hub.transmit(
              LinkLayerFrame(
                  pdu_type=LinkLayerPduType.SCAN_REQ.value,
                  src_bd_addr=self._effective_bd_addr(),
                  dst_bd_addr=frame.src_bd_addr,
                  src_addr_type=self.state.own_addr_type,
              )
          )
      return True
    if pdu == LinkLayerPduType.SCAN_REQ.value:
      active_sets = self._get_active_adv_sets()
      if active_sets:
        dst_upper = frame.dst_bd_addr.upper()
        if dst_upper == 'FF:FF:FF:FF:FF:FF':
          self.broadcast_advertising_once()
          responding_sets = active_sets
        else:
          responding_sets = [s for s in active_sets if s[0] == dst_upper]
          if not responding_sets:
            responding_sets = active_sets
        for src_addr, addr_type, _, scan_rsp in responding_sets:
          self.phy_hub.transmit(
              LinkLayerFrame(
                  pdu_type=LinkLayerPduType.SCAN_RSP.value,
                  src_bd_addr=src_addr,
                  dst_bd_addr=frame.src_bd_addr,
                  src_addr_type=addr_type,
                  payload_hex=scan_rsp.hex() if scan_rsp else '',
              )
          )
      return True
    return False

  def _on_phy_conn_frame(self, frame: LinkLayerFrame) -> None:
    """Processes CONNECT_IND and CONNECT_RSP frames from the PHY."""
    is_periph = frame.pdu_type == LinkLayerPduType.CONNECT_IND.value
    role = 0x01 if is_periph else 0x00
    with self._lock:
      dst_upper = frame.dst_bd_addr.upper()
      local_addr = self._effective_bd_addr()
      local_addr_type = self.state.own_addr_type
      if is_periph:
        matched_set = False
        for adv_set in self.state.adv_sets.values():
          eff_addr = self._effective_adv_set_addr(adv_set)
          if adv_set.enabled and eff_addr == dst_upper:
            adv_set.enabled = False
            if not matched_set:
              local_addr = eff_addr
              local_addr_type = adv_set.own_addr_type
            matched_set = True
        if matched_set:
          self.state.adv_enabled = any(
              s.enabled for s in self.state.adv_sets.values()
          )
        else:
          if not self.state.adv_sets:
            self.state.adv_enabled = False
          if dst_upper == self.state.bd_addr.upper():
            local_addr = dst_upper
            local_addr_type = 0x00
          elif (
              self.state.random_addr
              and dst_upper == self.state.random_addr.upper()
          ):
            local_addr = dst_upper
            local_addr_type = 0x01
          else:
            for adv_set in self.state.adv_sets.values():
              if self._effective_adv_set_addr(adv_set) == dst_upper:
                local_addr = dst_upper
                local_addr_type = adv_set.own_addr_type
                break
      else:
        self.state.initiating = False
        if dst_upper and dst_upper != '00:00:00:00:00:00':
          local_addr = dst_upper
          local_addr_type = frame.dst_addr_type
    handle = self._allocate_connection(
        frame.src_bd_addr,
        frame.src_addr_type,
        role=role,
        local_bd_addr=local_addr,
        local_addr_type=local_addr_type,
    )
    timing = {
        'conn_interval': frame.conn_interval,
        'conn_latency': frame.conn_latency,
        'supervision_timeout': frame.supervision_timeout,
    }
    if not is_periph and getattr(self.state, 'extended_conn', False):
      self.emit_h4(
          build_le_enhanced_connection_complete_event(
              0x00,
              handle,
              role,
              frame.src_addr_type,
              frame.src_bd_addr,
              **timing,
          )
      )
    else:
      self.emit_h4(
          build_le_connection_complete_event(
              0x00,
              handle,
              role,
              frame.src_addr_type,
              frame.src_bd_addr,
              **timing,
          )
      )
    if is_periph:
      self.phy_hub.transmit(
          LinkLayerFrame(
              pdu_type=LinkLayerPduType.CONNECT_RSP.value,
              src_bd_addr=local_addr,
              dst_bd_addr=frame.src_bd_addr,
              src_addr_type=local_addr_type,
              dst_addr_type=frame.src_addr_type,
              **timing,
          )
      )

  def on_phy_frame(self, frame: LinkLayerFrame) -> None:
    """Handles an incoming Link Layer PDU from the virtual PHY TCP Channel."""
    if self._on_phy_adv_or_scan(frame):
      return
    pdu = frame.pdu_type
    if pdu in (
        LinkLayerPduType.CONNECT_IND.value,
        LinkLayerPduType.CONNECT_RSP.value,
    ):
      self._on_phy_conn_frame(frame)
    elif pdu == LinkLayerPduType.LL_DATA.value:
      with self._lock:
        handle = self._peer_to_handle.get(frame.src_bd_addr.upper())
        if handle is None and len(self.state.connections) == 1:
          handle = next(iter(self.state.connections))
        if handle is not None:
          self.state.acl_rx_packets += 1
          if len(frame.payload) >= 4:
            _, cid = struct.unpack_from('<HH', frame.payload, 0)
            if cid == 0x0004 and len(frame.payload) >= 5:
              opcode = frame.payload[4]
              if opcode in (0x12, 0x52):
                self.state.att_write_packets += 1
              elif opcode == 0x1D:
                self.state.att_indication_packets += 1
      if handle is not None:
        hdr = struct.pack(
            '<HH', (handle & 0x0FFF) | (0x02 << 12), len(frame.payload)
        )
        self.emit_h4(H4Packet(H4PacketType.ACL_DATA, hdr + frame.payload))
    elif pdu == LinkLayerPduType.LL_TERMINATE_IND.value:
      local_addr = ''
      with self._lock:
        handle = self._peer_to_handle.pop(frame.src_bd_addr.upper(), None)
        if handle is None and len(self.state.connections) == 1:
          handle = next(iter(self.state.connections))
        if handle is not None:
          conn = self.state.connections.pop(handle, None)
          if conn is not None:
            local_addr = str(conn.get('local_bd_addr', ''))
            self._peer_to_handle.pop(str(conn.get('peer_bd_addr', '')), None)
          self._acl_rx_reassembly.pop(handle, None)
        if not self.state.connections:
          self._next_handle = 0x0040
      if local_addr:
        self._unregister_unused_random_addr(local_addr)
      if handle is not None:
        self.emit_h4(
            build_disconnection_complete_event(handle, frame.reason, 0x00)
        )

  def to_dict(self) -> Dict[str, object]:
    with self._lock:
      return controller_state_to_dict(self.state, self.dedicated_hci_port)
