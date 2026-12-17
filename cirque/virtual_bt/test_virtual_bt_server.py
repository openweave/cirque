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
"""Unit tests for VirtualBluetoothServer and HCI controller commands."""

import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import time
import types
import unittest

from cirque.virtual_bt.controller import VirtualBluetoothController
from cirque.virtual_bt.docker_hci_bridge import DockerVirtualBtManager
from cirque.virtual_bt.hci_h4 import (
    MAX_EXTENDED_ADV_DATA_LEN,
    MAX_SUPPORTED_ADV_SETS,
    STATUS_ONLY_HCI_OPCODES,
    H4Packet,
    H4PacketType,
    HciOpcode,
    str_to_bdaddr_bytes,
)
from cirque.virtual_bt.link_layer import LinkLayerHub
from cirque.virtual_bt.server import VirtualBluetoothServer

# H4 HCI_Reset command (Vol 4 Part E 7.3.2) and its Command Complete event:
# packet type, event code, length, Num_HCI_Command_Packets, opcode, status.
_H4_HCI_RESET = b'\x01\x03\x0c\x00'
_H4_RESET_COMMAND_COMPLETE = b'\x04\x0e\x04\x01\x03\x0c\x00'


def _recv_exact(sock: socket.socket, size: int) -> bytes:
  buf = b''
  while len(buf) < size:
    chunk = sock.recv(size - len(buf))
    if not chunk:
      break
    buf += chunk
  return buf


class TestVirtualBtServer(unittest.TestCase):
  """Unit tests for VirtualBluetoothServer and HCI parameter validation."""

  def test_hci_0x2006_le_set_adv_params_15_bytes_required(self):
    """Verifies LE_Set_Advertising_Parameters enforces 15-byte parameters.

    Bluetooth Core Spec Vol 4 Part E Section 7.8.5 requires 15 parameter bytes:
    Adv_Interval_Min (2B), Adv_Interval_Max (2B), Adv_Type (1B),
    Own_Address_Type (1B), Peer_Address_Type (1B), Peer_Address (6B),
    Adv_Channel_Map (1B), and Adv_Filter_Policy (1B). Payloads < 15 bytes must
    return status 0x12 (Invalid HCI Command Parameters).
    """
    hub = LinkLayerHub()
    captured_raw = []
    ctrl = VirtualBluetoothController(
        'hci0',
        '00:11:22:33:44:55',
        hub,
    )
    ctrl.add_h4_sink(lambda raw: captured_raw.append(raw))

    # 1. 14-byte payload (missing 1 byte): must return status 0x12
    payload_14 = (
        struct.pack('<HB', HciOpcode.LE_SET_ADVERTISING_PARAMETERS, 14)
        + b'\x00' * 14
    )
    ctrl.process_h4_packet(H4Packet(H4PacketType.COMMAND, payload_14))
    self.assertTrue(len(captured_raw) >= 1)
    raw_evt = captured_raw[-1]
    # H4 Packet Type: 0x04 (EVENT)
    self.assertEqual(raw_evt[0], int(H4PacketType.EVENT))
    # Event Code: 0x0E (Command Complete)
    self.assertEqual(raw_evt[1], 0x0E)
    opcode_resp = struct.unpack_from('<H', raw_evt, 4)[0]
    self.assertEqual(opcode_resp, HciOpcode.LE_SET_ADVERTISING_PARAMETERS)
    status = raw_evt[6]
    self.assertEqual(status, 0x12)

    # 2. 15-byte payload (compliant with Core Spec): must return status 0x00
    captured_raw.clear()
    payload_15 = (
        struct.pack('<HB', HciOpcode.LE_SET_ADVERTISING_PARAMETERS, 15)
        + b'\x00' * 15
    )
    ctrl.process_h4_packet(H4Packet(H4PacketType.COMMAND, payload_15))
    self.assertTrue(len(captured_raw) >= 1)
    raw_evt = captured_raw[-1]
    self.assertEqual(raw_evt[0], int(H4PacketType.EVENT))
    self.assertEqual(raw_evt[1], 0x0E)
    opcode_resp = struct.unpack_from('<H', raw_evt, 4)[0]
    self.assertEqual(opcode_resp, HciOpcode.LE_SET_ADVERTISING_PARAMETERS)
    status = raw_evt[6]
    self.assertEqual(status, 0x00)

  def test_virtual_bt_server_lifecycle(self):
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    try:
      ctrl = server.create_controller('test_hci0', dedicated_port=True)
      self.assertEqual(ctrl.state.controller_id, 'test_hci0')
      self.assertIsNotNone(server.get_controller('test_hci0'))
    finally:
      server.stop()

  def test_bind_preamble_split_across_tcp_segments_still_binds(self):
    """A BIND line delivered in two TCP segments binds the named controller.

    pty_bridge writes `BIND <id>\\n` in one call, but the emulator user-mode
    network and the container TCP-to-Unix relay re-segment the stream. A
    partial first segment must not be mistaken for raw H4, which would hand
    the Android stack an anonymous ephemeral controller and leave the named
    one unbound.
    """
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    try:
      with socket.create_connection(
          ('127.0.0.1', server.hci_port), timeout=5.0
      ) as sock:
        sock.sendall(b'BIND andro')
        time.sleep(0.2)
        sock.sendall(b'id_hci9\n' + _H4_HCI_RESET)
        self.assertEqual(_recv_exact(sock, 7), _H4_RESET_COMMAND_COMPLETE)
        self.assertIsNotNone(server.get_controller('android_hci9'))
      # A BIND-created controller outlives its H4 connection.
      time.sleep(0.2)
      self.assertIsNotNone(server.get_controller('android_hci9'))
      self.assertEqual(
          [c['controller_id'] for c in server.list_controllers()],
          ['android_hci9'],
      )
    finally:
      server.stop()

  def test_h4_stream_without_bind_is_served_ephemerally_and_logged(self):
    """Raw H4 on the shared port gets a warning and a per-connection controller.

    Negative control for the BIND handshake: the stream still works (so a
    plain H4 client is not broken), but the controller is not findable by a
    name and vanishes when the connection closes, and the server says so.
    """
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    try:
      with self.assertLogs('VirtualBtServer', level='WARNING') as logs:
        with socket.create_connection(
            ('127.0.0.1', server.hci_port), timeout=5.0
        ) as sock:
          sock.sendall(_H4_HCI_RESET)
          self.assertEqual(_recv_exact(sock, 7), _H4_RESET_COMMAND_COMPLETE)
          ids = [c['controller_id'] for c in server.list_controllers()]
          self.assertEqual(len(ids), 1)
          self.assertIsNone(server.get_controller('android_hci0'))
      joined = '\n'.join(logs.output)
      self.assertIn('sent no BIND preamble', joined)
      self.assertIn(repr(_H4_HCI_RESET), joined)
      self.assertIn(ids[0], joined)
      for _ in range(50):
        if not server.list_controllers():
          break
        time.sleep(0.1)
      self.assertEqual(server.list_controllers(), [])
    finally:
      server.stop()

  def test_informational_commands_return_well_formed_parameters(self):
    """Verifies codec and MWS reads carry their spec return parameters.

    Android host stacks send Read_Local_Supported_Codecs (0x100D, Vol 4
    Part E 7.4.8) and Get_MWS_Transport_Layer_Configuration (0x140C, 7.5.11)
    during bring-up. A status-only Command Complete is malformed for both,
    so the controller must answer with the counts set to zero.
    """
    hub = LinkLayerHub()
    captured_raw = []
    ctrl = VirtualBluetoothController('hci0', '00:11:22:33:44:55', hub)
    ctrl.add_h4_sink(lambda raw: captured_raw.append(raw))

    expected = {
        HciOpcode.READ_LOCAL_SUPPORTED_CODECS_V1: b'\x00\x00',
        HciOpcode.READ_LOCAL_SUPPORTED_CODECS: b'\x00\x00',
        HciOpcode.LE_READ_BUFFER_SIZE_V2: struct.pack('<HBHB', 251, 16, 0, 0),
        HciOpcode.GET_MWS_TRANSPORT_LAYER_CONFIGURATION: b'\x00',
    }
    for opcode, return_params in expected.items():
      captured_raw.clear()
      ctrl.process_h4_packet(
          H4Packet(H4PacketType.COMMAND, struct.pack('<HB', opcode, 0))
      )
      self.assertEqual(len(captured_raw), 1)
      raw_evt = captured_raw[0]
      self.assertEqual(raw_evt[0], int(H4PacketType.EVENT))
      self.assertEqual(raw_evt[1], 0x0E)
      # Parameter total length covers Num_HCI_Command_Packets (1), opcode
      # (2), status (1) and the return parameters.
      self.assertEqual(raw_evt[2], 4 + len(return_params))
      self.assertEqual(struct.unpack_from('<H', raw_evt, 4)[0], opcode)
      self.assertEqual(raw_evt[6], 0x00)
      self.assertEqual(raw_evt[7:], return_params)

    # Verify LMP features report SSP Controller Support (byte 6 bit 3) + Ext.
    captured_raw.clear()
    ctrl.process_h4_packet(
        H4Packet(
            H4PacketType.COMMAND,
            struct.pack('<HB', HciOpcode.READ_LOCAL_SUPPORTED_FEATURES, 0),
        )
    )
    self.assertEqual(len(captured_raw), 1)
    self.assertTrue(captured_raw[0][7 + 6] & 0x08)

    captured_raw.clear()
    ctrl.process_h4_packet(
        H4Packet(
            H4PacketType.COMMAND,
            struct.pack('<HBB', HciOpcode.READ_LOCAL_EXT_FEATURES, 1, 1),
        )
    )
    self.assertEqual(len(captured_raw), 1)
    self.assertEqual(captured_raw[0][7], 1)
    self.assertEqual(captured_raw[0][8], 1)
    self.assertTrue(captured_raw[0][9] & 0x01)

    # Negative control: a status-only command (LE_Set_Default_PHY, 0x2031,
    # answered by the generic fallback) stays status-only.
    captured_raw.clear()
    ctrl.process_h4_packet(
        H4Packet(
            H4PacketType.COMMAND,
            struct.pack('<HB', 0x2031, 3) + b'\x00\x01\x01',
        )
    )
    self.assertEqual(captured_raw[0][2], 4)
    self.assertEqual(captured_raw[0][7:], b'')

  @staticmethod
  def _command_complete(ctrl, opcode, params=b''):
    """Sends one HCI command and returns (status, return_params)."""
    captured_raw = []
    ctrl.add_h4_sink(captured_raw.append)
    try:
      ctrl.process_h4_packet(
          H4Packet(
              H4PacketType.COMMAND,
              struct.pack('<HB', opcode, len(params)) + params,
          )
      )
    finally:
      ctrl.remove_h4_sink(captured_raw.append)
    events = [raw for raw in captured_raw if raw[0] == H4PacketType.EVENT]
    raw_evt = events[-1]
    if raw_evt[1] != 0x0E:
      raise AssertionError(f'expected Command Complete, got {raw_evt.hex()}')
    if struct.unpack_from('<H', raw_evt, 4)[0] != opcode:
      raise AssertionError(f'wrong opcode in {raw_evt.hex()}')
    if raw_evt[2] != len(raw_evt) - 3:
      raise AssertionError(f'bad parameter length in {raw_evt.hex()}')
    return raw_evt[6], raw_evt[7:]

  def test_status_only_opcodes_measured_from_android_host_succeed(self):
    """The status-only commands an Android host sends keep returning Success.

    The opcode list is the set that fell through to the generic fallback in
    the Android emulator HCI capture (bt_hci_android_hci0.pcap). Every one
    of them is defined by the Core Spec to return only a Status, so the
    allowlist must cover them and the reply must stay status-only.
    """
    measured = {
        0x080F, 0x0C18, 0x0C1A, 0x0C1C, 0x0C1E, 0x0C24, 0x0C26, 0x0C56,
        0x0C5B, 0x0C63, 0x0C84, 0x2024, 0x2029, 0x202E, 0x2031,
    }
    self.assertEqual(measured, set(int(op) for op in STATUS_ONLY_HCI_OPCODES))
    ctrl = VirtualBluetoothController(
        'hci0', '00:11:22:33:44:55', LinkLayerHub()
    )
    for opcode in sorted(STATUS_ONLY_HCI_OPCODES):
      status, return_params = self._command_complete(ctrl, opcode, b'\x00\x08')
      self.assertEqual((opcode, status), (opcode, 0x00))
      self.assertEqual(return_params, b'')

  def test_unimplemented_opcode_returns_unknown_hci_command(self):
    """Opcodes without a handler are rejected instead of faked as Success.

    Read_Loopback_Mode (0x1801, Vol 4 Part E 7.6.1) is a real command this
    controller does not implement, so it must get error code 0x01 (Unknown
    HCI Command). Vendor-specific opcodes keep the same answer, and an
    implemented read keeps returning Success with its parameters.
    """
    ctrl = VirtualBluetoothController(
        'hci0', '00:11:22:33:44:55', LinkLayerHub()
    )
    self.assertNotIn(0x1801, STATUS_ONLY_HCI_OPCODES)
    self.assertEqual(self._command_complete(ctrl, 0x1801), (0x01, b''))
    self.assertEqual(self._command_complete(ctrl, 0xFD53), (0x01, b''))
    status, return_params = self._command_complete(
        ctrl, HciOpcode.LE_READ_BUFFER_SIZE
    )
    self.assertEqual(status, 0x00)
    self.assertEqual(return_params, struct.pack('<HB', 251, 16))

  def test_le_set_data_length_returns_connection_handle(self):
    """LE_Set_Data_Length answers with Status and Connection_Handle.

    Vol 4 Part E 7.8.33 defines both return parameters; the Android host
    sends this command right after every connection. The connection is made
    for real between two in-process controllers on one LinkLayerHub.
    """
    hub = LinkLayerHub()
    central = VirtualBluetoothController('hci0', '00:11:22:33:44:55', hub)
    periph = VirtualBluetoothController('hci1', '66:77:88:99:AA:BB', hub)
    request = struct.pack('<HHH', 0x0040, 251, 2120)

    # Negative control: no connection exists yet, so the handle is unknown.
    self.assertEqual(
        self._command_complete(central, HciOpcode.LE_SET_DATA_LENGTH, request),
        (0x02, struct.pack('<H', 0x0040)),
    )
    # Negative control: truncated parameters are invalid, handle echoed.
    self.assertEqual(
        self._command_complete(
            central, HciOpcode.LE_SET_DATA_LENGTH, request[:2]
        ),
        (0x12, struct.pack('<H', 0x0040)),
    )

    create_conn = (
        struct.pack('<HHBB', 0x0060, 0x0030, 0x00, 0x00)
        + str_to_bdaddr_bytes(periph.state.bd_addr)
        + struct.pack('<BHHHHHH', 0x00, 24, 24, 0, 500, 0, 0)
    )
    central.process_h4_packet(
        H4Packet(
            H4PacketType.COMMAND,
            struct.pack('<HB', HciOpcode.LE_CREATE_CONNECTION, len(create_conn))
            + create_conn,
        )
    )
    self.assertIn(0x0040, central.state.connections)
    self.assertIn(0x0040, periph.state.connections)
    self.assertEqual(
        self._command_complete(central, HciOpcode.LE_SET_DATA_LENGTH, request),
        (0x00, struct.pack('<H', 0x0040)),
    )
    central.close()
    periph.close()

  def test_extended_scan_response_sets_connectable_bit_0x001b(self):
    """Extended SCAN_RSP reports must carry Connectable bit (0x001B).

    Per BT Core Spec Vol 4 Part E Section 7.7.65.13, legacy SCAN_RSP to ADV_IND
    uses Event_Type 0x001B (Connectable | Scannable | Scan_Response | Legacy).
    """
    hub = LinkLayerHub()
    scanner = VirtualBluetoothController('hci1', '00:11:22:33:44:55', hub)
    periph = VirtualBluetoothController('hci0', 'AA:BB:CC:DD:EE:02', hub)
    captured_raw = []
    scanner.add_h4_sink(captured_raw.append)
    try:
      periph.state.adv_enabled = True
      periph.state.adv_data = b'\x02\x01\x06\x03\x03\xed\xfe'
      periph.state.scan_rsp_data = b'\x13\x09Virtual BLE Device'

      # Active scan + LE Extended Scan Enable (0x2042).
      self.assertEqual(
          self._command_complete(
              scanner,
              HciOpcode.LE_SET_EXTENDED_SCAN_PARAMETERS,
              b'\x00\x00\x01\x01\x10\x00\x10\x00',
          )[0],
          0x00,
      )
      scanner.process_h4_packet(
          H4Packet(
              H4PacketType.COMMAND,
              struct.pack('<HB', HciOpcode.LE_SET_EXTENDED_SCAN_ENABLE, 6)
              + b'\x01\x00\x00\x00\x00\x00',
          )
      )
      cmd_complete_evts = [
          raw
          for raw in captured_raw
          if len(raw) >= 7
          and raw[0] == int(H4PacketType.EVENT)
          and raw[1] == 0x0E
          and struct.unpack_from('<H', raw, 4)[0]
          == HciOpcode.LE_SET_EXTENDED_SCAN_ENABLE
      ]
      self.assertEqual(len(cmd_complete_evts), 1)
      self.assertEqual(cmd_complete_evts[0][6], 0x00)
      periph.broadcast_advertising_once()

      ext_reports = [
          raw
          for raw in captured_raw
          if len(raw) >= 7
          and raw[0] == int(H4PacketType.EVENT)
          and raw[1] == 0x3E
          and raw[3] == 0x0D
      ]
      event_types = [struct.unpack_from('<H', raw, 5)[0] for raw in ext_reports]
      self.assertIn(0x0013, event_types)
      self.assertIn(0x001B, event_types)
      self.assertNotIn(0x001A, event_types)
    finally:
      scanner.close()
      periph.close()

  def test_multi_advertising_sets_concurrent_broadcast_and_lifecycle(self):
    """Verifies 8 supported adv sets and concurrent 0xFEE1 + 0xFEE2 beacons."""
    hub = LinkLayerHub()
    scanner = VirtualBluetoothController('hci1', '00:11:22:33:44:55', hub)
    periph = VirtualBluetoothController('hci0', 'AA:BB:CC:DD:EE:03', hub)
    captured_raw = []
    scanner.add_h4_sink(captured_raw.append)
    try:
      # Verify LE_READ_NUM_SUPPORTED_ADV_SETS == 8 and MAX_ADV_DATA_LEN == 251.
      self.assertEqual(
          self._command_complete(
              periph, HciOpcode.LE_READ_NUM_SUPPORTED_ADV_SETS
          ),
          (0x00, struct.pack('<B', 8)),
      )
      self.assertEqual(
          self._command_complete(periph, HciOpcode.LE_READ_MAX_ADV_DATA_LEN),
          (0x00, struct.pack('<H', 251)),
      )

      # Configure Set 0 (0xFEE1) and Set 1 (0xFEE2).
      for handle, rand_addr, adv_payload in (
          (0, 'C0:00:00:00:01:00', b'\x02\x01\x06\x03\x03\xe1\xfe'),
          (1, 'C0:00:00:00:01:01', b'\x02\x01\x06\x03\x03\xe2\xfe'),
      ):
        ext_params = bytearray(25)
        ext_params[0] = handle
        ext_params[10] = 0x01  # Own_Address_Type = Random
        status, ret = self._command_complete(
            periph,
            HciOpcode.LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
            bytes(ext_params),
        )
        self.assertEqual(status, 0x00)
        self.assertEqual(len(ret), 1)
        self.assertEqual(
            self._command_complete(
                periph,
                HciOpcode.LE_SET_ADVERTISING_SET_RANDOM_ADDRESS,
                bytes([handle]) + str_to_bdaddr_bytes(rand_addr),
            ),
            (0x00, b''),
        )
        self.assertEqual(
            self._command_complete(
                periph,
                HciOpcode.LE_SET_EXTENDED_ADVERTISING_DATA,
                bytes([handle, 0x03, 0x00, len(adv_payload)]) + adv_payload,
            ),
            (0x00, b''),
        )

      # Enable both sets simultaneously.
      enable_params = bytes([
          0x01,  # Enable
          0x02,  # Num_Sets = 2
          0x00,
          0x00,
          0x00,
          0x00,  # Handle 0
          0x01,
          0x00,
          0x00,
          0x00,  # Handle 1
      ])
      self.assertEqual(
          self._command_complete(
              periph,
              HciOpcode.LE_SET_EXTENDED_ADVERTISING_ENABLE,
              enable_params,
          ),
          (0x00, b''),
      )
      self.assertTrue(periph.state.adv_enabled)
      self.assertEqual(periph.state.adv_data, b'\x02\x01\x06\x03\x03\xe1\xfe')

      # Enable extended scanning on scanner and broadcast both sets.
      self.assertEqual(
          self._command_complete(
              scanner,
              HciOpcode.LE_SET_EXTENDED_SCAN_PARAMETERS,
              b'\x00\x00\x01\x01\x10\x00\x10\x00',
          )[0],
          0x00,
      )
      scanner.process_h4_packet(
          H4Packet(
              H4PacketType.COMMAND,
              struct.pack('<HB', HciOpcode.LE_SET_EXTENDED_SCAN_ENABLE, 6)
              + b'\x01\x00\x00\x00\x00\x00',
          )
      )
      captured_raw.clear()
      periph.broadcast_advertising_once()

      report_payloads = [
          raw[29:]
          for raw in captured_raw
          if len(raw) >= 29
          and raw[0] == int(H4PacketType.EVENT)
          and raw[1] == 0x3E
          and raw[3] == 0x0D
          and struct.unpack_from('<H', raw, 5)[0] == 0x0013
      ]
      self.assertIn(b'\x02\x01\x06\x03\x03\xe1\xfe', report_payloads)
      self.assertIn(b'\x02\x01\x06\x03\x03\xe2\xfe', report_payloads)

      # Remove handle 0: handle 1 must stay active.
      self.assertEqual(
          self._command_complete(periph, HciOpcode.LE_REMOVE_ADV_SET, b'\x00'),
          (0x00, b''),
      )
      self.assertNotIn(0, periph.state.adv_sets)
      self.assertIn(1, periph.state.adv_sets)
      self.assertTrue(periph.state.adv_enabled)

      # Clear all sets.
      self.assertEqual(
          self._command_complete(periph, HciOpcode.LE_CLEAR_ADV_SETS),
          (0x00, b''),
      )
      self.assertEqual(periph.state.adv_sets, {})
      self.assertFalse(periph.state.adv_enabled)
    finally:
      scanner.close()
      periph.close()

  def test_remove_adv_set_handle_zero_unregisters_random_addr(self):
    hub = LinkLayerHub()
    periph = VirtualBluetoothController(
        controller_id='periph-rm0',
        bd_addr='AA:BB:CC:DD:EE:61',
        phy_hub=hub,
    )
    try:
      rand_addr = 'C0:00:00:00:02:00'
      ext_params = bytearray(25)
      ext_params[0] = 0
      ext_params[10] = 0x01  # Own_Address_Type = Random
      status, _ = self._command_complete(
          periph,
          HciOpcode.LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
          bytes(ext_params),
      )
      self.assertEqual(status, 0x00)
      self.assertEqual(
          self._command_complete(
              periph,
              HciOpcode.LE_SET_ADVERTISING_SET_RANDOM_ADDRESS,
              bytes([0]) + str_to_bdaddr_bytes(rand_addr),
          ),
          (0x00, b''),
      )
      self.assertEqual(periph.state.random_addr, rand_addr)
      self.assertIn(rand_addr, hub._local_listeners)

      # Removing handle 0 must clear mirrored state.random_addr and unregister.
      self.assertEqual(
          self._command_complete(periph, HciOpcode.LE_REMOVE_ADV_SET, b'\x00'),
          (0x00, b''),
      )
      self.assertEqual(periph.state.random_addr, '')
      self.assertNotIn(rand_addr, hub._local_listeners)
    finally:
      periph.close()

  def test_clear_adv_sets_and_reset_unregister_handle_zero_random_addr(self):
    hub = LinkLayerHub()
    periph = VirtualBluetoothController(
        controller_id='periph-clr-rst',
        bd_addr='AA:BB:CC:DD:EE:62',
        phy_hub=hub,
    )
    try:
      rand_clear = 'C0:00:00:00:02:10'
      ext_params = bytearray(25)
      ext_params[0] = 0
      ext_params[10] = 0x01
      self.assertEqual(
          self._command_complete(
              periph,
              HciOpcode.LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
              bytes(ext_params),
          )[0],
          0x00,
      )
      self.assertEqual(
          self._command_complete(
              periph,
              HciOpcode.LE_SET_ADVERTISING_SET_RANDOM_ADDRESS,
              bytes([0]) + str_to_bdaddr_bytes(rand_clear),
          ),
          (0x00, b''),
      )
      self.assertIn(rand_clear, hub._local_listeners)

      # LE_CLEAR_ADV_SETS must clear handle-0 mirrored random_addr and
      # unregister it from phy_hub.
      self.assertEqual(
          self._command_complete(periph, HciOpcode.LE_CLEAR_ADV_SETS),
          (0x00, b''),
      )
      self.assertEqual(periph.state.random_addr, '')
      self.assertNotIn(rand_clear, hub._local_listeners)

      # Now register a new handle-0 random addr and verify RESET unregisters it.
      rand_reset = 'C0:00:00:00:02:20'
      self.assertEqual(
          self._command_complete(
              periph,
              HciOpcode.LE_SET_ADVERTISING_SET_RANDOM_ADDRESS,
              bytes([0]) + str_to_bdaddr_bytes(rand_reset),
          ),
          (0x00, b''),
      )
      self.assertIn(rand_reset, hub._local_listeners)
      self.assertEqual(
          self._command_complete(periph, HciOpcode.RESET),
          (0x00, b''),
      )
      self.assertEqual(periph.state.random_addr, '')
      self.assertEqual(periph.state.adv_sets, {})
      self.assertNotIn(rand_reset, hub._local_listeners)
    finally:
      periph.close()

  def test_extended_adv_and_scan_rsp_data_enforces_251_byte_limit(self):
    hub = LinkLayerHub()
    periph = VirtualBluetoothController(
        controller_id='periph-advlen',
        bd_addr='AA:BB:CC:DD:EE:63',
        phy_hub=hub,
    )
    try:
      for opcode, attr_name in (
          (HciOpcode.LE_SET_EXTENDED_ADVERTISING_DATA, 'adv_data'),
          (HciOpcode.LE_SET_EXTENDED_SCAN_RESPONSE_DATA, 'scan_rsp_data'),
      ):
        first = b'\xAA' * 200
        self.assertEqual(
            self._command_complete(
                periph, opcode, bytes([0, 0x01, 0, len(first)]) + first
            ),
            (0x00, b''),
        )
        rest = b'\xBB' * (MAX_EXTENDED_ADV_DATA_LEN - len(first))
        self.assertEqual(
            self._command_complete(
                periph, opcode, bytes([0, 0x00, 0, len(rest)]) + rest
            ),
            (0x00, b''),
        )
        expected = first + rest
        self.assertEqual(len(expected), MAX_EXTENDED_ADV_DATA_LEN)
        self.assertEqual(getattr(periph.state.adv_sets[0], attr_name), expected)

        # Appending even 1 more byte must fail and leave stored data unchanged.
        status, _ = self._command_complete(
            periph, opcode, bytes([0, 0x02, 0, 1]) + b'\xCC'
        )
        self.assertEqual(status, 0x07)
        self.assertEqual(getattr(periph.state.adv_sets[0], attr_name), expected)

        # Single command declaring >251 bytes must also fail cleanly.
        status, _ = self._command_complete(
            periph, opcode, bytes([0, 0x03, 0, MAX_EXTENDED_ADV_DATA_LEN + 1])
        )
        self.assertEqual(status, 0x07)
        self.assertEqual(getattr(periph.state.adv_sets[0], attr_name), expected)
    finally:
      periph.close()

  def test_multi_adv_set_connect_binds_set1_addr_acl_and_disconnect(self):
    hub = LinkLayerHub()
    periph = VirtualBluetoothController(
        controller_id='periph-set1',
        bd_addr='AA:BB:CC:DD:EE:64',
        phy_hub=hub,
    )
    central = VirtualBluetoothController(
        controller_id='central-set1',
        bd_addr='AA:BB:CC:DD:EE:65',
        phy_hub=hub,
    )
    central_evts = []
    periph_evts = []
    central.add_h4_sink(central_evts.append)
    periph.add_h4_sink(periph_evts.append)
    try:
      set0_addr = 'C0:00:00:00:01:00'
      set1_addr = 'C0:00:00:00:01:01'
      for handle, rand_addr in ((0, set0_addr), (1, set1_addr)):
        ext_params = bytearray(25)
        ext_params[0] = handle
        ext_params[10] = 0x01  # Random address
        self.assertEqual(
            self._command_complete(
                periph,
                HciOpcode.LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
                bytes(ext_params),
            )[0],
            0x00,
        )
        self.assertEqual(
            self._command_complete(
                periph,
                HciOpcode.LE_SET_ADVERTISING_SET_RANDOM_ADDRESS,
                bytes([handle]) + str_to_bdaddr_bytes(rand_addr),
            ),
            (0x00, b''),
        )
      self.assertEqual(
          self._command_complete(
              periph,
              HciOpcode.LE_SET_EXTENDED_ADVERTISING_ENABLE,
              bytes([0x01, 0x02, 0, 0, 0, 0, 1, 0, 0, 0]),
          ),
          (0x00, b''),
      )

      conn_params = (
          struct.pack('<HHBB', 0x0060, 0x0030, 0x00, 0x01)
          + str_to_bdaddr_bytes(set1_addr)
          + struct.pack('<BHHHHHH', 0x00, 24, 24, 0, 500, 0, 0)
      )
      conn_hdr = struct.pack(
          '<HB', HciOpcode.LE_CREATE_CONNECTION, len(conn_params)
      )
      central.process_h4_packet(
          H4Packet(H4PacketType.COMMAND, conn_hdr + conn_params)
      )
      central_handle = next(iter(central.state.connections))
      periph_handle = next(iter(periph.state.connections))
      self.assertEqual(
          central.state.connections[central_handle]['peer_bd_addr'], set1_addr
      )
      self.assertEqual(
          periph.state.connections[periph_handle]['local_bd_addr'], set1_addr
      )
      self.assertTrue(periph.state.adv_sets[0].enabled)
      self.assertFalse(periph.state.adv_sets[1].enabled)

      # Removing Set 1 while connected must keep set1_addr bound in phy_hub.
      self.assertEqual(
          self._command_complete(periph, HciOpcode.LE_REMOVE_ADV_SET, b'\x01'),
          (0x00, b''),
      )
      self.assertIn(set1_addr, hub._local_listeners)

      # Bidirectional ACL traffic routes cleanly using set1_addr.
      periph_evts.clear()
      central_evts.clear()
      l2cap_c2p = struct.pack('<HH', 3, 0x0004) + b'\x12\x01\x00'
      central.process_h4_packet(
          H4Packet(
              H4PacketType.ACL_DATA,
              struct.pack('<HH', central_handle, len(l2cap_c2p)) + l2cap_c2p,
          )
      )
      self.assertTrue(
          any(
              raw[0] == int(H4PacketType.ACL_DATA) and raw.endswith(l2cap_c2p)
              for raw in periph_evts
          )
      )
      l2cap_p2c = struct.pack('<HH', 1, 0x0004) + b'\x13'
      periph.process_h4_packet(
          H4Packet(
              H4PacketType.ACL_DATA,
              struct.pack('<HH', periph_handle, len(l2cap_p2c)) + l2cap_p2c,
          )
      )
      self.assertTrue(
          any(
              raw[0] == int(H4PacketType.ACL_DATA) and raw.endswith(l2cap_p2c)
              for raw in central_evts
          )
      )

      # Disconnecting from peripheral tears down central link and unregisters
      # the now-unused set1_addr from phy_hub.
      central_evts.clear()
      disc_cmd = struct.pack(
          '<HBHB', HciOpcode.DISCONNECT, 3, periph_handle, 0x13
      )
      periph.process_h4_packet(H4Packet(H4PacketType.COMMAND, disc_cmd))
      self.assertEqual(central.state.connections, {})
      self.assertTrue(
          any(
              len(raw) >= 7
              and raw[0] == int(H4PacketType.EVENT)
              and raw[1] == 0x05
              and struct.unpack_from('<H', raw, 4)[0] == central_handle
              for raw in central_evts
          )
      )
      self.assertNotIn(set1_addr, hub._local_listeners)
    finally:
      central.close()
      periph.close()

  def test_handle_zero_adv_set_random_addr_unregisters_prior_ctrl_rand(self):
    hub = LinkLayerHub()
    periph = VirtualBluetoothController(
        controller_id='periph-randleak',
        bd_addr='AA:BB:CC:DD:EE:66',
        phy_hub=hub,
    )
    try:
      r_ctrl = 'C0:00:00:00:09:99'
      r_adv0 = 'C0:00:00:00:01:00'
      self.assertEqual(
          self._command_complete(
              periph,
              HciOpcode.LE_SET_RANDOM_ADDRESS,
              str_to_bdaddr_bytes(r_ctrl),
          ),
          (0x00, b''),
      )
      self.assertIn(r_ctrl, hub._local_listeners)
      self.assertEqual(
          self._command_complete(
              periph,
              HciOpcode.LE_SET_ADVERTISING_SET_RANDOM_ADDRESS,
              bytes([0]) + str_to_bdaddr_bytes(r_adv0),
          ),
          (0x00, b''),
      )
      self.assertNotIn(r_ctrl, hub._local_listeners)
      self.assertIn(r_adv0, hub._local_listeners)
      periph.reset_state()
      self.assertNotIn(r_ctrl, hub._local_listeners)
      self.assertNotIn(r_adv0, hub._local_listeners)
    finally:
      periph.close()
    self.assertEqual(hub._local_listeners, {})

  def test_extended_adv_enable_rejects_truncated_and_excess_sets(self):
    hub = LinkLayerHub()
    periph = VirtualBluetoothController(
        controller_id='periph-en-val',
        bd_addr='AA:BB:CC:DD:EE:67',
        phy_hub=hub,
    )
    try:
      # Truncated (<2 bytes or missing per-set tuples) and enable with 0 sets.
      for bad_params in (
          b'\x01',
          b'\x01\x00',
          b'\x01\x02\x00\x00\x00\x00',
      ):
        status, _ = self._command_complete(
            periph, HciOpcode.LE_SET_EXTENDED_ADVERTISING_ENABLE, bad_params
        )
        self.assertEqual(status, 0x12)
      self.assertEqual(periph.state.adv_sets, {})

      # Exceeding MAX_SUPPORTED_ADV_SETS must fail atomically with 0x07.
      too_many = MAX_SUPPORTED_ADV_SETS + 1
      payload = bytearray([0x01, too_many])
      for handle in range(too_many):
        payload.extend([handle, 0, 0, 0])
      status, _ = self._command_complete(
          periph, HciOpcode.LE_SET_EXTENDED_ADVERTISING_ENABLE, bytes(payload)
      )
      self.assertEqual(status, 0x07)
      self.assertEqual(periph.state.adv_sets, {})
    finally:
      periph.close()

  def test_extended_adv_params_rejects_short_payload(self):
    hub = LinkLayerHub()
    periph = VirtualBluetoothController(
        controller_id='periph-extparams-short',
        bd_addr='AA:BB:CC:DD:EE:68',
        phy_hub=hub,
    )
    try:
      for bad_len in (0, 10, 24):
        status, ret = self._command_complete(
            periph,
            HciOpcode.LE_SET_EXTENDED_ADVERTISING_PARAMETERS,
            b'\x00' * bad_len,
        )
        self.assertEqual(status, 0x12)
        self.assertEqual(ret, struct.pack('<b', 0))
      self.assertEqual(periph.state.adv_sets, {})
    finally:
      periph.close()


def _other_local_ipv4_addresses():
  """Returns local IPv4 addresses other than 127.0.0.1 that reach this host."""
  addrs = []
  if sys.platform.startswith('linux'):
    # Linux routes all of 127.0.0.0/8 to lo, so a 0.0.0.0 listener answers on
    # 127.0.0.2 while a 127.0.0.1 listener does not.
    addrs.append('127.0.0.2')
  try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
      # connect() on UDP only picks a route; no packet is sent.
      probe.connect(('192.0.2.1', 9))
      primary = probe.getsockname()[0]
    if not primary.startswith('127.') and primary != '0.0.0.0':
      addrs.append(primary)
  except OSError:
    pass
  return addrs


class TestTcpToUnixRelayBind(unittest.TestCase):
  """The in-container BT TCP relay must listen on loopback only."""

  def setUp(self):
    super().setUp()
    self.runtime_dir = tempfile.mkdtemp(prefix='vbt_relay_')
    self.addCleanup(shutil.rmtree, self.runtime_dir, ignore_errors=True)
    self.mgr = DockerVirtualBtManager(
        '127.0.0.1', 1, 0, runtime_dir=self.runtime_dir
    )
    self.addCleanup(self.mgr.stop_all)

  def _start_relay(self):
    """Runs the generated relay script's main() on a thread.

    The script is executed in-process (not via sys.executable, which is unset
    in some hermetic test runners). Its `socket` and `sys` globals are swapped
    so the test can pass argv and shut the listener down afterwards.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
      probe.bind(('127.0.0.1', 0))
      port = probe.getsockname()[1]
    with open(self.mgr.tcp_relay_path, encoding='utf-8') as f:
      source = f.read()
    relay_globals = {'__name__': 'bt_tcp_to_unix_relay'}
    code = compile(source, self.mgr.tcp_relay_path, 'exec')
    exec(code, relay_globals)  # pylint: disable=exec-used
    created = []

    class _RecordingSocketModule:
      """Delegates to `socket` but remembers every socket the relay opens."""

      def __getattr__(self, name):
        return getattr(socket, name)

      def socket(self, *args, **kwargs):
        sock = socket.socket(*args, **kwargs)
        created.append(sock)
        return sock

    relay_globals['socket'] = _RecordingSocketModule()
    relay_globals['sys'] = types.SimpleNamespace(
        argv=['relay', str(port), os.path.join(self.runtime_dir, 'absent.sock')]
    )

    def _serve():
      try:
        relay_globals['main']()
      except OSError:
        pass  # The listener was shut down by _stop().

    thread = threading.Thread(target=_serve, name='bt-relay-test', daemon=True)
    thread.start()

    def _stop():
      for sock in created:
        try:
          sock.shutdown(socket.SHUT_RDWR)
        except OSError:
          pass
        sock.close()
      thread.join(timeout=5.0)

    self.addCleanup(_stop)
    deadline = time.monotonic() + 5.0
    while True:
      try:
        socket.create_connection(('127.0.0.1', port), timeout=0.5).close()
        return port
      except OSError:
        if time.monotonic() >= deadline or not thread.is_alive():
          self.fail('relay never started listening on 127.0.0.1')
        time.sleep(0.05)

  def test_relay_is_not_reachable_on_other_local_addresses(self):
    port = self._start_relay()
    reachable = []
    for addr in _other_local_ipv4_addresses():
      try:
        socket.create_connection((addr, port), timeout=1.0).close()
        reachable.append(addr)
      except OSError:
        pass
    self.assertEqual(
        reachable, [], f'relay on port {port} accepted non-loopback peers'
    )

  def test_relay_script_binds_loopback(self):
    with open(self.mgr.tcp_relay_path, encoding='utf-8') as f:
      script = f.read()
    self.assertIn('srv.bind(("127.0.0.1", port))', script)
    self.assertNotIn('0.0.0.0', script)

  def test_relay_retries_bind_then_exits_with_error(self):
    """A busy port is retried, then reported on stderr instead of hanging."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as busy:
      busy.bind(('127.0.0.1', 0))
      busy.listen(1)
      port = busy.getsockname()[1]
      with open(self.mgr.tcp_relay_path, encoding='utf-8') as f:
        source = f.read()
      relay_globals = {'__name__': 'bt_tcp_to_unix_relay'}
      code = compile(source, 'relay', 'exec')
      exec(code, relay_globals)  # pylint: disable=exec-used
      clock = [0.0]
      sleeps = []

      def _sleep(sec):
        sleeps.append(sec)
        clock[0] += sec

      relay_globals['time'] = types.SimpleNamespace(
          monotonic=lambda: clock[0], sleep=_sleep
      )
      relay_globals['sys'] = types.SimpleNamespace(
          argv=['relay', str(port), os.path.join(self.runtime_dir, 'x.sock')]
      )
      with self.assertRaises(SystemExit) as ctx:
        relay_globals['main']()
    self.assertIn(f'bind 127.0.0.1:{port} failed', str(ctx.exception.code))
    self.assertGreaterEqual(len(sleeps), 10)


if __name__ == '__main__':
  unittest.main()
