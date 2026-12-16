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
"""Regression tests for Virtual BT protocol, concurrency, and security fixes."""

import ast
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from cirque.virtual_bt import client as vbt_client
from cirque.virtual_bt import server as vbt_server
from cirque.virtual_bt.adapter_bridge import ATT_CID, VirtualBluezAdapterBridge
from cirque.virtual_bt.att_db import (
    ATT_ERR_INVALID_ATTR_VALUE_LEN,
    ATT_ERR_PREPARE_QUEUE_FULL,
    ATT_OP_ERROR_RSP,
    ATT_OP_EXCHANGE_MTU_RSP,
    ATT_OP_EXECUTE_WRITE_RSP,
    ATT_OP_FIND_BY_TYPE_VALUE_RSP,
    ATT_OP_FIND_INFO_RSP,
    ATT_OP_PREPARE_WRITE_REQ,
    ATT_OP_READ_BY_GROUP_TYPE_RSP,
    ATT_OP_READ_BY_TYPE_RSP,
    CCCD_INDICATE,
    CCCD_NOTIFY,
    GATT_CHARACTERISTIC_UUID16,
    GATT_PRIMARY_SERVICE_UUID16,
    AttDatabase,
    AttServer,
    decode_error_rsp,
    decode_find_by_type_value_rsp,
    decode_find_info_rsp,
    decode_read_by_group_type_rsp,
    decode_read_by_type_rsp,
    encode_exchange_mtu_req,
    encode_execute_write_req,
    encode_find_by_type_value_req,
    encode_prepare_write_req,
    encode_read_by_type_req,
    encode_write_req,
    uuid_matches,
)
from cirque.virtual_bt.bluez_dbus_daemon import BluezDbusVirtualService
from cirque.virtual_bt.bluez_gatt_helpers import build_dbus_bus_conf_xml
from cirque.virtual_bt.bluez_gatt_mixin import BluezGattPeripheralMixin
from cirque.virtual_bt.client import H4TcpClient, VirtualBtControlClient
from cirque.virtual_bt.controller import VirtualBluetoothController
from cirque.virtual_bt.docker_hci_bridge import (
    DockerVirtualBtManager,
    VirtualPtyHciBridge,
)
from cirque.virtual_bt.gatt_profile import BleGattProfile
from cirque.virtual_bt.hci_h4 import (
    H4Packet,
    H4PacketType,
    HciEventCode,
    HciOpcode,
    LeSubEventCode,
    VirtualControllerState,
    build_acl_packet,
    build_le_connection_complete_event,
    build_static_hci_reply,
    str_to_bdaddr_bytes,
)
from cirque.virtual_bt.link_layer import (
    MAX_FRAME_LEN,
    LinkLayerFrame,
    LinkLayerHub,
    LinkLayerPduType,
    LinkLayerStreamReader,
)
from cirque.virtual_bt.server import VirtualBluetoothServer


def _make_test_profile() -> BleGattProfile:
  return BleGattProfile(
      name='RegTest',
      service_uuid='0000fe88-0000-1000-8000-00805f9b34fb',
      service_uuid16=0xFE88,
      write_char_uuid='22220001-3333-4444-5555-666677778888',
      indicate_char_uuid='22220002-3333-4444-5555-666677778888',
      build_adv_data=lambda discriminator: b'\x02\x01\x06',
      local_name=lambda d: f'REG-{d}',
      discriminator_from_service_data=lambda b: 0,
      default_discriminator=0,
      default_service_data=b'\x00\x00',
  )


class TestDockerHciBridgeSecurityAndPty(unittest.TestCase):
  """Regression tests for hciconfig shim, TCP relay, and VirtualPtyHciBridge."""

  def setUp(self):
    self.temp_dir = tempfile.mkdtemp(prefix='cirque_vbt_sec_')
    self.addCleanup(shutil.rmtree, self.temp_dir, ignore_errors=True)

  def test_hciconfig_shim_quotes_config_literals_safely(self):
    """Quotes/newlines/payloads in runtime_dir or host cannot inject Python."""
    tricky_rt = os.path.join(self.temp_dir, "rt'\"\\;import sys")
    os.makedirs(tricky_rt, exist_ok=True)
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    self.addCleanup(server.stop)
    mgr = DockerVirtualBtManager(
        "127.0.0.1",
        server.control_port,
        server.hci_port,
        server.phy_port,
        runtime_dir=tricky_rt,
    )
    self.addCleanup(mgr.stop_all)
    # Also test regenerating with an adversarial host value.
    mgr.host = "127.0.0.1'); raise RuntimeError('injected') #"
    mgr._generate_hciconfig_shim()
    with open(mgr.hciconfig_path, 'r', encoding='utf-8') as f:
      src = f.read()
    tree = ast.parse(src, filename=mgr.hciconfig_path)
    assigns = {}
    for node in tree.body:
      if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target = node.targets[0]
        if isinstance(target, ast.Name):
          assigns[target.id] = node.value
    self.assertIn('RUNTIME_DIR', assigns)
    self.assertEqual(ast.literal_eval(assigns['RUNTIME_DIR']), tricky_rt)
    self.assertIn('UNIX_CONTROL_SOCKS', assigns)
    self.assertEqual(
        ast.literal_eval(assigns['UNIX_CONTROL_SOCKS'])[1],
        mgr.control_sock_path,
    )

  def test_tcp_to_unix_relay_survives_connect_error_and_serves_next_client(self):
    """u.connect() failure closes sockets cleanly instead of crashing relay."""
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    self.addCleanup(server.stop)
    mgr = DockerVirtualBtManager(
        '127.0.0.1',
        server.control_port,
        server.hci_port,
        server.phy_port,
        runtime_dir=self.temp_dir,
    )
    self.addCleanup(mgr.stop_all)

    # Pick a free TCP port for the relay script.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
      probe.bind(('127.0.0.1', 0))
      relay_port = probe.getsockname()[1]

    unix_sock_path = os.path.join(self.temp_dir, 'deferred.sock')
    proc = subprocess.Popen(
        [sys.executable, mgr.tcp_relay_path, str(relay_port), unix_sock_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    def _stop_proc():
      if proc.poll() is None:
        proc.terminate()
        try:
          proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
          proc.kill()
      if proc.stdout:
        proc.stdout.close()
      if proc.stderr:
        proc.stderr.close()

    self.addCleanup(_stop_proc)

    # Wait for relay TCP port to start listening.
    deadline = time.monotonic() + 3.0
    connected_err = False
    while time.monotonic() < deadline:
      try:
        with socket.create_connection(('127.0.0.1', relay_port), timeout=0.5) as c:
          c.settimeout(1.0)
          # Unix socket does not exist yet -> relay must close c cleanly.
          self.assertEqual(c.recv(64), b'')
          connected_err = True
          break
      except OSError:
        time.sleep(0.05)
    self.assertTrue(connected_err, 'Relay never accepted initial TCP client')
    # Relay process must still be alive after u.connect() failed.
    time.sleep(0.05)
    self.assertIsNone(proc.poll())

    # Now create the Unix server socket and verify a second client succeeds.
    usock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    self.addCleanup(usock.close)
    usock.bind(unix_sock_path)
    usock.listen(2)
    usock.settimeout(2.0)

    with socket.create_connection(('127.0.0.1', relay_port), timeout=2.0) as c2:
      peer_u, _ = usock.accept()
      with peer_u:
        c2.sendall(b'hello-relay')
        self.assertEqual(peer_u.recv(64), b'hello-relay')
        peer_u.sendall(b'world-relay')
        self.assertEqual(c2.recv(64), b'world-relay')

  def test_pty_bridge_write_all_master_loops_partial_writes_and_eagain(self):
    """Partial os.write and BlockingIOError do not drop H4 bytes."""
    bridge = VirtualPtyHciBridge('hci9', '127.0.0.1', 0, runtime_dir=self.temp_dir)
    bridge._running = True
    r_fd, w_fd = os.pipe()
    wake_r, wake_w = os.pipe()
    bridge._wake_r, bridge._wake_w = wake_r, wake_w
    self.addCleanup(os.close, r_fd)
    self.addCleanup(os.close, w_fd)
    self.addCleanup(os.close, wake_r)
    self.addCleanup(os.close, wake_w)

    payload = b'0123456789ABCDEF'
    real_write = os.write
    calls = {'n': 0}

    def flaky_write(fd, data):
      calls['n'] += 1
      if calls['n'] == 1:
        return real_write(fd, bytes(data[:4]))
      if calls['n'] == 2:
        raise BlockingIOError('would block')
      if calls['n'] == 3:
        return real_write(fd, bytes(data[:5]))
      return real_write(fd, bytes(data))

    with mock.patch('cirque.virtual_bt.docker_hci_bridge.os.write', side_effect=flaky_write):
      ok = bridge._write_all_master(w_fd, payload)
    self.assertTrue(ok)
    self.assertGreaterEqual(calls['n'], 4)
    self.assertEqual(os.read(r_fd, 64), payload)

  def test_pty_bridge_exits_cleanly_on_eof_and_joins_before_closing(self):
    """EOF on either side stops _pump_loop (no busy spin); stop joins first."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.addCleanup(srv.close)
    srv.bind(('127.0.0.1', 0))
    srv.listen(2)
    port = srv.getsockname()[1]

    # Case 1: peer TCP EOF exits _pump_loop cleanly.
    b1 = VirtualPtyHciBridge('hci_eof', '127.0.0.1', port, runtime_dir=self.temp_dir)
    b1.start()
    self.addCleanup(b1.stop)
    peer1, _ = srv.accept()
    peer1.close()
    b1._thread.join(timeout=2.0)
    self.assertFalse(b1._thread.is_alive())
    self.assertFalse(b1._running)

    # Case 2: stop() joins _thread BEFORE closing master_fd/slave_fd/_sock.
    b2 = VirtualPtyHciBridge('hci_stop', '127.0.0.1', port, runtime_dir=self.temp_dir)
    b2.start()
    peer2, _ = srv.accept()
    self.addCleanup(peer2.close)
    events = []
    orig_join = b2._thread.join
    orig_cleanup = b2._cleanup_resources

    def tracked_join(*args, **kwargs):
      events.append('join')
      return orig_join(*args, **kwargs)

    def tracked_cleanup():
      events.append('cleanup')
      return orig_cleanup()

    b2._thread.join = tracked_join
    b2._cleanup_resources = tracked_cleanup
    start_t = time.monotonic()
    b2.stop()
    self.assertLess(time.monotonic() - start_t, 0.5)
    self.assertEqual(events, ['join', 'cleanup'])
    self.assertIsNone(b2.master_fd)
    self.assertIsNone(b2.slave_fd)
    self.assertFalse(os.path.lexists(b2.symlink_path))

    # Case 3: stop() still calls join() before cleanup if thread exited first.
    b3 = VirtualPtyHciBridge(
        'hci_exited', '127.0.0.1', port, runtime_dir=self.temp_dir
    )
    b3.start()
    self.addCleanup(b3.stop)
    peer3, _ = srv.accept()
    peer3.close()
    deadline = time.monotonic() + 2.0
    while b3._thread.is_alive() and time.monotonic() < deadline:
      time.sleep(0.01)
    self.assertFalse(b3._thread.is_alive())
    events3 = []
    orig_join3 = b3._thread.join
    orig_cleanup3 = b3._cleanup_resources
    b3._thread.join = (
        lambda *a, **kw: (events3.append('join'), orig_join3(*a, **kw))[1]
    )
    b3._cleanup_resources = (
        lambda: (events3.append('cleanup'), orig_cleanup3())[1]
    )
    b3.stop()
    self.assertEqual(events3, ['join', 'cleanup'])

  def test_pty_bridge_start_cleans_up_on_connection_failure(self):
    """Failing socket.create_connection in start() leaves no leaked FDs/symlink."""
    b = VirtualPtyHciBridge('hci_fail', '127.0.0.1', 1, runtime_dir=self.temp_dir)
    with mock.patch(
        'cirque.virtual_bt.docker_hci_bridge.socket.create_connection',
        side_effect=OSError('refused'),
    ):
      with self.assertRaises(OSError):
        b.start()
    self.assertIsNone(b.master_fd)
    self.assertIsNone(b.slave_fd)
    self.assertIsNone(b._wake_r)
    self.assertIsNone(b._wake_w)
    self.assertFalse(os.path.lexists(b.symlink_path))

  def test_manager_stop_all_cleans_up_orphaned_pty_bridges(self):
    """stop_all() stops pty_bridges even when adapter_bridges lacks the cid."""
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    self.addCleanup(server.stop)
    mgr = DockerVirtualBtManager(
        '127.0.0.1',
        server.control_port,
        server.hci_port,
        server.phy_port,
        runtime_dir=self.temp_dir,
    )
    orphan = mock.MagicMock()
    mgr.pty_bridges['orphan_hci'] = orphan
    mgr.stop_all()
    orphan.stop.assert_called_once()
    self.assertEqual(mgr.pty_bridges, {})


class TestHciH4AndLinkLayerAndServer(unittest.TestCase):
  """Regression tests for hci_h4.py, link_layer.py, server.py, client.py, controller.py."""

  def test_le_read_buffer_size_v2_is_6_bytes_per_spec(self):
    """LE_Read_Buffer_Size [v2] return params are exactly 6 bytes (<HBHB)."""
    state = VirtualControllerState('hci0', 'AA:BB:CC:DD:EE:01')
    reply = build_static_hci_reply(HciOpcode.LE_READ_BUFFER_SIZE_V2, state)
    self.assertEqual(len(reply), 6)
    self.assertEqual(reply, struct.pack('<HBHB', 251, 16, 0, 0))

    hub = LinkLayerHub()
    ctrl = VirtualBluetoothController('hci0', 'AA:BB:CC:DD:EE:01', hub)
    self.addCleanup(ctrl.close)
    captured = []
    ctrl.add_h4_sink(captured.append)
    ctrl.process_h4_packet(
        H4Packet(
            H4PacketType.COMMAND,
            struct.pack('<HB', HciOpcode.LE_READ_BUFFER_SIZE_V2, 0),
        )
    )
    self.assertEqual(len(captured), 1)
    evt = captured[0]
    self.assertEqual(evt[2], 10)  # 4 header bytes + 6 return param bytes
    self.assertEqual(evt[6], 0x00)
    self.assertEqual(evt[7:], struct.pack('<HBHB', 251, 16, 0, 0))

  def test_link_layer_stream_reader_rejects_oversized_and_clears_buffer(self):
    """Oversized LinkLayer frame clears buffer and raises ValueError."""
    reader = LinkLayerStreamReader()
    oversized_hdr = struct.pack('!I', MAX_FRAME_LEN + 1) + b'garbage-bytes'
    with self.assertRaisesRegex(ValueError, 'Oversized LinkLayer frame'):
      reader.feed(oversized_hdr)
    self.assertEqual(len(reader._buffer), 0)

    valid = LinkLayerFrame(
        pdu_type=LinkLayerPduType.ADV_IND.value,
        src_bd_addr='AA:BB:CC:DD:EE:01',
    )
    parsed = reader.feed(valid.to_wire_bytes())
    self.assertEqual(len(parsed), 1)
    self.assertEqual(parsed[0].src_bd_addr, 'AA:BB:CC:DD:EE:01')

  def test_link_layer_hub_per_peer_lock_prevents_interleaved_frames(self):
    """Concurrent transmit() to a peer socket never interleaves frame bytes."""
    hub = LinkLayerHub()
    sent_chunks = []
    in_sendall = {'active': 0, 'overlap': False}
    check_lock = threading.Lock()

    class ChunkingSocket:

      def fileno(self):
        return 777

      def sendall(self, data):
        with check_lock:
          in_sendall['active'] += 1
          if in_sendall['active'] > 1:
            in_sendall['overlap'] = True
        try:
          mid = len(data) // 2
          sent_chunks.append(data[:mid])
          time.sleep(0.005)
          sent_chunks.append(data[mid:])
        finally:
          with check_lock:
            in_sendall['active'] -= 1

    hub.add_peer_socket(ChunkingSocket())
    barrier = threading.Barrier(4)

    def worker(idx):
      barrier.wait()
      for seq in range(5):
        hub.transmit(
            LinkLayerFrame(
                pdu_type=LinkLayerPduType.ADV_IND.value,
                src_bd_addr=f'AA:BB:CC:00:{idx:02X}:{seq:02X}',
                payload_hex='020106',
            )
        )

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
      t.start()
    for t in threads:
      t.join(timeout=5.0)
      self.assertFalse(t.is_alive())

    self.assertFalse(in_sendall['overlap'], 'Concurrent sendall overlapped!')
    reader = LinkLayerStreamReader()
    frames = reader.feed(b''.join(sent_chunks))
    self.assertEqual(len(frames), 20)

  def test_server_control_line_cap_and_phy_oversized_frame_close_conn(self):
    """Server enforces MAX_CONTROL_LINE_BYTES and closes oversized PHY peers."""
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    self.addCleanup(server.stop)

    # 1. Control line exceeding cap without newline closes connection.
    with mock.patch.object(vbt_server, 'MAX_CONTROL_LINE_BYTES', 256):
      with socket.create_connection(
          ('127.0.0.1', server.control_port), timeout=2.0
      ) as sock:
        sock.settimeout(2.0)
        sock.sendall(b'A' * 512)
        self.assertEqual(sock.recv(64), b'')

    # 2. Oversized PHY frame closes peer connection cleanly without crashing.
    with socket.create_connection(
        ('127.0.0.1', server.phy_port), timeout=2.0
    ) as phy_sock:
      phy_sock.settimeout(2.0)
      phy_sock.sendall(struct.pack('!I', MAX_FRAME_LEN + 100) + b'xxxx')
      self.assertEqual(phy_sock.recv(64), b'')

    # Server control plane remains healthy after both abusive peers.
    ctl = VirtualBtControlClient('127.0.0.1', server.control_port)
    self.assertEqual(ctl.request({'cmd': 'ping'})['status'], 'ok')

  def test_server_connect_remote_phy_validation_and_timeout(self):
    """connect_remote_phy validates host/port/timeout and RPC returns error."""
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    self.addCleanup(server.stop)

    for bad_host in ('', '   ', 'bad host', 123):
      with self.assertRaises(ValueError):
        server.connect_remote_phy(bad_host, 1234)
    for bad_port in (0, -1, 65536, True, 'notaport'):
      with self.assertRaises(ValueError):
        server.connect_remote_phy('127.0.0.1', bad_port)
    with self.assertRaises(ValueError):
      server.connect_remote_phy('127.0.0.1', 1234, timeout=0)

    ctl = VirtualBtControlClient('127.0.0.1', server.control_port)
    resp = ctl.bridge_remote_phy('', 0)
    self.assertEqual(resp['status'], 'error')
    resp_port = ctl.bridge_remote_phy('127.0.0.1', 70000)
    self.assertEqual(resp_port['status'], 'error')

  def test_control_client_caps_response_buffer(self):
    """VirtualBtControlClient.request raises ValueError above cap."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.addCleanup(srv.close)
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def flood_server():
      conn, _ = srv.accept()
      with conn:
        conn.recv(1024)
        try:
          conn.sendall(b'{"a":"' + b'x' * 2048 + b'"}\n')
        except OSError:
          return

    t = threading.Thread(target=flood_server, daemon=True)
    t.start()
    ctl = VirtualBtControlClient('127.0.0.1', port, timeout=2.0)
    with mock.patch.object(vbt_client, 'MAX_CONTROL_LINE_BYTES', 256):
      with self.assertRaisesRegex(ValueError, 'exceeds'):
        ctl.request({'cmd': 'ping'})
    t.join(timeout=2.0)

  def test_h4_client_parse_le_meta_bounds_malformed_acl_rx_exit_and_tx_lock(self):
    """H4TcpClient survives 12B adv report, short ACL, notifies on exit, serializes TX."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.addCleanup(srv.close)
    srv.bind(('127.0.0.1', 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    client = H4TcpClient('127.0.0.1', port, timeout=2.0)
    self.addCleanup(client.close)
    peer, _ = srv.accept()
    self.addCleanup(peer.close)

    # 1. 12-byte LE Advertising Report (missing data_len byte at index 12)
    # must NOT raise IndexError or kill _rx_loop.
    truncated_adv_params = bytes([
        LeSubEventCode.ADVERTISING_REPORT,
        1,
        0x00,
        0x00,
        1, 2, 3, 4, 5, 6,
    ])  # 10 bytes -> event_payload len = 12
    truncated_evt = H4Packet(
        H4PacketType.EVENT,
        struct.pack('<BB', HciEventCode.LE_META_EVENT, len(truncated_adv_params))
        + truncated_adv_params,
    )
    # 2. Malformed/short ACL continuation packet (< 8 bytes payload) must be
    # logged and skipped without killing _rx_loop.
    short_acl = H4Packet(
        H4PacketType.ACL_DATA,
        struct.pack('<HH', 0x1040, 2) + b'\xaa\xbb',
    )
    # 3. Valid connection complete + valid ACL right after both malformed packets!
    conn_evt = build_le_connection_complete_event(
        0x00, 0x0040, 0, 0, 'AA:BB:CC:DD:EE:02'
    )
    valid_acl = build_acl_packet(0x0040, ATT_CID, b'\x0b\x42')
    peer.sendall(
        truncated_evt.to_bytes()
        + short_acl.to_bytes()
        + conn_evt.to_bytes()
        + valid_acl.to_bytes()
    )
    self.assertEqual(client.wait_for_connection('AA:BB:CC:DD:EE:02', timeout=2.0), 0x0040)
    h, cid, data = client.receive_acl_l2cap(timeout=2.0)
    self.assertEqual((h, cid, data), (0x0040, ATT_CID, b'\x0b\x42'))
    self.assertEqual(client._adv_reports, [])

    # 4. send_acl_l2cap must NOT hold _cv across sock.sendall() and must
    # serialize with send_command() under _tx_lock without interleaving.
    in_sendall = threading.Event()
    release_sendall = threading.Event()
    cv_acquired_during_send = threading.Event()
    overlap_detected = {'overlap': False, 'active': 0}
    overlap_lock = threading.Lock()
    real_sock = client.sock

    class _WrappedSock:

      def __getattr__(self, name):
        return getattr(real_sock, name)

      def sendall(self, raw):
        with overlap_lock:
          overlap_detected['active'] += 1
          if overlap_detected['active'] > 1:
            overlap_detected['overlap'] = True
        try:
          in_sendall.set()
          release_sendall.wait(2.0)
          return real_sock.sendall(raw)
        finally:
          with overlap_lock:
            overlap_detected['active'] -= 1

    client.sock = _WrappedSock()
    try:
      tx_thread = threading.Thread(
          target=client.send_acl_l2cap,
          args=(0x0040, ATT_CID, b'\x02\xf7\x00', 1),
          daemon=True,
      )
      tx_thread.start()
      self.assertTrue(in_sendall.wait(2.0))

      # Concurrent send_command must wait on _tx_lock rather than overlapping!
      cmd_err = []

      def run_cmd():
        try:
          client.send_command(HciOpcode.RESET, timeout=0.3)
        except TimeoutError:
          return
        except OSError as exc:
          cmd_err.append(exc)

      cmd_thread = threading.Thread(target=run_cmd, daemon=True)
      cmd_thread.start()

      # Another thread must be able to acquire client._cv immediately!
      def check_cv():
        with client._cv:
          cv_acquired_during_send.set()

      probe = threading.Thread(target=check_cv, daemon=True)
      probe.start()
      self.assertTrue(
          cv_acquired_during_send.wait(1.0),
          'send_acl_l2cap held _cv across blocking sock.sendall()',
      )
      probe.join(timeout=1.0)
      release_sendall.set()
      tx_thread.join(timeout=2.0)
      cmd_thread.join(timeout=2.0)
      self.assertFalse(tx_thread.is_alive())
      self.assertFalse(cmd_thread.is_alive())
      self.assertEqual(cmd_err, [])
      self.assertFalse(overlap_detected['overlap'])
    finally:
      client.sock = real_sock

    # 5. Closing peer wakes waiters via _rx_loop finally: notify_all().
    woke = threading.Event()

    def waiter():
      with client._cv:
        while client._running:
          client._cv.wait(timeout=5.0)
        woke.set()

    wt = threading.Thread(target=waiter, daemon=True)
    wt.start()
    time.sleep(0.05)
    peer.close()
    self.assertTrue(woke.wait(2.0), '_rx_loop did not notify _cv on exit')
    wt.join(timeout=1.0)

  def test_controller_short_acl_start_fragments_and_state_cleanup(self):
    """Controller buffers <4B start fragments and clears state on disconnect/reset."""
    hub = LinkLayerHub()
    c_central = VirtualBluetoothController('hci0', '00:11:22:33:44:01', hub)
    c_periph = VirtualBluetoothController('hci1', '00:11:22:33:44:02', hub)
    self.addCleanup(c_central.close)
    self.addCleanup(c_periph.close)

    # Establish connection between central and peripheral.
    create_conn = (
        struct.pack('<HHBB', 0x0060, 0x0030, 0x00, 0x00)
        + str_to_bdaddr_bytes(c_periph.state.bd_addr)
        + struct.pack('<BHHHHHH', 0x00, 24, 24, 0, 500, 0, 0)
    )
    c_central.process_h4_packet(
        H4Packet(
            H4PacketType.COMMAND,
            struct.pack('<HB', HciOpcode.LE_CREATE_CONNECTION, len(create_conn))
            + create_conn,
        )
    )
    handle = next(iter(c_central.state.connections))

    rx_frames = []
    c_periph.add_h4_sink(rx_frames.append)

    # First inject a stale partial fragment on handle; a new start fragment
    # (< 4 bytes) must replace it!
    c_central._acl_rx_reassembly[handle] = bytearray(b'\xde\xad\xbe')

    # Send L2CAP PDU split into: 2-byte start fragment (PB=0x00),
    # 1-byte continuation (PB=0x01), and remaining 1-byte header + payload.
    att_payload = b'\x12\x03\x00hello'
    l2cap = struct.pack('<HH', len(att_payload), ATT_CID) + att_payload
    frags = [(0x00, l2cap[:2]), (0x01, l2cap[2:3]), (0x01, l2cap[3:])]
    for pb, frag in frags:
      acl_hdr = struct.pack('<HH', (handle & 0x0FFF) | (pb << 12), len(frag))
      c_central.process_h4_packet(H4Packet(H4PacketType.ACL_DATA, acl_hdr + frag))

    acl_events = [raw for raw in rx_frames if raw[0] == H4PacketType.ACL_DATA]
    self.assertEqual(len(acl_events), 1)
    self.assertEqual(acl_events[0][5:], l2cap)
    self.assertNotIn(handle, c_central._acl_rx_reassembly)

    # Leave a partial fragment pending on central and peripheral; DISCONNECT
    # must clear central's reassembly entry and LL_TERMINATE_IND must clear peripheral's!
    c_central._acl_rx_reassembly[handle] = bytearray(b'\x01\x02')
    periph_handle = next(iter(c_periph.state.connections))
    c_periph._acl_rx_reassembly[periph_handle] = bytearray(b'\x03\x04')

    disc_params = struct.pack('<HB', handle, 0x13)
    c_central.process_h4_packet(
        H4Packet(
            H4PacketType.COMMAND,
            struct.pack('<HB', HciOpcode.DISCONNECT, len(disc_params))
            + disc_params,
        )
    )
    self.assertNotIn(handle, c_central._acl_rx_reassembly)
    self.assertNotIn(periph_handle, c_periph._acl_rx_reassembly)

    # Populate initiating, filter_accept_list, and _acl_rx_reassembly; RESET
    # must clear all of them!
    c_central.state.initiating = True
    c_central.state.initiating_params = {'peer_addr': 'AA:BB:CC:DD:EE:FF'}
    c_central.state.filter_accept_list['AA:BB:CC:DD:EE:FF'] = 0
    c_central._acl_rx_reassembly[0x0040] = bytearray(b'\xaa')
    c_central.process_h4_packet(
        H4Packet(H4PacketType.COMMAND, struct.pack('<HB', HciOpcode.RESET, 0))
    )
    self.assertFalse(c_central.state.initiating)
    self.assertEqual(c_central.state.initiating_params, {})
    self.assertEqual(c_central.state.filter_accept_list, {})
    self.assertEqual(c_central._acl_rx_reassembly, {})

    # Same cleanup via VirtualBluetoothServer.reset_all_controllers().
    srv = VirtualBluetoothServer(host='127.0.0.1')
    srv.start()
    self.addCleanup(srv.stop)
    ctrl = srv.create_controller('hci_rst', dedicated_port=False)
    ctrl.state.initiating = True
    ctrl.state.filter_accept_list['11:22:33:44:55:66'] = 0
    ctrl._acl_rx_reassembly[0x0040] = bytearray(b'\xbb')
    srv.reset_all_controllers()
    self.assertFalse(ctrl.state.initiating)
    self.assertEqual(ctrl.state.filter_accept_list, {})
    self.assertEqual(ctrl._acl_rx_reassembly, {})


class TestAttDbAndAdapterBridgeHardening(unittest.TestCase):
  """Regression tests for att_db.py and adapter_bridge.py."""

  def test_uuid_matches_handles_invalid_inputs_without_raising(self):
    """uuid_matches returns False for non-2/16-byte bytes or invalid strings."""
    self.assertFalse(uuid_matches(b'', 0x2800))
    self.assertFalse(uuid_matches(b'\x01\x02\x03', 0x2800))
    self.assertFalse(uuid_matches(b'\x01\x02\x03', b'\x01\x02\x03'))
    self.assertFalse(uuid_matches(b'\x00' * 17, 0x2800))
    self.assertFalse(uuid_matches('not-a-uuid', 0x2800))
    self.assertTrue(uuid_matches(0x2800, '00002800-0000-1000-8000-00805f9b34fb'))

  def test_att_prepare_write_queue_cap_and_cccd_execute_write(self):
    """Prepare Write enforces cap; Execute Write validates and notifies CCCD."""
    db = AttDatabase(start_handle=1)
    svc_h = db.add_primary_service(0xFE88)
    _, val_h = db.add_characteristic(
        svc_h, 0x2A00, properties=0x28, with_cccd=True
    )
    cccd_h = db.find_cccd_for_char(val_h)
    self.assertIsNotNone(cccd_h)

    att_srv = AttServer(db, max_prepare_write_queue=2)
    writes = []
    cccds = []
    att_srv.on_write_callback = lambda h, d: writes.append((h, d))
    att_srv.on_cccd_callback = lambda h, v: cccds.append((h, v))

    # 1. Queue cap returns ATT_ERR_PREPARE_QUEUE_FULL on 3rd item.
    r1 = att_srv.handle_request(0x0040, encode_prepare_write_req(val_h, 0, b'ab'))
    r2 = att_srv.handle_request(0x0040, encode_prepare_write_req(val_h, 2, b'cd'))
    r3 = att_srv.handle_request(0x0040, encode_prepare_write_req(val_h, 4, b'ef'))
    self.assertNotEqual(r1[0], ATT_OP_ERROR_RSP)
    self.assertNotEqual(r2[0], ATT_OP_ERROR_RSP)
    self.assertEqual(r3[0], ATT_OP_ERROR_RSP)
    self.assertEqual(
        decode_error_rsp(r3),
        (ATT_OP_PREPARE_WRITE_REQ, val_h, ATT_ERR_PREPARE_QUEUE_FULL),
    )
    # Cancel queue.
    att_srv.handle_request(0x0040, encode_execute_write_req(0x00))

    # 2. Execute Write on CCCD with wrong length (1 byte) is rejected atomically.
    att_srv.handle_request(0x0040, encode_prepare_write_req(cccd_h, 0, b'\x02'))
    bad_exec = att_srv.handle_request(0x0040, encode_execute_write_req(0x01))
    self.assertEqual(bad_exec[0], ATT_OP_ERROR_RSP)
    self.assertEqual(decode_error_rsp(bad_exec)[2], ATT_ERR_INVALID_ATTR_VALUE_LEN)
    self.assertEqual(cccds, [])
    self.assertEqual(writes, [])

    # 3. Execute Write on CCCD with 2 bytes updates cccd_states and fires on_cccd_callback.
    att_srv.handle_request(0x0040, encode_prepare_write_req(cccd_h, 0, b'\x02'))
    att_srv.handle_request(0x0040, encode_prepare_write_req(cccd_h, 1, b'\x00'))
    ok_exec = att_srv.handle_request(0x0040, encode_execute_write_req(0x01))
    self.assertEqual(ok_exec, struct.pack('<B', ATT_OP_EXECUTE_WRITE_RSP))
    self.assertEqual(cccds, [(cccd_h, CCCD_INDICATE)])
    self.assertEqual(writes, [])
    self.assertTrue(att_srv.is_indication_enabled(cccd_h, conn_handle=0x0040))

  def test_att_server_scopes_mtu_cccd_and_prepare_queue_per_conn_handle(self):
    """Per-connection ATT state does not bleed across distinct conn_handles."""
    db = AttDatabase(start_handle=1)
    svc_h = db.add_primary_service(0xFE88)
    _, val1_h = db.add_characteristic(
        svc_h, '11110001-2222-3333-4444-555566667777', properties=0x28, with_cccd=True
    )
    _, _ = db.add_characteristic(
        svc_h, '11110002-2222-3333-4444-555566667777', properties=0x08
    )
    cccd_h = db.find_cccd_for_char(val1_h)

    att_srv = AttServer(db, mtu=247)
    # Conn 0x0040 negotiates MTU 247, enables CCCD, and queues prepare write.
    att_srv.handle_request(0x0040, encode_exchange_mtu_req(247))
    att_srv.handle_request(
        0x0040, encode_write_req(cccd_h, struct.pack('<H', CCCD_NOTIFY))
    )
    att_srv.handle_request(0x0040, encode_prepare_write_req(val1_h, 0, b'conn40'))

    # Conn 0x0041 stays at default MTU 23, CCCD disabled, empty prepare queue.
    self.assertEqual(att_srv.get_effective_mtu(0x0040), 247)
    self.assertEqual(att_srv.get_effective_mtu(0x0041), 23)
    self.assertTrue(att_srv.is_notification_enabled(cccd_h, conn_handle=0x0040))
    self.assertFalse(att_srv.is_notification_enabled(cccd_h, conn_handle=0x0041))

    char_req = encode_read_by_type_req(1, 0xFFFF, GATT_CHARACTERISTIC_UUID16)
    rsp_40 = att_srv.handle_request(0x0040, char_req)
    rsp_41 = att_srv.handle_request(0x0041, char_req)
    self.assertEqual(len(decode_read_by_type_rsp(rsp_40)), 2)
    self.assertLessEqual(len(rsp_41), 23)
    self.assertEqual(len(decode_read_by_type_rsp(rsp_41)), 1)

    # Execute Write on 0x0041 does NOT commit 0x0040's queued data.
    att_srv.handle_request(0x0041, encode_execute_write_req(0x01))
    self.assertEqual(db.attributes[val1_h].value, b'')
    # Resetting 0x0041 does NOT disturb 0x0040.
    att_srv.reset_connection_state(0x0041)
    self.assertEqual(att_srv.get_effective_mtu(0x0040), 247)
    self.assertTrue(att_srv.is_notification_enabled(cccd_h, conn_handle=0x0040))
    att_srv.handle_request(0x0040, encode_execute_write_req(0x01))
    self.assertEqual(db.attributes[val1_h].value, b'conn40')

  def test_att_decoders_reject_invalid_element_lengths(self):
    """ATT response decoders validate elem_len >= 4 / >= 5 and FindInfo fmt."""
    for bad_len in (0, 1, 3):
      with self.assertRaises(ValueError):
        decode_read_by_group_type_rsp(
            bytes([ATT_OP_READ_BY_GROUP_TYPE_RSP, bad_len, 1, 0, 2, 0])
        )
    for bad_len in (0, 1, 4):
      with self.assertRaises(ValueError):
        decode_read_by_type_rsp(
            bytes([ATT_OP_READ_BY_TYPE_RSP, bad_len, 1, 0, 2, 3, 0])
        )
    with self.assertRaises(ValueError):
      decode_find_info_rsp(bytes([ATT_OP_FIND_INFO_RSP, 0x03, 1, 0, 2, 0]))

  def test_adapter_bridge_callbacks_and_readvertise_run_outside_locks(self):
    """ATT callbacks and auto-readvertise execute outside _lock and _sync_lock."""
    bridge = VirtualBluezAdapterBridge(
        'hci0', '02:00:00:00:00:01', '127.0.0.1', 0,
        profile=_make_test_profile(),
        auto_readvertise_on_disconnect=True,
    )
    db = AttDatabase(start_handle=1)
    svc_h = db.add_primary_service(0xFE88)
    _, val_h = db.add_characteristic(svc_h, 0x2A00, properties=0x28, with_cccd=True)
    cccd_h = db.find_cccd_for_char(val_h)
    bridge.set_att_database(db)
    bridge._custom_adv_params = (b'\x02\x01\x06', b'', None)

    def assert_locks_free_from_other_thread(label):
      acquired = threading.Event()

      def probe():
        # Both _sync_lock and _lock must be free when callbacks/readvertise run!
        if bridge._sync_lock.acquire(blocking=False):
          try:
            if bridge._lock.acquire(blocking=False):
              try:
                acquired.set()
              finally:
                bridge._lock.release()
          finally:
            bridge._sync_lock.release()

      t = threading.Thread(target=probe, daemon=True)
      t.start()
      t.join(timeout=1.0)
      self.assertTrue(acquired.is_set(), f'Bridge locks still held during {label}')

    events = []

    class FakeH4:

      def __init__(self):
        self._cv = threading.Condition()
        self._adv_reports = []
        self._connections = {0x0040: {'peer_bd_addr': '02:00:00:00:00:02', 'generation': 1}}
        self._conn_generation_seq = 1
        self._acl_packets = []

      def send_acl_l2cap(self, handle, cid, pdu, expected_generation=None):
        del handle, cid, pdu, expected_generation
        return True

      def start_advertising(self, adv_data, scan_rsp_data=b'', bd_addr=None):
        del adv_data, scan_rsp_data, bd_addr
        assert_locks_free_from_other_thread('auto_readvertise')
        events.append('readvertise')

    h4 = FakeH4()
    bridge.h4_client = h4
    bridge._sync_from_h4_client()

    bridge.on_write_callback = lambda data: (
        assert_locks_free_from_other_thread('on_write_callback'),
        events.append(('write', data)),
    )
    bridge.on_cccd_callback = lambda h, v: (
        assert_locks_free_from_other_thread('on_cccd_callback'),
        events.append(('cccd', h, v)),
    )

    h4._acl_packets = [
        (0x0040, ATT_CID, encode_write_req(cccd_h, struct.pack('<H', CCCD_INDICATE))),
        (0x0040, ATT_CID, encode_write_req(val_h, b'hi')),
    ]
    bridge._sync_from_h4_client()
    self.assertEqual(events, [('cccd', cccd_h, CCCD_INDICATE), ('write', b'hi')])

    # Trigger disconnect -> auto_readvertise must also run outside both locks.
    h4._connections.clear()
    bridge._sync_from_h4_client()
    self.assertIn('readvertise', events)

  def test_adapter_bridge_stop_joins_poll_thread_before_clearing_h4_and_reset_sync_lock(self):
    """stop() joins _poll_thread before clearing h4_client; reset() takes _sync_lock."""
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    self.addCleanup(server.stop)
    ctrl = server.create_controller(dedicated_port=True)
    bridge = VirtualBluezAdapterBridge(
        ctrl.state.controller_id,
        ctrl.state.bd_addr,
        '127.0.0.1',
        ctrl.dedicated_hci_port,
        profile=_make_test_profile(),
    )
    bridge.start()
    poll_thread = bridge._poll_thread
    self.assertIsNotNone(poll_thread)
    self.assertTrue(poll_thread.is_alive())

    # Verify reset() acquires _sync_lock (blocks while another thread holds it).
    reset_entered = threading.Event()
    reset_done = threading.Event()
    with bridge._sync_lock:
      def do_reset():
        reset_entered.set()
        bridge.reset()
        reset_done.set()

      rt = threading.Thread(target=do_reset, daemon=True)
      rt.start()
      self.assertTrue(reset_entered.wait(1.0))
      time.sleep(0.05)
      self.assertFalse(reset_done.is_set(), 'reset() bypassed _sync_lock')
    rt.join(timeout=3.0)
    self.assertTrue(reset_done.is_set())

    bridge.stop()
    self.assertFalse(poll_thread.is_alive())
    self.assertIsNone(bridge.h4_client)

  def test_adapter_bridge_find_by_type_value_rsp_and_discover_gatt_bounds(self):
    """ATT_OP_FIND_BY_TYPE_VALUE_RSP is delivered; discover_gatt enforces bounds & 0x2803 stop."""
    profile = _make_test_profile()
    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    self.addCleanup(server.stop)
    c0 = server.create_controller(dedicated_port=True)
    c1 = server.create_controller(dedicated_port=True)

    central = VirtualBluezAdapterBridge(
        c0.state.controller_id, c0.state.bd_addr, '127.0.0.1', c0.dedicated_hci_port,
        profile=profile,
    )
    periph = VirtualBluezAdapterBridge(
        c1.state.controller_id, c1.state.bd_addr, '127.0.0.1', c1.dedicated_hci_port,
        profile=profile,
    )
    self.addCleanup(central.stop)
    self.addCleanup(periph.stop)
    central.start()
    periph.start()

    # Build a DB where indicate characteristic has NO CCCD, followed by a third
    # characteristic that DOES have a CCCD. discover_gatt must stop at 0x2803
    # and NOT steal the third characteristic's CCCD!
    db = AttDatabase(start_handle=1)
    svc_h = db.add_primary_service(profile.service_uuid)
    db.add_characteristic(svc_h, profile.write_char_uuid, properties=0x08)
    db.add_characteristic(
        svc_h, profile.indicate_char_uuid, properties=0x20, with_cccd=False
    )
    db.add_characteristic(
        svc_h, '22220003-3333-4444-5555-666677778888', properties=0x10, with_cccd=True
    )
    periph.set_att_database(db)
    periph.start_profile_advertising(discriminator=1)

    handle = central.connect_to_peripheral(periph.bd_addr, auto_discover=False)

    # 1. Verify ATT_OP_FIND_BY_TYPE_VALUE_RSP (0x07) flows end-to-end.
    fbv_rsp = central.send_att_request(
        handle,
        encode_find_by_type_value_req(
            1, 0xFFFF, GATT_PRIMARY_SERVICE_UUID16, profile.service_uuid16
        ),
        timeout=2.0,
    )
    self.assertEqual(fbv_rsp[0], ATT_OP_FIND_BY_TYPE_VALUE_RSP)
    self.assertEqual(decode_find_by_type_value_rsp(fbv_rsp)[0][0], svc_h)

    # 2. discover_gatt must NOT steal the next characteristic's CCCD across 0x2803!
    with self.assertRaisesRegex(RuntimeError, 'CCCD.*not found'):
      central.discover_gatt(handle, timeout=2.0)

    # 3. Malformed short MTU rsp (<3 bytes) & short elem_len (<4 / <5) do not raise struct.error.
    stub_bridge = VirtualBluezAdapterBridge(
        'stub', '02:00:00:00:00:99', '127.0.0.1', 0, profile=profile
    )
    responses = iter([
        bytes([ATT_OP_EXCHANGE_MTU_RSP, 0xF7]),  # truncated < 3 bytes -> fallback 23
        bytes([ATT_OP_READ_BY_GROUP_TYPE_RSP, 3, 1, 0, 2]),  # elem_len < 4 -> break
    ])
    stub_bridge.send_att_request = lambda h, pdu, timeout=3.0: next(responses)
    with self.assertRaisesRegex(RuntimeError, 'service not found'):
      stub_bridge.discover_gatt(0x0040, timeout=1.0)

    responses2 = iter([
        struct.pack('<BH', ATT_OP_EXCHANGE_MTU_RSP, 247),
        struct.pack('<BBHHH', ATT_OP_READ_BY_GROUP_TYPE_RSP, 6, 1, 5, profile.service_uuid16),
        bytes([ATT_OP_READ_BY_TYPE_RSP, 4, 2, 0, 8, 3]),  # char_elem_len < 5 -> break
    ])
    stub_bridge.send_att_request = lambda h, pdu, timeout=3.0: next(responses2)
    with self.assertRaisesRegex(RuntimeError, 'characteristics missing'):
      stub_bridge.discover_gatt(0x0040, timeout=1.0)


class TestBluezDbusHardening(unittest.TestCase):
  """Regression tests for bluez_dbus_daemon, bluez_gatt_mixin, bluez_gatt_helpers."""

  def test_resolve_controller_id_supports_non_hci_names(self):
    """_resolve_controller_id extracts parts[3] for any /org/bluez/<cid>."""
    self.assertEqual(
        BluezDbusVirtualService._resolve_controller_id('/org/bluez/android_hci0'),
        'android_hci0',
    )
    self.assertEqual(
        BluezDbusVirtualService._resolve_controller_id(
            '/org/bluez/bt0/dev_AA_BB_CC_DD_EE_FF/service00/char00'
        ),
        'bt0',
    )
    self.assertEqual(
        BluezDbusVirtualService._resolve_controller_id('/org/bluez/hci2'),
        'hci2',
    )
    self.assertEqual(
        BluezDbusVirtualService._resolve_controller_id('/org/bluez/'), 'hci0'
    )
    self.assertEqual(BluezDbusVirtualService._resolve_controller_id('/'), 'hci0')

  def test_detach_container_bus_clears_exported_paths_by_conn(self):
    """detach_container_bus removes id(conn) from _exported_paths_by_conn."""
    mgr = types.SimpleNamespace(
        dbus_dir='/nonexistent', adapter_bridges={}, _lock=threading.RLock()
    )
    svc = BluezDbusVirtualService(mgr)
    fake_conn = mock.MagicMock()
    svc._conns['hci0'] = fake_conn
    svc._exported_paths_by_conn[id(fake_conn)] = {'/', '/org/bluez/hci0'}

    svc.detach_container_bus('hci0')
    self.assertNotIn('hci0', svc._conns)
    self.assertNotIn(id(fake_conn), svc._exported_paths_by_conn)
    fake_conn.close_sync.assert_called_once_with(None)

  def test_register_adv_worker_returns_dbus_error_on_exception(self):
    """Exceptions inside _register_adv_worker reply with D-Bus error (no hang)."""
    mgr = types.SimpleNamespace(
        dbus_dir='/nonexistent', adapter_bridges={}, _lock=threading.RLock()
    )
    svc = BluezDbusVirtualService(mgr)
    bridge = mock.MagicMock()
    bridge.profile = _make_test_profile()
    bridge.start_profile_advertising.side_effect = RuntimeError('hci boom')

    done = threading.Event()
    errors = []

    class Inv:

      def return_value(self, _val):
        done.set()

      def return_dbus_error(self, name, msg):
        errors.append((name, msg))
        done.set()

    params = types.SimpleNamespace(unpack=lambda: ('/org/app/adv0', {}))
    with mock.patch(
        'cirque.virtual_bt.bluez_dbus_daemon.query_advertisement_discriminator',
        return_value=1234,
    ):
      svc._handle_adv_manager_method(
          'hci0', bridge, None, ':1.5', 'RegisterAdvertisement', params, Inv()
      )
    self.assertTrue(done.wait(2.0), '_register_adv_worker hung without replying')
    self.assertEqual(errors, [('org.bluez.Error.Failed', 'hci boom')])

  def test_reset_connections_calls_bridge_reset_outside_locks(self):
    """reset_connections releases service._lock and docker_manager._lock first."""
    mgr_lock = threading.RLock()
    bridge = mock.MagicMock()
    mgr = types.SimpleNamespace(
        dbus_dir='/nonexistent',
        adapter_bridges={'hci0': bridge},
        _lock=mgr_lock,
    )
    svc = BluezDbusVirtualService(mgr)
    locks_free = threading.Event()

    def check_reset():
      def probe():
        if svc._lock.acquire(blocking=False):
          try:
            if mgr_lock.acquire(blocking=False):
              try:
                locks_free.set()
              finally:
                mgr_lock.release()
          finally:
            svc._lock.release()

      t = threading.Thread(target=probe, daemon=True)
      t.start()
      t.join(timeout=1.0)

    bridge.reset.side_effect = check_reset
    svc.reset_connections()
    bridge.reset.assert_called_once()
    self.assertTrue(
        locks_free.is_set(),
        'bridge.reset() ran while service._lock or docker_manager._lock was held',
    )

  def test_register_application_and_write_value_offload_on_mainloop_thread(self):
    """RegisterApplication and WriteValue offload off the GLib MainLoop thread."""
    bridge = VirtualBluezAdapterBridge(
        'hci0', '02:00:00:00:00:01', '127.0.0.1', 0, profile=_make_test_profile()
    )
    bridge.connected_handles[0x0040] = '02:00:00:00:00:02'
    mgr = types.SimpleNamespace(
        dbus_dir='/nonexistent',
        adapter_bridges={'hci0': bridge},
        _lock=threading.RLock(),
    )
    svc = BluezDbusVirtualService(mgr)
    svc._running = True
    svc._thread = threading.current_thread()

    # 1. RegisterApplication offloads to worker thread and returns D-Bus error.
    reg_done = threading.Event()
    reg_thread = []
    reg_errors = []

    class RegInv:

      def return_value(self, _v):
        reg_thread.append(threading.current_thread())
        reg_done.set()

      def return_dbus_error(self, name, msg):
        reg_thread.append(threading.current_thread())
        reg_errors.append((name, msg))
        reg_done.set()

    with mock.patch(
        'cirque.virtual_bt.bluez_dbus_daemon.query_app_managed_objects',
        return_value={},
    ):
      svc._handle_gatt_manager_method(
          'hci0',
          bridge,
          object(),
          ':1.7',
          'RegisterApplication',
          types.SimpleNamespace(unpack=lambda: ('/app', {})),
          RegInv(),
      )
    self.assertTrue(reg_done.wait(2.0))
    self.assertEqual(len(reg_errors), 1)
    self.assertEqual(reg_errors[0][0], 'org.bluez.Error.Failed')
    self.assertIsNot(reg_thread[0], threading.current_thread())

    # 2. WriteValue offloads to worker thread and replies on D-Bus.
    try:
      from gi.repository import GLib  # pylint: disable=unused-import,g-import-not-at-top
    except ImportError:
      return
    write_done = threading.Event()
    write_threads = []
    write_payloads = []
    bridge.write_request = lambda h, data: (
        write_threads.append(threading.current_thread()),
        write_payloads.append((h, data)),
    )

    class WriteInv:

      def return_value(self, _v):
        write_done.set()

      def return_dbus_error(self, _n, _m):
        write_done.set()

    svc._handle_gatt_char_method(
        bridge,
        'WriteValue',
        types.SimpleNamespace(unpack=lambda: (b'abc', {})),
        WriteInv(),
    )
    self.assertTrue(write_done.wait(2.0))
    self.assertEqual(write_payloads, [(0x0040, b'abc')])
    self.assertIsNot(write_threads[0], threading.current_thread())

  def test_close_peripheral_fds_shuts_down_socket_before_close(self):
    """_close_peripheral_fds shuts down socket FDs cleanly to unblock readers."""
    s1, s2 = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    self.addCleanup(s2.close)
    raw_fd = s1.detach()

    class Host(BluezGattPeripheralMixin):

      def __init__(self):
        self._lock = threading.RLock()
        self._peripheral_c1_fds = {}
        self._peripheral_c2_fds = {'hci0': raw_fd}
        self._c1_written_controllers = set()

    host = Host()
    reader_exited = threading.Event()

    def blocked_reader():
      try:
        while True:
          data = os.read(raw_fd, 64)
          if not data:
            break
      except OSError:
        pass
      finally:
        reader_exited.set()

    t = threading.Thread(target=blocked_reader, daemon=True)
    t.start()
    time.sleep(0.05)

    host._close_peripheral_fds('hci0')
    self.assertTrue(
        reader_exited.wait(2.0),
        'Socket shutdown did not unblock os.read() before close',
    )
    t.join(timeout=1.0)
    self.assertEqual(s2.recv(16), b'')
    self.assertEqual(host._peripheral_c2_fds, {})

  def test_build_dbus_bus_conf_xml_escapes_socket_path(self):
    """XML metacharacters in socket_path are escaped so bus.conf stays valid XML."""
    adversarial = '/tmp/a&b<allow user="root"/>\'c"/system_bus_socket'
    xml_text = build_dbus_bus_conf_xml(adversarial)
    # Strip DOCTYPE before parsing with stdlib ElementTree.
    body = xml_text[xml_text.index('<busconfig>') :]
    root = ET.fromstring(body)
    listen_elems = root.findall('listen')
    self.assertEqual(len(listen_elems), 1)
    self.assertEqual(listen_elems[0].text, f'unix:path={adversarial}')
    # No injected <allow> directly under <busconfig>.
    self.assertEqual(root.findall('allow'), [])

  def test_g3_bridge_remote_phy_ssrf_and_sanitized_oserror(self):
    """bridge_remote_phy is blocked on container control.sock, allowlisted, and sanitizes OSError."""
    import json
    from cirque.virtual_bt.docker_hci_bridge import DockerVirtualBtManager

    server = VirtualBluetoothServer(host='127.0.0.1')
    server.start()
    self.addCleanup(server.stop)
    ctrl = server.create_controller(controller_id='hci0', dedicated_port=True)
    mgr = DockerVirtualBtManager(
        host='127.0.0.1',
        control_port=server.control_port,
        hci_port=server.hci_port,
        phy_port=server.phy_port,
    )
    self.addCleanup(mgr.stop_all)
    mgr.register_controller('hci0', ctrl.state.bd_addr, ctrl.dedicated_hci_port)

    # 1. Start a real local TCP listener to detect SSRF connection attempts.
    probe_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.addCleanup(probe_srv.close)
    probe_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    probe_srv.bind(('127.0.0.1', 0))
    probe_srv.listen(4)
    probe_port = probe_srv.getsockname()[1]
    accepted = threading.Event()

    def _accept_once():
      probe_srv.settimeout(1.0)
      try:
        conn, _ = probe_srv.accept()
        accepted.set()
        conn.close()
      except OSError:
        pass

    t = threading.Thread(target=_accept_once, daemon=True)
    t.start()

    # Container-scoped control.sock must reject bridge_remote_phy without dialing.
    mounts = {m.split(':')[1]: m.split(':')[0] for m in mgr.get_container_mounts('hci0')}
    c_ctrl = mounts.get('/dev/virtual_bt/control.sock', mgr.control_sock_path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
      s.settimeout(3.0)
      s.connect(c_ctrl)
      req = {'cmd': 'bridge_remote_phy', 'host': '127.0.0.1', 'port': probe_port}
      s.sendall((json.dumps(req) + '\n').encode('utf-8'))
      resp = json.loads(s.makefile('r', encoding='utf-8').readline())
    t.join(timeout=1.5)
    self.assertEqual(resp.get('status'), 'error')
    self.assertFalse(
        accepted.is_set(),
        'bridge_remote_phy over container control.sock opened outbound TCP connection (SSRF)',
    )

    # 2. Non-loopback host must be rejected by default allowlist without dialing.
    ctl = VirtualBtControlClient('127.0.0.1', server.control_port)
    for blocked_host in ('169.254.169.254', '10.0.0.1', 'metadata.google.internal'):
      with self.assertRaises(ValueError):
        server.connect_remote_phy(blocked_host, 80, timeout=0.5)
      resp_blocked = ctl.bridge_remote_phy(blocked_host, 80)
      self.assertEqual(resp_blocked.get('status'), 'error')

    # 3. OSError on unreachable loopback port must return sanitized generic error,
    #    NOT raw OS errno text like "[Errno 111] Connection refused".
    closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_sock.bind(('127.0.0.1', 0))
    closed_port = closed_sock.getsockname()[1]
    closed_sock.close()
    resp_err = ctl.bridge_remote_phy('127.0.0.1', closed_port)
    self.assertEqual(resp_err.get('status'), 'error')
    err_msg = str(resp_err.get('error', ''))
    self.assertNotIn('Errno', err_msg)
    self.assertNotIn('Connection refused', err_msg)

    # 4. Explicit constructor/env allowlist permits a configured host.
    with unittest.mock.patch.dict(
        os.environ,
        {'CIRQUE_VIRTUAL_BT_ALLOWED_REMOTE_PHY_HOSTS': 'peer-env.internal'},
    ):
      srv_allow = VirtualBluetoothServer(
          host='127.0.0.1', allowed_remote_phy_hosts=['10.20.30.40']
      )
      self.assertTrue(srv_allow._is_remote_phy_host_allowed('10.20.30.40'))
      self.assertTrue(srv_allow._is_remote_phy_host_allowed('peer-env.internal'))
      self.assertTrue(srv_allow._is_remote_phy_host_allowed('localhost'))
      self.assertTrue(srv_allow._is_remote_phy_host_allowed('::1'))
      self.assertFalse(srv_allow._is_remote_phy_host_allowed('169.254.169.254'))


if __name__ == '__main__':
  unittest.main()
