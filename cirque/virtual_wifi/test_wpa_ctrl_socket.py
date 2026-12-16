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
"""Hermetic tests for unified WpaCtrlIfaceServer + WpaSupplicantDbusService."""

import os
import shutil
import signal
import socket
import stat
import tempfile
import threading
import unittest
from unittest import mock

from cirque.common.docker_transport import CONTAINER_RUNTIME_DIR_MODE
from cirque.virtual_wifi import wpa_dbus_daemon
from cirque.virtual_wifi.docker_wifi_bridge import DockerVirtualWiFiManager
from cirque.virtual_wifi.server import VirtualWiFiServer
from cirque.virtual_wifi.wpa_ctrl_socket import (
    decode_wpa_ssid,
    is_raw_hex_pmk,
)
from cirque.virtual_wifi.wpa_dbus_daemon import WpaSupplicantDbusService


class WpaCtrlIfaceEventsTest(unittest.TestCase):
  """Tests ctrl_iface ATTACH/DETACH, CTRL-EVENT-*, and security invariants."""

  def setUp(self):
    super().setUp()
    self._sock_dir = tempfile.mkdtemp(prefix='wpa_ctrl_t_', dir='/tmp')
    self._ctrl_dir = os.path.join(self._sock_dir, 'wpa_supplicant')
    self._server = VirtualWiFiServer(
        host='127.0.0.1', control_port=0, mgmt_port=0, data_port=0
    )
    self._server.start()
    self._server.register_ap('TestNet', 'supersecret123')
    self._manager = DockerVirtualWiFiManager(
        server=self._server,
        runtime_dir=self._sock_dir,
        enable_virtual_dhcp=False,
        enable_virtual_ra=False,
    )
    self._manager.register_station(
        'sta-ctrl', idx=0, is_ap=False, mac_addr='02:00:00:00:05:01'
    )
    self._service = WpaSupplicantDbusService(self._manager)
    self._ctrl_path = self._service.attach_ctrl_iface(
        'sta-ctrl', self._ctrl_dir, ifname='wlan0'
    )
    self._cmd = self._open_client('cmd')
    self._evt = self._open_client('evt')
    self.assertEqual(self._rpc(self._evt, 'ATTACH'), 'OK\n')

  def tearDown(self):
    for sock in (self._cmd, self._evt):
      sock.close()
    self._service.stop()
    self._manager.stop_all()
    self._server.stop()
    shutil.rmtree(self._sock_dir, ignore_errors=True)
    super().tearDown()

  def _open_client(self, tag: str) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.bind(os.path.join(self._ctrl_dir, f'{tag}.sock'))
    sock.connect(self._ctrl_path)
    sock.settimeout(5.0)
    return sock

  def _rpc(self, sock: socket.socket, cmd: str) -> str:
    sock.sendall(cmd.encode('utf-8'))
    return sock.recv(4096).decode('utf-8')

  def test_decode_wpa_ssid_and_raw_hex_pmk(self):
    self.assertEqual(decode_wpa_ssid('"AndroidWifi"'), 'AndroidWifi')
    self.assertEqual(
        decode_wpa_ssid('AndroidWifi'.encode().hex()), 'AndroidWifi'
    )
    self.assertIsNone(decode_wpa_ssid('not-even-hex'))
    self.assertIsNone(decode_wpa_ssid('zz'))
    self.assertTrue(is_raw_hex_pmk('0123456789abcdef' * 4))
    self.assertFalse(is_raw_hex_pmk('"not-a-raw-pmk"'))

  def test_pr92_sticky_dir_mode_and_pr88_attach_containment(self):
    dir_mode = stat.S_IMODE(os.stat(self._ctrl_dir).st_mode)
    self.assertEqual(dir_mode, CONTAINER_RUNTIME_DIR_MODE)

    # A peer socket outside host_wpa_dir must be ignored for ATTACH/DETACH.
    outside_dir = tempfile.mkdtemp(prefix='wpa_outside_', dir='/tmp')
    outside_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
      outside_sock.bind(os.path.join(outside_dir, 'evil.sock'))
      outside_sock.connect(self._ctrl_path)
      outside_sock.settimeout(0.15)
      outside_sock.sendall(b'ATTACH')
      with self.assertRaises(socket.timeout):
        outside_sock.recv(4096)
      ep = self._service._ctrl_server._endpoints['sta-ctrl']
      self.assertNotIn(
          os.path.join(outside_dir, 'evil.sock'), ep.event_clients
      )
    finally:
      outside_sock.close()
      shutil.rmtree(outside_dir, ignore_errors=True)

  def test_scan_and_connect_with_hex_ssid_and_wrong_psk(self):
    self.assertEqual(self._rpc(self._cmd, 'PING'), 'PONG\n')
    self.assertEqual(self._rpc(self._cmd, 'SIGNAL_POLL'), 'FAIL\n')
    self.assertEqual(self._rpc(self._cmd, 'GET country'), 'US\n')
    self.assertEqual(self._rpc(self._cmd, 'SET country GB'), 'OK\n')
    self.assertEqual(self._rpc(self._cmd, 'GET country'), 'GB\n')
    self.assertEqual(self._rpc(self._cmd, 'SET country 123'), 'FAIL\n')

    self.assertEqual(self._rpc(self._cmd, 'SCAN'), 'OK\n')
    scan_ev = self._evt.recv(4096).decode('utf-8')
    self.assertFalse(scan_ev.endswith('\n'))
    self.assertIn('CTRL-EVENT-SCAN-RESULTS', scan_ev)
    scan_results = self._rpc(self._cmd, 'SCAN_RESULTS')
    self.assertIn('TestNet', scan_results)
    self.assertIn('[WPA2-PSK-CCMP][ESS]', scan_results)

    ssid_hex = 'TestNet'.encode('utf-8').hex()
    # Wrong PSK yields WRONG_KEY event without trailing newline.
    bad_id = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    self.assertEqual(bad_id, '0')
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {bad_id} ssid {ssid_hex}'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'GET_NETWORK {bad_id} ssid'), '"TestNet"\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'GET_NETWORK {bad_id} key_mgmt'), 'WPA-PSK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'GET_NETWORK {bad_id} unknown'), 'FAIL\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {bad_id} psk "wrongpass999"'), 'OK\n'
    )
    self.assertEqual(self._rpc(self._cmd, f'SELECT_NETWORK {bad_id}'), 'OK\n')
    fail_ev = self._evt.recv(4096).decode('utf-8')
    self.assertFalse(fail_ev.endswith('\n'))
    self.assertIn('CTRL-EVENT-SSID-TEMP-DISABLED', fail_ev)
    self.assertTrue(fail_ev.endswith('reason=WRONG_KEY'))
    self.assertIn('wpa_state=DISCONNECTED', self._rpc(self._cmd, 'STATUS'))

    # Correct PSK completes genuine WPA2 4-way handshake.
    good_id = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    self.assertEqual(good_id, '1')
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {good_id} ssid {ssid_hex}'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {good_id} scan_ssid 1'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {good_id} priority 5'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {good_id} key_mgmt WPA-PSK'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {good_id} psk "supersecret123"'),
        'OK\n',
    )
    self.assertEqual(self._rpc(self._cmd, f'SELECT_NETWORK {good_id}'), 'OK\n')
    ok_ev = self._evt.recv(4096).decode('utf-8')
    self.assertFalse(ok_ev.endswith('\n'))
    self.assertIn('CTRL-EVENT-CONNECTED', ok_ev)
    self.assertIn(f'[id={good_id} ', ok_ev)
    status = self._rpc(self._cmd, 'STATUS')
    self.assertIn('wpa_state=COMPLETED', status)
    self.assertIn('ssid=TestNet', status)
    self.assertIn('pairwise_cipher=CCMP', status)
    self.assertIn('key_mgmt=WPA2-PSK', status)
    sig_poll = self._rpc(self._cmd, 'SIGNAL_POLL')
    self.assertIn('RSSI=', sig_poll)
    self.assertIn('LINKSPEED=72', sig_poll)
    self.assertIn('FREQUENCY=', sig_poll)
    self.assertEqual(self._rpc(self._cmd, 'SAVE_CONFIG'), 'OK\n')
    self.assertIn('TestNet', self._rpc(self._cmd, 'LIST_NETWORKS'))
    self.assertEqual(self._rpc(self._cmd, f'DISABLE_NETWORK {good_id}'), 'OK\n')
    self.assertEqual(self._rpc(self._cmd, 'DISABLE_NETWORK all'), 'OK\n')
    self.assertEqual(self._rpc(self._cmd, 'DISABLE_NETWORK 999'), 'FAIL\n')
    self.assertEqual(self._rpc(self._cmd, 'DISCONNECT'), 'OK\n')
    disc_ev = self._evt.recv(4096).decode('utf-8')
    self.assertFalse(disc_ev.endswith('\n'))
    self.assertIn('CTRL-EVENT-DISCONNECTED', disc_ev)
    self.assertEqual(self._rpc(self._evt, 'DETACH'), 'OK\n')

  def test_rejects_unquoted_raw_64_hex_pmk(self):
    net_id = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    raw_pmk = '0123456789abcdef' * 4
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} psk {raw_pmk}'), 'FAIL\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} sae_password {raw_pmk}'),
        'FAIL\n',
    )

  def test_non_utf8_hex_ssid_failure_broadcast_uses_surrogateescape(self):
    net_id = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} ssid fffe80'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} psk "wrongpass999"'), 'OK\n'
    )
    with mock.patch.object(
        self._manager,
        'connect_station_to_ap',
        return_value={'ok': False, 'reason': 'wrong_psk', 'status_code': 15},
    ):
      self.assertEqual(self._rpc(self._cmd, f'SELECT_NETWORK {net_id}'), 'OK\n')
      raw_ev = self._evt.recv(4096)
    self.assertFalse(raw_ev.endswith(b'\n'))
    self.assertIn(b'ssid="\xff\xfe\x80"', raw_ev)
    self.assertTrue(raw_ev.endswith(b'reason=WRONG_KEY'))

  def test_open_network_status_reports_none_security(self):
    net_id = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} ssid "OpenGuest"'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} key_mgmt NONE'), 'OK\n'
    )

    def _ok_connect(_sid, _ssid, _psk, on_state_change=None, **_kw):
      if on_state_change:
        on_state_change('completed')
      return {
          'ok': True,
          'ap': {'ssid': 'OpenGuest', 'bssid': '02:00:00:00:01:05'},
      }

    with mock.patch.object(
        self._manager, 'connect_station_to_ap', side_effect=_ok_connect
    ):
      self.assertEqual(self._rpc(self._cmd, f'SELECT_NETWORK {net_id}'), 'OK\n')
      ok_ev = self._evt.recv(4096).decode('utf-8')
    self.assertFalse(ok_ev.endswith('\n'))
    status = self._rpc(self._cmd, 'STATUS')
    self.assertIn('pairwise_cipher=NONE', status)
    self.assertIn('key_mgmt=NONE', status)

  def test_stale_connect_epoch_exception_and_remove_current_network(self):
    net0 = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    net1 = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    self._rpc(self._cmd, f'SET_NETWORK {net0} ssid "NetZero"')
    self._rpc(self._cmd, f'SET_NETWORK {net0} psk "passphrase0"')
    self._rpc(self._cmd, f'SET_NETWORK {net1} ssid "NetOne"')
    self._rpc(self._cmd, f'SET_NETWORK {net1} psk "passphrase1"')

    entered = threading.Event()
    release = threading.Event()
    disconnect_done = threading.Event()
    disconnect_calls = []

    def _blocked_connect(_sid, _ssid, _psk, on_state_change=None, **_kw):
      entered.set()
      release.wait(timeout=5.0)
      if on_state_change:
        on_state_change('completed')
      return {'ok': True}

    def _record_disconnect(sid, **_kw):
      disconnect_calls.append(sid)
      disconnect_done.set()

    with (
        mock.patch.object(
            self._manager, 'connect_station_to_ap', side_effect=_blocked_connect
        ),
        mock.patch.object(
            self._manager, 'disconnect_station', side_effect=_record_disconnect
        ),
    ):
      self.assertEqual(self._rpc(self._cmd, f'SELECT_NETWORK {net0}'), 'OK\n')
      self.assertTrue(entered.wait(timeout=2.0))
      self.assertIn('wpa_state=ASSOCIATING', self._rpc(self._cmd, 'STATUS'))
      self.assertEqual(self._rpc(self._cmd, 'DISCONNECT'), 'OK\n')
      release.set()
      self.assertTrue(disconnect_done.wait(timeout=2.0))
    self.assertIn('wpa_state=DISCONNECTED', self._rpc(self._cmd, 'STATUS'))
    self.assertIn('sta-ctrl', disconnect_calls)
    self._evt.settimeout(0.15)
    with self.assertRaises(socket.timeout):
      self._evt.recv(4096)
    self._evt.settimeout(5.0)

    # RECONNECT sets ASSOCIATING, and an RPC exception must not wedge state.
    reassoc_entered = threading.Event()
    reassoc_release = threading.Event()

    def _failing_connect(_sid, _ssid, _psk, **_kw):
      reassoc_entered.set()
      reassoc_release.wait(timeout=5.0)
      raise RuntimeError('rpc timeout')

    with mock.patch.object(
        self._manager, 'connect_station_to_ap', side_effect=_failing_connect
    ):
      self.assertEqual(self._rpc(self._cmd, 'RECONNECT'), 'OK\n')
      self.assertTrue(reassoc_entered.wait(timeout=2.0))
      self.assertIn('wpa_state=ASSOCIATING', self._rpc(self._cmd, 'STATUS'))
      reassoc_release.set()
      reject_ev = self._evt.recv(4096).decode('utf-8')
    self.assertFalse(reject_ev.endswith('\n'))
    self.assertEqual(reject_ev, '<3>CTRL-EVENT-ASSOC-REJECT status_code=1')
    self.assertIn('wpa_state=DISCONNECTED', self._rpc(self._cmd, 'STATUS'))

    # Superseding SELECT_NETWORK discards the earlier completion, and
    # REMOVE_NETWORK <current_id> disconnects the station.
    net0_entered = threading.Event()
    net0_release = threading.Event()
    remove_disc = threading.Event()

    def _raced_connect(_sid, ssid, _psk, on_state_change=None, **_kw):
      if ssid == 'NetZero':
        net0_entered.set()
        net0_release.wait(timeout=5.0)
      if on_state_change:
        on_state_change('completed')
      return {'ok': True, 'ap': {'ssid': ssid, 'bssid': '02:00:00:00:01:00'}}

    def _on_remove_disc(sid, **_kw):
      if sid == 'sta-ctrl':
        remove_disc.set()

    with (
        mock.patch.object(
            self._manager, 'connect_station_to_ap', side_effect=_raced_connect
        ),
        mock.patch.object(
            self._manager, 'disconnect_station', side_effect=_on_remove_disc
        ),
    ):
      self.assertEqual(self._rpc(self._cmd, f'SELECT_NETWORK {net0}'), 'OK\n')
      self.assertTrue(net0_entered.wait(timeout=2.0))
      self.assertEqual(self._rpc(self._cmd, f'SELECT_NETWORK {net1}'), 'OK\n')
      net0_release.set()
      ok_ev = self._evt.recv(4096).decode('utf-8')
      self.assertIn(f'[id={net1} ', ok_ev)
      status = self._rpc(self._cmd, 'STATUS')
      self.assertIn('ssid=NetOne', status)
      self.assertEqual(self._rpc(self._cmd, f'REMOVE_NETWORK {net1}'), 'OK\n')
      self.assertTrue(remove_disc.wait(timeout=2.0))
      disc_ev = self._evt.recv(4096).decode('utf-8')
      self.assertIn('CTRL-EVENT-DISCONNECTED', disc_ev)
    self.assertIn('wpa_state=DISCONNECTED', self._rpc(self._cmd, 'STATUS'))

  def test_broadcast_event_blocks_symlink_swap_and_evicts_subscriber(self):
    """Replacing an attached socket with an external symlink blocks delivery."""
    ext_dir = tempfile.mkdtemp(prefix='wpa_ctrl_ext_', dir='/tmp')
    ext_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
      ext_path = os.path.join(ext_dir, 'victim.sock')
      ext_sock.bind(ext_path)
      ext_sock.settimeout(0.3)

      swapped = self._open_client('swapped')
      swapped_path = os.path.join(self._ctrl_dir, 'swapped.sock')
      self.assertEqual(self._rpc(swapped, 'ATTACH'), 'OK\n')
      swapped.close()

      os.unlink(swapped_path)
      os.symlink(ext_path, swapped_path)

      self._service._ctrl_server.broadcast_event(
          'sta-ctrl', '<3>CTRL-EVENT-SCAN-RESULTS'
      )
      # Legitimate subscriber still receives the broadcast.
      self.assertEqual(
          self._evt.recv(4096).decode('utf-8'), '<3>CTRL-EVENT-SCAN-RESULTS'
      )
      # External symlink target must NOT receive anything.
      with self.assertRaises(socket.timeout):
        ext_sock.recv(4096)

      ep = self._service._ctrl_server._endpoints['sta-ctrl']
      self.assertNotIn(os.path.realpath(swapped_path), ep.event_clients)
      self.assertNotIn(swapped_path, ep.event_clients)

      # Unlinked (missing) subscriber is also evicted cleanly.
      vanished = self._open_client('vanished')
      vanished_path = os.path.join(self._ctrl_dir, 'vanished.sock')
      self.assertEqual(self._rpc(vanished, 'ATTACH'), 'OK\n')
      vanished.close()
      os.unlink(vanished_path)
      self._service._ctrl_server.broadcast_event(
          'sta-ctrl', '<3>CTRL-EVENT-SCAN-RESULTS'
      )
      self.assertEqual(
          self._evt.recv(4096).decode('utf-8'), '<3>CTRL-EVENT-SCAN-RESULTS'
      )
      self.assertNotIn(os.path.realpath(vanished_path), ep.event_clients)
    finally:
      ext_sock.close()
      shutil.rmtree(ext_dir, ignore_errors=True)

  def test_attach_caps_subscribers_at_64(self):
    """ATTACH rejects a 65th unique peer with FAIL while allowing re-ATTACH."""
    ep = self._service._ctrl_server._endpoints['sta-ctrl']
    # Pre-populate 63 dummy peers (self._evt is already attached = 64 total).
    with self._service._ctrl_server._lock:
      for i in range(63):
        ep.event_clients.add(os.path.join(self._ctrl_dir, f'dummy_{i}.sock'))
    self.assertEqual(len(ep.event_clients), 64)

    # Re-attaching an already-attached peer succeeds.
    self.assertEqual(self._rpc(self._evt, 'ATTACH'), 'OK\n')

    # A 65th unique peer is rejected with FAIL.
    extra = self._open_client('extra65')
    try:
      self.assertEqual(self._rpc(extra, 'ATTACH'), 'FAIL\n')
      self.assertEqual(len(ep.event_clients), 64)
    finally:
      extra.close()

  def test_disable_active_network_disconnects_and_broadcasts_event(self):
    """DISABLE_NETWORK on an active completed network disconnects & notifies."""
    net_id = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} ssid "TestNet"'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} psk "supersecret123"'),
        'OK\n',
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SELECT_NETWORK {net_id}'), 'OK\n'
    )
    conn_ev = self._evt.recv(4096).decode('utf-8')
    self.assertIn('CTRL-EVENT-CONNECTED', conn_ev)
    self.assertIn('wpa_state=COMPLETED', self._rpc(self._cmd, 'STATUS'))

    self.assertEqual(
        self._rpc(self._cmd, f'DISABLE_NETWORK {net_id}'), 'OK\n'
    )
    disc_ev = self._evt.recv(4096).decode('utf-8')
    self.assertIn('CTRL-EVENT-DISCONNECTED', disc_ev)
    self.assertIn('wpa_state=DISCONNECTED', self._rpc(self._cmd, 'STATUS'))

  def test_dbus_remove_active_network_broadcasts_disconnected(self):
    """D-Bus RemoveNetwork on a completed network broadcasts DISCONNECTED."""
    from cirque.virtual_wifi import wpa_dbus_daemon

    self.assertIsNone(wpa_dbus_daemon._match_ap([], bssid='', ssid=''))
    net_id = self._rpc(self._cmd, 'ADD_NETWORK').strip()
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} ssid "TestNet"'), 'OK\n'
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SET_NETWORK {net_id} psk "supersecret123"'),
        'OK\n',
    )
    self.assertEqual(
        self._rpc(self._cmd, f'SELECT_NETWORK {net_id}'), 'OK\n'
    )
    self.assertIn('CTRL-EVENT-CONNECTED', self._evt.recv(4096).decode('utf-8'))

    net_path = f'{wpa_dbus_daemon.WPA_IFACE_PATH}/Networks/{net_id}'
    st = self._service._get_or_create_station_dict('sta-ctrl')
    params = mock.MagicMock()
    params.unpack.return_value = (net_path,)
    replied = []
    self._service._handle_remove_network(
        None, 'sta-ctrl', st, params, None, reply_fn=replied.append
    )
    self.assertEqual(len(replied), 1)
    disc_ev = self._evt.recv(4096).decode('utf-8')
    self.assertIn('CTRL-EVENT-DISCONNECTED', disc_ev)
    self.assertIn('wpa_state=DISCONNECTED', self._rpc(self._cmd, 'STATUS'))

  def test_attach_preserves_preexisting_dir_mode_and_supports_chmod_dir(self):
    """Pre-existing 0o700 dirs are not widened to 0o1777 on attach."""
    parent_dir = tempfile.mkdtemp(prefix='wpa_mode_p_', dir='/tmp')
    self.addCleanup(shutil.rmtree, parent_dir, ignore_errors=True)
    os.chmod(parent_dir, 0o700)

    # Default chmod_dir=None preserves pre-existing 0o700 directory mode.
    self._service.attach_ctrl_iface('sta-pre', parent_dir, ifname='wlan1')
    self.addCleanup(self._service._ctrl_server.detach, 'sta-pre')
    self.assertEqual(stat.S_IMODE(os.stat(parent_dir).st_mode), 0o700)

    # Explicit chmod_dir=True overrides pre-existing directory permissions.
    self._service.attach_ctrl_iface(
        'sta-pre', parent_dir, ifname='wlan1', chmod_dir=True
    )
    self.assertEqual(
        stat.S_IMODE(os.stat(parent_dir).st_mode), CONTAINER_RUNTIME_DIR_MODE
    )

    # Explicit chmod_dir=False skips chmod even when creating a new directory.
    new_no_chmod = os.path.join(parent_dir, 'no_chmod_sub')
    old_umask = os.umask(0o027)
    try:
      self._service.attach_ctrl_iface(
          'sta-nochmod', new_no_chmod, ifname='wlan2', chmod_dir=False
      )
      self.addCleanup(self._service._ctrl_server.detach, 'sta-nochmod')
      self.assertEqual(stat.S_IMODE(os.stat(new_no_chmod).st_mode), 0o750)
    finally:
      os.umask(old_umask)

    # wpa_dbus_daemon --ctrl-socket pointing into pre-existing 0o700 dir
    # must preserve 0o700 instead of widening to 0o1777.
    cli_dir = os.path.join(parent_dir, 'cli_existing')
    os.mkdir(cli_dir, 0o700)
    os.chmod(cli_dir, 0o700)
    ctrl_sock = os.path.join(cli_dir, 'wlan0')

    def _stop_on_ready(*_args, **_kwargs):
      os.kill(os.getpid(), signal.SIGINT)
      return True

    with (
        mock.patch.object(
            wpa_dbus_daemon.WpaSupplicantDbusService, 'start', return_value=True
        ),
        mock.patch.object(
            wpa_dbus_daemon.WpaSupplicantDbusService,
            'attach_bus_address',
            return_value=True,
        ),
        mock.patch.object(
            wpa_dbus_daemon,
            '_wait_for_bus_name_owner',
            side_effect=_stop_on_ready,
        ),
    ):
      rc = wpa_dbus_daemon.main([
          '--ssid=TestModeAp',
          '--psk=secret123',
          '--disable-virtual-dhcp',
          f'--runtime-dir={parent_dir}',
          f'--ctrl-socket={ctrl_sock}',
      ])
      self.assertEqual(rc, 0)
    self.assertEqual(stat.S_IMODE(os.stat(cli_dir).st_mode), 0o700)


if __name__ == '__main__':
  unittest.main()
