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
"""Hermetic unit tests for VirtualApL2Bridge and AP bridge flags."""

import ast
import contextlib
import io
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from cirque.connectivity.rf_channel_simulator import RfChannelSimulator
from cirque.virtual_wifi import ap_bridge
from cirque.virtual_wifi import docker_wifi_bridge
from cirque.virtual_wifi import server as vwifi_server
from cirque.virtual_wifi import wpa_dbus_daemon
from cirque.virtual_wifi.wpa2_supplicant_sm import Wpa2SupplicantStateMachine


def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
  buf = bytearray()
  while len(buf) < num_bytes:
    chunk = sock.recv(num_bytes - len(buf))
    if not chunk:
      raise ConnectionError('unexpected EOF')
    buf.extend(chunk)
  return bytes(buf)


def _recv_frame(sock: socket.socket) -> bytes:
  hdr = _recv_exact(sock, 2)
  flen = struct.unpack('!H', hdr)[0]
  return _recv_exact(sock, flen)


class _NotifyingDataClients(dict):
  """Dict subclass notifying waiters when a station_id registers."""

  def __init__(self):
    super().__init__()
    self._cond = threading.Condition()

  def __setitem__(self, key, value):
    with self._cond:
      super().__setitem__(key, value)
      self._cond.notify_all()

  def wait_for_key(self, key: str, timeout: float = 2.0) -> bool:
    with self._cond:
      return self._cond.wait_for(lambda: key in self, timeout=timeout)


class TestApBridgeServerAndManager(unittest.TestCase):
  """Tests server.py, docker_wifi_bridge.py, and wpa_dbus_daemon.py updates."""

  def setUp(self):
    super().setUp()
    self.tmp_dir = tempfile.TemporaryDirectory()
    self.server = vwifi_server.VirtualWiFiServer(host='127.0.0.1')
    self.server.start()

  def tearDown(self):
    self.server.stop()
    self.tmp_dir.cleanup()
    super().tearDown()

  def test_ap_bridge_starts_completed_bypasses_rf_drops_and_learns_lan_macs(
      self,
  ):
    rf = RfChannelSimulator(
        seed=42, thread_conf_path=os.path.join(self.tmp_dir.name, 'rf.conf')
    )
    rf.update_config({'enabled': True, 'max_per_cap': 1.0})
    rf.set_node_position('wifi_ap', 0.0, 0.0, 1.0, walls=0)
    rf.set_node_position('virtual_ap_br0', 500.0, 0.0, 1.0, walls=10)
    rf.set_node_position('sta_far', 500.0, 0.0, 1.0, walls=10)
    self.server._rf_simulator = rf

    bridge_st = self.server.register_station(
        'virtual_ap_br0', is_ap_bridge=True
    )
    self.assertEqual(bridge_st.state, 'completed')
    self.assertTrue(bridge_st.connected)

    sta_far = self.server.register_station(
        'sta_far', mac_addr='02:00:00:00:02:11'
    )
    sta_far.state = 'completed'

    sta_other = self.server.register_station(
        'sta_other', mac_addr='02:00:00:00:02:22'
    )
    sta_other.state = 'completed'

    # Pseudo-stations must still never learn/rebind MACs in _mac_to_station.
    self.server.register_station('dhcp_server', is_ap_bridge=True)
    self.server.register_station('ra_server', is_ap_bridge=True)

    br_r, br_w = socket.socketpair()
    far_r, far_w = socket.socketpair()
    other_r, other_w = socket.socketpair()
    try:
      br_r.settimeout(1.0)
      far_r.settimeout(1.0)
      other_r.settimeout(0.2)
      self.server._data_clients['virtual_ap_br0'] = br_w
      self.server._data_clients['sta_far'] = far_w
      self.server._data_clients['sta_other'] = other_w

      # Non-bridge far station non-ARP IPv4 frame is dropped by RF simulator.
      far_ip_frame = (
          b'\xff' * 6
          + b'\x02\x00\x00\x00\x02\x11'
          + b'\x08\x00'
          + b'\x45'
          + b'\x00' * 39
      )
      self.server._relay_l2_frame('sta_far', far_ip_frame)
      self.assertGreater(sta_far.dropped_rf_frames, 0)

      # virtual_ap_br0 bypasses RF drops and learns real downstream LAN MAC.
      lan_mac = b'\xaa\xbb\xcc\xdd\xee\x01'
      bridge_bcast = (
          b'\xff' * 6 + lan_mac + b'\x08\x00' + b'\x45' + b'\x00' * 39
      )
      self.server._relay_l2_frame('virtual_ap_br0', bridge_bcast)
      self.assertEqual(bridge_st.dropped_rf_frames, 0)
      self.assertFalse(bridge_st.rf_sampled)
      self.assertEqual(self.server._mac_to_station[lan_mac], 'virtual_ap_br0')
      self.assertEqual(_recv_frame(far_r)[6:12], lan_mac)

      # dhcp_server must NOT overwrite the learned LAN MAC in _mac_to_station.
      spoof_dhcp_frame = b'\xff' * 6 + lan_mac + b'\x08\x00' + b'\x00' * 20
      self.server._relay_l2_frame('dhcp_server', spoof_dhcp_frame)
      self.assertEqual(self.server._mac_to_station[lan_mac], 'virtual_ap_br0')
      self.assertEqual(_recv_frame(br_r), spoof_dhcp_frame)
      self.assertEqual(_recv_frame(far_r), spoof_dhcp_frame)

      # Unicast from sta_other to learned LAN MAC routes solely to
      # virtual_ap_br0.
      unicast_to_lan = (
          lan_mac + b'\x02\x00\x00\x00\x02\x22' + b'\x08\x00' + b'\x00' * 20
      )
      self.server._relay_l2_frame('sta_other', unicast_to_lan)
      self.assertEqual(_recv_frame(br_r)[:6], lan_mac)
      with self.assertRaises(socket.timeout):
        far_r.recv(1024)
    finally:
      for s in (br_r, br_w, far_r, far_w, other_r, other_w):
        s.close()

  def test_relay_l2_frame_never_leaks_eapol_to_peers_or_ap_bridge(self):
    self.server.register_ap('AndroidWifi', '', ap_id='ap0')
    self.server.register_station('virtual_ap_br0', is_ap_bridge=True)
    self.server.register_station('sta1', mac_addr='02:00:00:00:02:10')
    self.server.register_station('sta2', mac_addr='02:00:00:00:02:20')
    self.server.get_station('sta1').state = 'completed'
    self.server.get_station('sta2').state = 'completed'

    br_r, br_w = socket.socketpair()
    sta2_r, sta2_w = socket.socketpair()
    try:
      br_r.settimeout(0.15)
      sta2_r.settimeout(0.15)
      self.server._data_clients['virtual_ap_br0'] = br_w
      self.server._data_clients['sta2'] = sta2_w

      eapol_frame = (
          b'\xff' * 6 + b'\x02\x00\x00\x00\x02\x10' + b'\x88\x8e' + b'\x01' * 20
      )
      vlan_eapol_frame = (
          b'\xff' * 6
          + b'\x02\x00\x00\x00\x02\x10'
          + b'\x81\x00\x00\x0a\x88\x8e'
          + b'\x01' * 20
      )
      self.server._relay_l2_frame('sta1', eapol_frame)
      self.server._relay_l2_frame('sta1', vlan_eapol_frame)
      self.server._relay_l2_frame('virtual_ap_br0', eapol_frame)

      with self.assertRaises(socket.timeout):
        br_r.recv(1024)
      with self.assertRaises(socket.timeout):
        sta2_r.recv(1024)
    finally:
      for s in (br_r, br_w, sta2_r, sta2_w):
        s.close()

  def test_docker_wifi_manager_disable_virtual_dhcp_and_ra(self):
    manager = docker_wifi_bridge.DockerVirtualWiFiManager(
        server=self.server,
        runtime_dir=self.tmp_dir.name,
        enable_virtual_dhcp=False,
        enable_virtual_ra=False,
    )
    try:
      mac_ap, ipv4_ap, _ = manager.register_station('ap', idx=0, is_ap=True)
      self.assertEqual(ipv4_ap, '10.0.1.1')
      self.assertTrue(mac_ap)
      manager.register_station('sta0', idx=1, is_ap=False)
      self.assertFalse(manager.dhcp_server._running)
      self.assertFalse(manager.ra_server._running)
      self.assertEqual(manager.dhcp_server.leases, {})
      self.assertIsNone(self.server.get_station('dhcp_server'))
      self.assertIsNone(self.server.get_station('ra_server'))
    finally:
      manager.stop_all()

  def test_wpa_dbus_daemon_cli_flags_and_remote_client(self):
    defaults = wpa_dbus_daemon.parse_args([])
    self.assertEqual(defaults.wifi_host, '127.0.0.1')
    self.assertEqual(defaults.wifi_control_port, 0)
    self.assertEqual(defaults.wifi_mgmt_port, 0)
    self.assertEqual(defaults.wifi_data_port, 0)
    self.assertFalse(defaults.disable_virtual_dhcp)

    custom = wpa_dbus_daemon.parse_args([
        '--wifi-host=0.0.0.0',
        '--wifi-control-port=5101',
        '--wifi-mgmt-port=5102',
        '--wifi-data-port=5103',
        '--disable-virtual-dhcp',
    ])
    self.assertEqual(custom.wifi_host, '0.0.0.0')
    self.assertEqual(custom.wifi_control_port, 5101)
    self.assertEqual(custom.wifi_mgmt_port, 5102)
    self.assertEqual(custom.wifi_data_port, 5103)
    self.assertTrue(custom.disable_virtual_dhcp)

    self.assertTrue(
        wpa_dbus_daemon._can_reach_control_port(
            '127.0.0.1', self.server.control_port
        )
    )
    self.assertFalse(wpa_dbus_daemon._can_reach_control_port('127.0.0.1', 0))
    client = wpa_dbus_daemon._RemoteVirtualWiFiClient(
        host='127.0.0.1',
        control_port=self.server.control_port,
        mgmt_port=self.server.mgmt_port,
        data_port=self.server.data_port,
    )
    client.register_ap('AndroidWifi', '')
    aps = client.list_aps()
    self.assertEqual(len(aps), 1)
    self.assertEqual(aps[0].ssid, 'AndroidWifi')
    self.assertEqual(client.scan_signal_dbm('sta-remote', aps[0]), -40)

    st = client.register_station('sta-remote', mac_addr='02:00:00:00:09:01')
    self.assertEqual(st.station_id, 'sta-remote')
    fetched = client.get_station('sta-remote')
    self.assertIsNotNone(fetched)
    self.assertEqual(fetched.mac_addr, '02:00:00:00:09:01')
    self.assertIsNone(client.get_station('missing-sta'))
    client.unregister_station('sta-remote')

    # Verify standalone wpa_dbus_daemon.main() in server and client modes.
    ctrl_sock = os.path.join(self.tmp_dir.name, 'ctrl', 'wlan0')

    def _trigger_sigint_on_ready(*_args, **_kwargs):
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
            side_effect=_trigger_sigint_on_ready,
        ),
    ):
      rc1 = wpa_dbus_daemon.main([
          '--ssid=TestCliAp',
          '--psk=secret123',
          '--disable-virtual-dhcp',
          f'--runtime-dir={self.tmp_dir.name}',
          f'--ctrl-socket={ctrl_sock}',
      ])
      self.assertEqual(rc1, 0)

      # Client mode attaches to existing server on control_port + data_port.
      rc2 = wpa_dbus_daemon.main([
          '--wifi-host=127.0.0.1',
          f'--wifi-control-port={self.server.control_port}',
          f'--wifi-data-port={self.server.data_port}',
          f'--runtime-dir={self.tmp_dir.name}',
      ])
      self.assertEqual(rc2, 0)

      # Client mode with missing data port returns 1.
      rc3 = wpa_dbus_daemon.main([
          '--wifi-host=127.0.0.1',
          f'--wifi-control-port={self.server.control_port}',
          '--wifi-data-port=0',
          f'--runtime-dir={self.tmp_dir.name}',
      ])
      self.assertEqual(rc3, 1)


class TestVirtualApL2Bridge(unittest.TestCase):
  """Tests VirtualApL2Bridge loopback forwarding, EAPOL filter, and Docker."""

  def setUp(self):
    super().setUp()
    self.server = vwifi_server.VirtualWiFiServer(host='127.0.0.1')
    self._data_clients = _NotifyingDataClients()
    self.server._data_clients = self._data_clients
    self.server.start()
    self.server.register_ap('AndroidWifi', '', ap_id='ap0')

  def tearDown(self):
    self.server.stop()
    super().tearDown()

  def _connect_authenticated_station(
      self, station_id: str, mac_addr: str
  ) -> socket.socket:
    self.server.register_station(station_id, mac_addr=mac_addr)
    sock = socket.create_connection(
        ('127.0.0.1', self.server.data_port), timeout=2.0
    )
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sid_bytes = station_id.encode('utf-8')
    sock.sendall(struct.pack('!H', len(sid_bytes)) + sid_bytes)

    # Wait deterministically for server _handle_data_client to register socket.
    self.assertTrue(
        self._data_clients.wait_for_key(station_id, timeout=2.0),
        f'Timed out waiting for {station_id} registration in _data_clients',
    )

    # Complete genuine WPA2 4-way handshake with PSK='' for AndroidWifi.
    sent_frames = []
    ap_state = self.server.list_aps()[0]
    supp = Wpa2SupplicantStateMachine(
        station_mac=mac_addr, on_send_frame=sent_frames.append
    )
    supp.start_association('AndroidWifi', '', ap_state.bssid)
    msg1 = self.server.initiate_eapol_handshake(
        station_id, ap_state.ap_id, send_data_client=False
    )
    self.assertIsNotNone(msg1)
    self.assertTrue(supp.handle_eapol_frame(msg1))
    ok2, msg3 = self.server.process_eapol_frame(
        station_id, sent_frames.pop(0), send_data_client=False
    )
    self.assertTrue(ok2)
    self.assertIsNotNone(msg3)
    self.assertTrue(supp.handle_eapol_frame(msg3))
    ok4, _ = self.server.process_eapol_frame(
        station_id, sent_frames.pop(0), send_data_client=False
    )
    self.assertTrue(ok4)
    return sock

  def test_loopback_forwarding_and_eapol_filtering(self):
    seen_frames = []
    bridge = ap_bridge.VirtualApL2Bridge(
        vwifi_host='127.0.0.1',
        control_port=self.server.control_port,
        data_port=self.server.data_port,
        station_id='virtual_ap_br0',
        mac_addr='02:aa:bb:cc:dd:01',
        on_frame=seen_frames.append,
    )
    sta_sock = self._connect_authenticated_station(
        'test-sta-1', '02:00:00:00:04:01'
    )
    try:
      bridge.start()
      # Second start() is a no-op.
      bridge.start()
      bridge_st = self.server.get_station('virtual_ap_br0')
      self.assertIsNotNone(bridge_st)
      self.assertTrue(bridge_st.is_ap_bridge)
      self.assertEqual(bridge_st.state, 'completed')

      # Wait deterministically until bridge socket is registered on server.
      self.assertTrue(
          self._data_clients.wait_for_key('virtual_ap_br0', timeout=2.0),
          'Timed out waiting for virtual_ap_br0 registration in _data_clients',
      )

      # Station -> AP bridge broadcast ARP.
      sta_mac = b'\x02\x00\x00\x00\x04\x01'
      arp_req = b'\xff' * 6 + sta_mac + b'\x08\x06' + b'\x00' * 28
      sta_sock.sendall(struct.pack('!H', len(arp_req)) + arp_req)
      got = bridge.recv_frame(timeout=2.0)
      self.assertEqual(got, arp_req)
      self.assertEqual(seen_frames, [arp_req])

      # AP bridge -> Station unicast reply.
      br0_mac = b'\x02\xaa\xbb\xcc\xdd\x01'
      arp_rep = sta_mac + br0_mac + b'\x08\x06' + b'\x00' * 28
      self.assertTrue(bridge.send_frame(arp_rep))
      sta_sock.settimeout(2.0)
      self.assertEqual(_recv_frame(sta_sock), arp_rep)

      # EAPOL (untagged and 802.1Q VLAN-tagged) and undersized frames rejected.
      eapol_pkt = b'\xff' * 6 + sta_mac + b'\x88\x8e' + b'\x02' * 24
      vlan_eapol = (
          b'\xff' * 6 + sta_mac + b'\x81\x00\x00\x0a\x88\x8e' + b'\x02' * 24
      )
      self.assertTrue(ap_bridge.is_eapol_frame(eapol_pkt))
      self.assertTrue(ap_bridge.is_eapol_frame(vlan_eapol))
      self.assertFalse(ap_bridge.is_eapol_frame(arp_req))
      self.assertFalse(bridge.send_frame(b'\x00' * 10))
      self.assertFalse(bridge.send_frame(eapol_pkt))
      self.assertFalse(bridge.send_frame(vlan_eapol))
      self.assertFalse(bridge.send_raw_frame(b'\x00' * 10))
      # send_raw_frame bypasses client-side EAPOL filter (server still drops).
      self.assertTrue(bridge.send_raw_frame(eapol_pkt))
      sta_sock.sendall(struct.pack('!H', len(eapol_pkt)) + eapol_pkt)
      self.assertIsNone(bridge.recv_frame(timeout=0.2))
    finally:
      bridge.stop()
      sta_sock.close()

  def test_build_container_br0_tap_agent_script_syntax_and_invariants(self):
    script = ap_bridge._build_container_br0_tap_agent_script(
        vwifi_host='172.17.0.1',
        data_port=55123,
        station_id='virtual_ap_br0',
        tap_iface='vwifi_tap0',
        bridge_iface='br0',
    )
    tree = ast.parse(script)
    func_names = {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
    }
    self.assertTrue(
        {
            '_forward_tun_to_tcp',
            '_forward_tcp_to_tun',
            '_run_bridge_session',
        }.issubset(func_names)
    )
    self.assertIn('/dev/net/tun', script)
    self.assertIn('IFF_TAP | IFF_NO_PI', script)
    self.assertIn('brctl addif', script)
    self.assertIn('vwifi_tap0', script)
    self.assertIn('\\x88\\x8e', script)
    self.assertIn('settimeout(1.0)', script)
    self.assertEqual(
        ap_bridge._pkill_exact_script_pattern('/tmp/a.py'), r'[/]tmp/a\.py'
    )
    self.assertEqual(
        ap_bridge._pkill_exact_script_pattern('rel/a.py'), r'[r]el/a\.py'
    )

  def test_docker_container_tap_lifecycle(self):
    calls = []

    def fake_run(cmd, *, input_bytes=None, timeout=15.0):
      del timeout
      calls.append((list(cmd), input_bytes))
      return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

    bridge = ap_bridge.VirtualApL2Bridge(
        vwifi_host='127.0.0.1',
        control_port=self.server.control_port,
        data_port=self.server.data_port,
        ap_container='virtual-ap-1',
        docker_host='172.17.0.1',
        run_fn=fake_run,
    )
    bridge.start()
    self.assertGreaterEqual(len(calls), 3)
    self.assertEqual(calls[0][0][:3], ['docker', 'exec', 'virtual-ap-1'])
    self.assertIn('/dev/net/tun', calls[0][0][-1])
    self.assertIsNotNone(calls[1][1])
    self.assertIn(b'172.17.0.1', calls[1][1])
    self.assertEqual(calls[2][0][:4], ['docker', 'exec', '-d', 'virtual-ap-1'])

    bridge.stop()
    cleanup_cmd = calls[-1][0][-1]
    self.assertIn('nomaster', cleanup_cmd)
    self.assertIn('vwifi_tap0', cleanup_cmd)

    # Stop is idempotent.
    count_after_stop = len(calls)
    bridge.stop()
    self.assertEqual(len(calls), count_after_stop)

  def test_container_cli_resolution_for_podman(self):
    calls = []

    def fake_run(cmd, *, input_bytes=None, timeout=15.0):
      del input_bytes, timeout
      calls.append(cmd)
      return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

    bridge = ap_bridge.VirtualApL2Bridge(
        vwifi_host='127.0.0.1',
        control_port=self.server.control_port,
        data_port=self.server.data_port,
        ap_container='virtual-ap-podman',
        container_cli='podman',
        run_fn=fake_run,
    )
    bridge.start()
    self.assertEqual(calls[0][:3], ['podman', 'exec', 'virtual-ap-podman'])
    self.assertIn('[ -r /dev/net/tun ] && [ -w /dev/net/tun ]', calls[0][-1])
    bridge.stop()

    with mock.patch.dict(
        os.environ, {'CIRQUE_CONTAINER_RUNTIME': 'podman'}, clear=False
    ):
      os.environ.pop('CONTAINER_CLI', None)
      self.assertEqual(ap_bridge._resolve_container_cli(), 'podman')

    # Auto mode without DOCKER_HOST or /var/run/docker.sock resolves 'podman'
    # when the user Podman socket exists.
    from cirque.common import container_runtime as cr

    cr.clear_runtime_cache()
    self.addCleanup(cr.clear_runtime_cache)
    with (
        mock.patch.dict(
            os.environ, {'XDG_RUNTIME_DIR': '/run/user/777'}, clear=True
        ),
        mock.patch(
            'os.path.exists',
            side_effect=lambda p: p == '/run/user/777/podman/podman.sock',
        ),
    ):
      self.assertEqual(ap_bridge._resolve_container_cli(), 'podman')

    with mock.patch.dict(os.environ, {'CONTAINER_CLI': 'podman'}, clear=False):
      self.assertEqual(ap_bridge._resolve_container_cli(), 'podman')

    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, container_cli='podman;rm')
    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, container_cli='-badcli')

    args = ap_bridge.parse_args(['--data-port=5555', '--container-cli=podman'])
    self.assertEqual(args.container_cli, 'podman')

  def test_docker_runner_failure_paths(self):
    for fail_step in (0, 1, 2):
      step = [0]

      def fake_fail(cmd, *, input_bytes=None, timeout=15.0, target=fail_step):
        del input_bytes, timeout
        rc = 1 if step[0] == target else 0
        step[0] += 1
        return subprocess.CompletedProcess(cmd, rc, stdout='', stderr='boom')

      bridge = ap_bridge.VirtualApL2Bridge(
          vwifi_host='127.0.0.1',
          control_port=0,
          data_port=self.server.data_port,
          ap_container='virtual-ap-1',
          run_fn=fake_fail,
      )
      with self.assertRaises(RuntimeError):
        bridge.start()
      self.assertFalse(bridge._running)

  def test_invalid_inputs_and_cli_main(self):
    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, station_id='bad station;id')
    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, tap_iface='bad iface!')
    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, ap_container='bad container')
    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, agent_script_path='rel/path')
    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=0).start()
    with self.assertRaises(ValueError):
      ap_bridge._build_container_br0_tap_agent_script(
          vwifi_host='bad host', data_port=1234
      )
    with self.assertRaises(ValueError):
      ap_bridge._build_container_br0_tap_agent_script(
          vwifi_host='127.0.0.1', data_port=70000
      )
    with self.assertRaises(RuntimeError):
      ap_bridge.VirtualApL2Bridge(data_port=1234).send_frame(b'\x00' * 20)
    with self.assertRaises(RuntimeError):
      ap_bridge.VirtualApL2Bridge(data_port=1234).send_raw_frame(b'\x00' * 20)

    # Verify register_bridge_station returns a frozen BridgeStationRegistration.
    reg_bridge = ap_bridge.VirtualApL2Bridge(
        vwifi_host='127.0.0.1',
        control_port=self.server.control_port,
        data_port=self.server.data_port,
        station_id='typed_ap_br0',
        mac_addr='02:aa:bb:cc:dd:99',
    )
    reg = reg_bridge.register_bridge_station()
    self.assertIsInstance(reg, ap_bridge.BridgeStationRegistration)
    self.assertEqual(reg.station_id, 'typed_ap_br0')
    self.assertEqual(reg.mac_addr, '02:aa:bb:cc:dd:99')
    self.assertEqual(reg.state, 'completed')
    self.assertTrue(reg.is_ap_bridge)
    with self.assertRaises(AttributeError):
      reg.station_id = 'mutated'  # type: ignore[misc]

    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, ap_container='-badcontainer')
    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, tap_iface='-badtap')
    with self.assertRaises(ValueError):
      ap_bridge.VirtualApL2Bridge(data_port=1234, bridge_iface='-br0')
    self.assertEqual(
        ap_bridge._pkill_exact_script_pattern('/tmp/vwifi.ap+0.py'),
        r'[/]tmp/vwifi\.ap\+0\.py',
    )

    args = ap_bridge.parse_args(['--data-port=5555', '--control-port=5554'])
    self.assertEqual(args.data_port, 5555)
    self.assertEqual(args.control_port, 5554)

    orig_start = ap_bridge.VirtualApL2Bridge.start

    def _start_then_stop(bridge_self):
      orig_start(bridge_self)
      os.kill(os.getpid(), signal.SIGINT)

    with mock.patch.object(
        ap_bridge.VirtualApL2Bridge, 'start', autospec=True,
        side_effect=_start_then_stop,
    ):
      rc = ap_bridge.main([
          f'--control-port={self.server.control_port}',
          f'--data-port={self.server.data_port}',
      ])
    self.assertEqual(rc, 0)

  def test_stream_reader_drops_oldest_when_rx_queue_full(self):
    """Stream mode bounds _rx_queue and received_frames without blocking."""
    bridge = ap_bridge.VirtualApL2Bridge(data_port=self.server.data_port)
    bridge._rx_queue = ap_bridge.queue.Queue(maxsize=2)
    bridge._running = True
    f1 = b'\xff' * 6 + b'\x02\x00\x00\x00\x00\x01\x08\x00' + b'1111'
    f2 = b'\xff' * 6 + b'\x02\x00\x00\x00\x00\x02\x08\x00' + b'2222'
    f3 = b'\xff' * 6 + b'\x02\x00\x00\x00\x00\x03\x08\x00' + b'3333'
    wire = b''.join(struct.pack('!H', len(f)) + f for f in (f1, f2, f3))
    s1, s2 = socket.socketpair()
    try:
      s1.sendall(wire)
      s1.shutdown(socket.SHUT_WR)
      bridge._stream_reader_loop(s2)
    finally:
      s1.close()
      s2.close()
    self.assertEqual(bridge.recv_frame(timeout=0.1), f2)
    self.assertEqual(bridge.recv_frame(timeout=0.1), f3)
    self.assertIsNone(bridge.recv_frame(timeout=0.05))

  def test_multi_ap_unbound_and_bound_ap_bridge_forwarding(self):
    """Unbound is_ap_bridge bridges across APs; bound bridge stays isolated."""
    ap0 = self.server.list_aps()[0]
    ap1 = self.server.register_ap('SecondWifi', 'Pass2222', ap_id='ap1')
    sta0 = self.server.register_station(
        'sta_ap0', mac_addr='02:00:00:00:08:01', ap_id=ap0.ap_id
    )
    sta0.state = 'completed'
    sta1 = self.server.register_station(
        'sta_ap1', mac_addr='02:00:00:00:08:02', ap_id=ap1.ap_id
    )
    sta1.state = 'completed'

    br_unbound = self.server.register_station('br_unbound', is_ap_bridge=True)
    self.assertEqual(br_unbound.associated_ap_id, '')

    br_r, br_w = socket.socketpair()
    sta0_r, sta0_w = socket.socketpair()
    sta1_r, sta1_w = socket.socketpair()
    try:
      for s in (br_r, sta0_r, sta1_r):
        s.settimeout(0.2)
      self.server._data_clients['br_unbound'] = br_w
      self.server._data_clients['sta_ap0'] = sta0_w
      self.server._data_clients['sta_ap1'] = sta1_w

      # Broadcast from sta_ap1 reaches unbound bridge, never sta_ap0.
      sta1_mac = b'\x02\x00\x00\x00\x08\x02'
      bcast = b'\xff' * 6 + sta1_mac + b'\x08\x06' + b'\x00' * 28
      self.server._relay_l2_frame('sta_ap1', bcast)
      self.assertEqual(_recv_frame(br_r), bcast)
      with self.assertRaises(socket.timeout):
        sta0_r.recv(1024)

      # Unicast from unbound bridge to learned sta1_mac routes via
      # _mac_to_station fallback when len(self._aps) > 1.
      lan_mac = b'\xaa\xbb\xcc\xdd\xee\x44'
      uni_to_sta1 = sta1_mac + lan_mac + b'\x08\x00' + b'\x00' * 20
      self.server._relay_l2_frame('br_unbound', uni_to_sta1)
      self.assertEqual(_recv_frame(sta1_r), uni_to_sta1)
      with self.assertRaises(socket.timeout):
        sta0_r.recv(1024)

      # Unicast from sta_ap1 to lan_mac reaches unbound bridge, not sta_ap0.
      uni_to_lan = lan_mac + sta1_mac + b'\x08\x00' + b'\x00' * 20
      self.server._relay_l2_frame('sta_ap1', uni_to_lan)
      self.assertEqual(_recv_frame(br_r), uni_to_lan)
      with self.assertRaises(socket.timeout):
        sta0_r.recv(1024)

      # VirtualApL2Bridge(..., ap_id='ap1') & --ap-id bind the bridge to ap1.
      args = ap_bridge.parse_args(['--data-port=5555', '--ap-id=ap1'])
      self.assertEqual(args.ap_id, 'ap1')
      bound_bridge = ap_bridge.VirtualApL2Bridge(
          vwifi_host='127.0.0.1',
          control_port=self.server.control_port,
          data_port=self.server.data_port,
          station_id='br_bound_ap1',
          ap_id='ap1',
          mac_addr='02:aa:bb:cc:dd:77',
      )
      reg = bound_bridge.register_bridge_station()
      self.assertEqual(reg.ap_id, 'ap1')
      bound_st = self.server.get_station('br_bound_ap1')
      self.assertIsNotNone(bound_st)
      self.assertEqual(bound_st.associated_ap_id, 'ap1')
      self.assertTrue(self.server._stations_in_same_bss(bound_st, sta1))
      self.assertFalse(self.server._stations_in_same_bss(bound_st, sta0))
    finally:
      for s in (br_r, br_w, sta0_r, sta0_w, sta1_r, sta1_w):
        s.close()

  def test_stacked_qinq_and_8021ad_eapol_filtering(self):
    """Stacked 802.1Q/802.1ad (up to 4 tags) EAPOL is stripped & filtered."""
    sta_mac = b'\x02\x00\x00\x00\x04\x10'
    payload = b'\x02\x03\x00\x5f' + b'\xaa' * 20
    untagged = b'\xff' * 6 + sta_mac + b'\x88\x8e' + payload
    dot1q = b'\xff' * 6 + sta_mac + b'\x81\x00\x00\x0a\x88\x8e' + payload
    dot1ad = b'\xff' * 6 + sta_mac + b'\x88\xa8\x00\x64\x88\x8e' + payload
    qinq = (
        b'\xff' * 6
        + sta_mac
        + b'\x88\xa8\x00\x64\x81\x00\x00\x0a\x88\x8e'
        + payload
    )
    four_tags = (
        b'\xff' * 6
        + sta_mac
        + (b'\x88\xa8\x00\x01\x81\x00\x00\x02') * 2
        + b'\x88\x8e'
        + payload
    )
    five_tags = (
        b'\xff' * 6
        + sta_mac
        + (b'\x81\x00\x00\x01') * 5
        + b'\x88\x8e'
        + payload
    )
    truncated_vlan = b'\xff' * 6 + sta_mac + b'\x88\xa8\x00\x01'

    script = ap_bridge._build_container_br0_tap_agent_script(
        vwifi_host='127.0.0.1', data_port=self.server.data_port
    )
    ns: dict = {}
    code_obj = compile(script, '<tap_agent>', 'exec')
    exec(code_obj, ns)  # pylint: disable=exec-used
    embedded_is_eapol = ns['_is_eapol']

    for pkt in (untagged, dot1q, dot1ad, qinq, four_tags):
      self.assertTrue(ap_bridge.is_eapol_frame(pkt))
      self.assertTrue(embedded_is_eapol(pkt))
      self.assertEqual(self.server._extract_eapol_payload(pkt), payload)

    for non_eapol in (five_tags, truncated_vlan):
      self.assertFalse(ap_bridge.is_eapol_frame(non_eapol))
      self.assertFalse(embedded_is_eapol(non_eapol))
      self.assertIsNone(self.server._extract_eapol_payload(non_eapol))

    self.server.register_station('sta_vlan', mac_addr='02:00:00:00:04:10')
    self.server.register_station('br_vlan', is_ap_bridge=True)
    self.server.get_station('sta_vlan').state = 'completed'
    br_r, br_w = socket.socketpair()
    try:
      br_r.settimeout(0.15)
      self.server._data_clients['br_vlan'] = br_w
      with mock.patch.object(self.server, 'process_eapol_frame') as mock_eapol:
        self.server._relay_l2_frame('sta_vlan', qinq)
        self.server._relay_l2_frame('sta_vlan', dot1ad)
      self.assertEqual(
          mock_eapol.call_args_list,
          [
              mock.call('sta_vlan', payload),
              mock.call('sta_vlan', payload),
          ],
      )
      with self.assertRaises(socket.timeout):
        br_r.recv(1024)
    finally:
      br_r.close()
      br_w.close()

  def test_stop_joins_rx_thread_even_after_early_exit(self):
    """stop() invokes _rx_thread.join() even if thread already exited."""
    bridge = ap_bridge.VirtualApL2Bridge(
        vwifi_host='127.0.0.1',
        control_port=self.server.control_port,
        data_port=self.server.data_port,
        station_id='br_early_exit',
    )
    sta_sock = self._connect_authenticated_station(
        'sta_early', '02:00:00:00:04:21'
    )
    try:
      bridge.start()
      self.assertTrue(self._data_clients.wait_for_key('br_early_exit', 2.0))
      rx_thread = bridge._rx_thread
      self.assertIsNotNone(rx_thread)
      # Force the reader thread to exit BEFORE calling stop().
      srv_sock = self.server._data_clients['br_early_exit']
      srv_sock.shutdown(socket.SHUT_RDWR)
      srv_sock.close()
      deadline = time.monotonic() + 2.0
      while rx_thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.01)
      self.assertFalse(rx_thread.is_alive())

      join_calls = []
      orig_join = rx_thread.join

      def _tracked_join(*args, **kwargs):
        join_calls.append((args, kwargs))
        return orig_join(*args, **kwargs)

      rx_thread.join = _tracked_join
      bridge.stop()
      self.assertEqual(len(join_calls), 1)
    finally:
      sta_sock.close()


_HAS_PROCPS = bool(shutil.which('pkill') and shutil.which('pgrep'))
_PYTHON_BIN = sys.executable or shutil.which('python3')


class TestApBridgeAgentLifecycleHardening(unittest.TestCase):
  """Agent restart ordering (async pkill) and private runtime paths."""

  def _make_bridge(self, run_fn, **kwargs):
    return ap_bridge.VirtualApL2Bridge(
        vwifi_host='127.0.0.1',
        control_port=0,
        data_port=5555,
        ap_container='virtual-ap-1',
        container_cli='docker',
        run_fn=run_fn,
        **kwargs,
    )

  def _record_lifecycle(self):
    calls = []

    def fake_run(cmd, *, input_bytes=None, timeout=15.0):
      del timeout
      calls.append((list(cmd), input_bytes))
      return subprocess.CompletedProcess(cmd, 0, stdout='', stderr='')

    bridge = self._make_bridge(fake_run)
    bridge.start()
    bridge.stop()
    return calls

  def test_default_agent_files_live_in_private_run_dir(self):
    calls = self._record_lifecycle()
    self.assertEqual(len(calls), 4)
    prep, write, launch, cleanup = (c[0][-1] for c in calls)
    script = calls[1][1].decode('utf-8')
    for text in (prep, write, launch, cleanup, script):
      self.assertNotIn('/tmp', text)
    self.assertEqual(
        ap_bridge.DEFAULT_AP_AGENT_RUNTIME_DIR, '/run/cirque_ap_bridge'
    )
    self.assertIn('install -d -m 0700 /run/cirque_ap_bridge', prep)
    self.assertIn('[ ! -L /run/cirque_ap_bridge ]', prep)
    self.assertIn('chmod 0700 /run/cirque_ap_bridge', prep)
    self.assertLess(prep.index('umask 077'), prep.index('install -d'))
    # Atomic write: temp file in the private dir, 0600, then rename.
    tmp_path = '/run/cirque_ap_bridge/vwifi_ap_br0_agent.py.tmp'
    self.assertTrue(write.startswith('umask 077 && cat > ' + tmp_path))
    self.assertIn(f'chmod 0600 {tmp_path}', write)
    self.assertIn(
        f'mv -f {tmp_path} /run/cirque_ap_bridge/vwifi_ap_br0_agent.py', write
    )
    self.assertIn(f'rm -f {tmp_path}; exit 1', write)
    self.assertTrue(launch.startswith('umask 077 && exec python3 '))
    self.assertIn('> /run/cirque_ap_bridge/vwifi_ap_br0_agent.log', launch)
    self.assertIn("LOCK_DIR = '/run/cirque_ap_bridge'", script)
    self.assertIn('os.O_NOFOLLOW', script)
    for shell in (prep, write, launch, cleanup):
      res = subprocess.run(
          ['sh', '-n', '-c', shell], capture_output=True, text=True, check=False
      )
      self.assertEqual(res.returncode, 0, res.stderr)

  def test_start_and_stop_wait_for_old_agent_before_continuing(self):
    calls = self._record_lifecycle()
    prep = calls[0][0][-1]
    cleanup = calls[-1][0][-1]
    pattern = "'[/]run/cirque_ap_bridge/vwifi_ap_br0_agent\\.py'"
    for shell in (prep, cleanup):
      term = shell.index(f'pkill -f {pattern}')
      wait = shell.index(f'while pgrep -f {pattern}')
      kill = shell.index(f'pkill -9 -f {pattern}')
      final = shell.index(f'! pgrep -f {pattern}')
      self.assertLess(term, wait)
      self.assertLess(wait, kill)
      self.assertLess(kill, final)
    # The fallback TAP detach in stop() only runs after the agent is gone.
    self.assertLess(cleanup.index('! pgrep'), cleanup.index('nomaster'))
    # In start() a surviving agent fails the prep step (no `|| true`).
    self.assertTrue(prep.rstrip().endswith('>/dev/null 2>&1; }'))

  def test_prep_failure_reports_surviving_agent(self):
    def fake_run(cmd, *, input_bytes=None, timeout=15.0):
      del input_bytes, timeout
      return subprocess.CompletedProcess(cmd, 1, stdout='', stderr='alive')

    bridge = self._make_bridge(fake_run)
    with self.assertRaisesRegex(RuntimeError, 'previous AP bridge agent'):
      bridge.start()
    self.assertFalse(bridge._running)

  def test_rejects_shared_or_split_agent_directories(self):
    for script_path, log_path in (
        ('/tmp/agent.py', '/tmp/agent.log'),
        ('/var/tmp/agent.py', '/var/tmp/agent.log'),
        ('/dev/shm/agent.py', '/dev/shm/agent.log'),
        ('/run/agent.py', '/run/agent.log'),
        ('/agent.py', '/agent.log'),
        ('/run/a/agent.py', '/run/b/agent.log'),
    ):
      with self.assertRaises(ValueError, msg=script_path):
        ap_bridge.VirtualApL2Bridge(
            data_port=1234,
            agent_script_path=script_path,
            agent_log_path=log_path,
        )
    bridge = ap_bridge.VirtualApL2Bridge(
        data_port=1234,
        agent_script_path='/run/custom_dir/a.py',
        agent_log_path='/run/custom_dir/a.log',
    )
    self.assertEqual(bridge.agent_runtime_dir, '/run/custom_dir')

  def _spawn_fake_agent(self, tmpdir, body, sh_body=''):
    if _PYTHON_BIN:
      path = os.path.join(tmpdir, 'fake_ap_agent.py')
      with open(path, 'w', encoding='utf-8') as f:
        f.write(
            'import signal, sys, time\n'
            + body
            + "print('ready', flush=True)\n"
            + 'time.sleep(60)\n'
        )
      cmd = [_PYTHON_BIN, path]
    else:
      path = os.path.join(tmpdir, 'fake_ap_agent.sh')
      with open(path, 'w', encoding='utf-8') as f:
        f.write(
            sh_body
            + 'echo ready\n'
            + 'sleep 15 &\n'
            + '_child=$!\n'
            + 'wait "$_child"\n'
        )
      cmd = ['sh', path]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
    self.addCleanup(self._reap, proc)
    self.assertEqual(proc.stdout.readline().strip(), 'ready')
    proc.stdout.close()
    pattern = ap_bridge.shlex.quote(ap_bridge._pkill_exact_script_pattern(path))
    return proc, pattern

  @staticmethod
  def _reap(proc):
    if proc.poll() is None:
      proc.kill()
    proc.wait(timeout=5)

  def _run_kill_wait(self, pattern, grace, kill_wait):
    snippet = ap_bridge._kill_agent_and_wait_shell(
        pattern, grace_seconds=grace, kill_wait_seconds=kill_wait
    )
    t0 = time.monotonic()
    res = subprocess.run(
        ['sh', '-c', snippet],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return res, time.monotonic() - t0

  @unittest.skipUnless(_HAS_PROCPS, 'requires pkill/pgrep')
  def test_kill_wait_blocks_until_slow_agent_exits(self):
    """A SIGTERM-handling agent that takes time to exit is waited for."""
    with tempfile.TemporaryDirectory() as tmpdir:
      proc, pattern = self._spawn_fake_agent(
          tmpdir,
          'def _term(*_):\n'
          '  time.sleep(0.5)\n'
          '  sys.exit(0)\n'
          'signal.signal(signal.SIGTERM, _term)\n',
          sh_body=(
              'trap \'kill "$_child" 2>/dev/null || true; sleep 0.5; exit 0\''
              ' TERM\n'
          ),
      )
      res, elapsed = self._run_kill_wait(pattern, grace=3.0, kill_wait=1.0)
      self.assertEqual(res.returncode, 0, res.stderr)
      # The snippet returned only after the agent was gone (no SIGKILL).
      self.assertIsNotNone(proc.poll())
      self.assertEqual(proc.returncode, 0)
      self.assertGreaterEqual(elapsed, 0.4)

  @unittest.skipUnless(_HAS_PROCPS, 'requires pkill/pgrep')
  def test_kill_wait_escalates_to_sigkill_after_grace(self):
    """An agent ignoring SIGTERM is SIGKILLed after the grace period."""
    with tempfile.TemporaryDirectory() as tmpdir:
      proc, pattern = self._spawn_fake_agent(
          tmpdir,
          'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n',
          sh_body="trap '' TERM\n",
      )
      res, elapsed = self._run_kill_wait(pattern, grace=0.3, kill_wait=2.0)
      self.assertEqual(res.returncode, 0, res.stderr)
      self.assertEqual(proc.wait(timeout=5), -signal.SIGKILL)
      self.assertGreaterEqual(elapsed, 0.25)
      self.assertLess(elapsed, 10.0)

  def _load_agent_module(self, tmpdir, lock_timeout):
    script = ap_bridge._build_container_br0_tap_agent_script(
        vwifi_host='127.0.0.1',
        data_port=1,
        lock_dir=tmpdir,
        lock_timeout=lock_timeout,
    )
    path = os.path.join(tmpdir, 'agent_under_test.py')
    with open(path, 'w', encoding='utf-8') as f:
      f.write(script)
    import importlib.util  # pylint: disable=g-import-not-at-top

    spec = importlib.util.spec_from_file_location('agent_under_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module, path

  def test_agent_retries_flock_until_previous_holder_releases(self):
    import fcntl  # pylint: disable=g-import-not-at-top

    with tempfile.TemporaryDirectory() as tmpdir:
      agent, _ = self._load_agent_module(tmpdir, lock_timeout=5.0)
      self.assertEqual(
          agent.LOCK_PATH,
          os.path.join(tmpdir, 'vwifi_ap_bridge_vwifi_tap0.lock'),
      )
      holder = os.open(agent.LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
      waiter = os.open(agent.LOCK_PATH, os.O_RDWR)
      try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        t0 = time.monotonic()
        self.assertFalse(agent._acquire_lock(waiter, timeout_s=0.3))
        self.assertGreaterEqual(time.monotonic() - t0, 0.25)

        release = threading.Timer(0.3, fcntl.flock, (holder, fcntl.LOCK_UN))
        release.start()
        try:
          self.assertTrue(agent._acquire_lock(waiter, timeout_s=5.0))
        finally:
          release.join()
      finally:
        os.close(waiter)
        os.close(holder)

  def test_agent_exits_nonzero_when_lock_never_frees(self):
    import fcntl  # pylint: disable=g-import-not-at-top

    with tempfile.TemporaryDirectory() as tmpdir:
      agent, path = self._load_agent_module(tmpdir, lock_timeout=0.5)
      holder = os.open(agent.LOCK_PATH, os.O_RDWR | os.O_CREAT, 0o600)
      try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        if _PYTHON_BIN:
          res = subprocess.run(
              [_PYTHON_BIN, path],
              capture_output=True,
              text=True,
              timeout=20,
              check=False,
          )
          returncode = res.returncode
          stderr = res.stderr
        else:
          prev_term = signal.getsignal(signal.SIGTERM)
          prev_int = signal.getsignal(signal.SIGINT)
          prev_umask = os.umask(0o077)
          stderr_buf = io.StringIO()
          try:
            with contextlib.redirect_stderr(stderr_buf):
              returncode = agent.main()
          finally:
            os.umask(prev_umask)
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGINT, prev_int)
          stderr = stderr_buf.getvalue()
      finally:
        os.close(holder)
      self.assertEqual(returncode, 1, stderr)
      self.assertIn('could not acquire', stderr)

  def test_agent_script_rejects_bad_lock_args(self):
    with self.assertRaises(ValueError):
      ap_bridge._build_container_br0_tap_agent_script(
          vwifi_host='127.0.0.1', data_port=1, lock_dir='rel/dir'
      )
    for bad in (0, -1, 601):
      with self.assertRaises(ValueError):
        ap_bridge._build_container_br0_tap_agent_script(
            vwifi_host='127.0.0.1', data_port=1, lock_timeout=bad
        )


if __name__ == '__main__':
  unittest.main()
