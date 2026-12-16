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
"""Virtual Wi-Fi start()/__init__/register_station roll back on failure."""

import errno
import os
import shutil
import stat
import tempfile
import threading
import unittest
from unittest import mock

from cirque.virtual_wifi import docker_wifi_bridge
from cirque.virtual_wifi import server as server_mod
from cirque.virtual_wifi import wpa_ctrl_socket
from cirque.virtual_wifi.docker_wifi_bridge import (
    DockerVirtualWiFiManager,
    VirtualDhcpServer,
    VirtualRaServer,
)
from cirque.virtual_wifi.server import VirtualWiFiServer
from cirque.virtual_wifi.wpa_ctrl_socket import WpaCtrlIfaceServer


def _failing_thread_cls(fail_name, started=None):
  """Returns a Thread class whose start() fails for thread `fail_name`.

  Threads that do start are appended to `started` when it is given.
  """

  class _Thread(threading.Thread):

    def start(self):
      if self.name == fail_name or self.name.endswith(fail_name):
        raise RuntimeError("can't start new thread")
      super().start()
      if started is not None:
        started.append(self)

  return _Thread


class VirtualWiFiServerStartRollbackTest(unittest.TestCase):

  def test_bind_failure_closes_earlier_listeners(self):
    srv = VirtualWiFiServer(pcap_dir=None)
    real_bind = srv._bind_tcp
    bound = []

    def bind(port):
      if len(bound) == 2:
        raise OSError(errno.EADDRINUSE, 'in use')
      sock = real_bind(port)
      bound.append(sock)
      return sock

    with mock.patch.object(srv, '_bind_tcp', side_effect=bind):
      with self.assertRaises(OSError):
        srv.start()
    self.assertEqual([s.fileno() for s in bound], [-1, -1])
    self.assertFalse(srv._running)
    self.assertEqual(
        (srv.control_port, srv.mgmt_port, srv.data_port), (0, 0, 0)
    )
    self.assertEqual(srv._threads, [])
    # The server is still usable after the failed start.
    srv.start()
    self.addCleanup(srv.stop)
    self.assertTrue(srv._running)

  def test_thread_start_failure_stops_started_accept_loops(self):
    srv = VirtualWiFiServer(pcap_dir=None)
    started = []
    with mock.patch.object(
        server_mod.threading,
        'Thread',
        _failing_thread_cls('vwifi-data', started),
    ):
      with self.assertRaises(RuntimeError):
        srv.start()
    self.assertFalse(srv._running)
    self.assertIsNone(srv._control_sock)
    self.assertIsNone(srv._data_sock)
    self.assertEqual(srv._threads, [])
    self.assertEqual([t.name for t in started], ['vwifi-ctrl', 'vwifi-mgmt'])
    for t in started:
      t.join(timeout=2.0)
      self.assertFalse(t.is_alive(), t.name)

  def test_listener_shutdown_error_is_ignored(self):
    srv = VirtualWiFiServer(pcap_dir=None)
    sock = mock.MagicMock(name='listener')
    sock.getsockname.return_value = ('127.0.0.1', 1234)
    sock.shutdown.side_effect = OSError(errno.ENOTCONN, 'not connected')
    with mock.patch.object(
        srv, '_bind_tcp', side_effect=[sock, OSError('bind')]
    ):
      with self.assertRaises(OSError):
        srv.start()
    sock.close.assert_called_once_with()
    self.assertEqual(srv.control_port, 0)


class WpaCtrlIfaceServerStartRollbackTest(unittest.TestCase):

  def _capture_pipe(self):
    fds = []
    real_pipe = os.pipe

    def pipe():
      pair = real_pipe()
      fds.extend(pair)
      return pair

    return fds, mock.patch.object(wpa_ctrl_socket.os, 'pipe', pipe)

  def _assert_closed(self, fds):
    self.assertEqual(len(fds), 2)
    for fd in fds:
      with self.assertRaises(OSError) as ctx:
        os.fstat(fd)
      self.assertEqual(ctx.exception.errno, errno.EBADF)

  def test_set_blocking_failure_closes_wake_pipe(self):
    ctrl = WpaCtrlIfaceServer(lambda station, cmd: '')
    fds, pipe_patch = self._capture_pipe()
    with pipe_patch, mock.patch.object(
        wpa_ctrl_socket.os, 'set_blocking', side_effect=OSError('fcntl')
    ):
      with self.assertRaises(OSError):
        ctrl.start()
    self._assert_closed(fds)
    self.assertFalse(ctrl._running)
    self.assertIsNone(ctrl._wake_r)
    self.assertIsNone(ctrl._wake_w)

  def test_thread_start_failure_closes_wake_pipe_and_can_restart(self):
    ctrl = WpaCtrlIfaceServer(lambda station, cmd: '')
    fds, pipe_patch = self._capture_pipe()
    with pipe_patch, mock.patch.object(
        wpa_ctrl_socket.threading,
        'Thread',
        _failing_thread_cls('virtual-wifi-ctrl-iface'),
    ):
      with self.assertRaises(RuntimeError):
        ctrl.start()
    self._assert_closed(fds)
    self.assertFalse(ctrl._running)
    self.assertIsNone(ctrl._thread)
    ctrl.start()
    self.addCleanup(ctrl.stop)
    self.assertTrue(ctrl._thread.is_alive())

  def test_attach_start_failure_closes_and_unlinks_socket_and_sets_sticky(self):
    temp_root = tempfile.mkdtemp(prefix='cirque_wpa_attach_fail_')
    self.addCleanup(shutil.rmtree, temp_root, ignore_errors=True)
    wpa_dir = os.path.join(temp_root, 'wpa_supplicant')
    ctrl = WpaCtrlIfaceServer(lambda station, cmd: '')
    bound_sockets = []
    real_bind = wpa_ctrl_socket.bind_unix_dgram_listener

    def _capture_bind(sock_path, chmod_mode=0o666):
      sock = real_bind(sock_path, chmod_mode=chmod_mode)
      bound_sockets.append(sock)
      return sock

    with (
        mock.patch.object(
            wpa_ctrl_socket, 'bind_unix_dgram_listener', _capture_bind
        ),
        mock.patch.object(
            ctrl, 'start', side_effect=RuntimeError('start failed')
        ),
    ):
      with self.assertRaises(RuntimeError):
        ctrl.attach('sta0', wpa_dir, ifname='wlan0')

    self.assertEqual(stat.S_IMODE(os.stat(wpa_dir).st_mode), 0o1777)
    self.assertEqual(len(bound_sockets), 1)
    self.assertEqual(bound_sockets[0].fileno(), -1)
    self.assertFalse(os.path.lexists(os.path.join(wpa_dir, 'wlan0')))
    self.assertNotIn('sta0', ctrl._endpoints)


class InfraServiceStartRollbackTest(unittest.TestCase):
  """VirtualDhcpServer / VirtualRaServer start() rollback."""

  def _make(self, cls):
    vserver = mock.MagicMock(name='VirtualWiFiServer')
    return vserver, cls(server_host='127.0.0.1', data_port=1, server=vserver)

  def test_ra_tx_thread_failure_stops_rx_and_unregisters(self):
    vserver, ra = self._make(VirtualRaServer)
    started = []
    with mock.patch.object(
        docker_wifi_bridge.threading,
        'Thread',
        _failing_thread_cls('-tx', started),
    ), mock.patch.object(ra, '_run_rx_loop', lambda: ra._stop_event.wait()):
      with self.assertRaises(RuntimeError):
        ra.start()
    self.assertFalse(ra._running)
    self.assertIsNone(ra._rx_thread)
    self.assertIsNone(ra._tx_thread)
    vserver.unregister_station.assert_called_once_with(ra.station_id)
    self.assertEqual([t.name for t in started], ['vwifi-ra-default-rx'])
    self.assertFalse(started[0].is_alive())

  def test_dhcp_thread_failure_unregisters(self):
    vserver, dhcp = self._make(VirtualDhcpServer)
    with mock.patch.object(
        docker_wifi_bridge.threading,
        'Thread',
        _failing_thread_cls('vwifi-dhcp-default'),
    ):
      with self.assertRaises(RuntimeError):
        dhcp.start()
    self.assertFalse(dhcp._running)
    self.assertIsNone(dhcp._thread)
    vserver.unregister_station.assert_called_once_with(dhcp.station_id)

  def test_register_failure_does_not_unregister_existing_station(self):
    for cls in (VirtualDhcpServer, VirtualRaServer):
      vserver, svc = self._make(cls)
      vserver.register_station.side_effect = ValueError('duplicate')
      with self.assertRaises(ValueError):
        svc.start()
      self.assertFalse(svc._running)
      vserver.unregister_station.assert_not_called()


class DockerVirtualWiFiManagerInitRollbackTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.vserver = VirtualWiFiServer(pcap_dir=None)
    self.created = []
    real_mkdtemp = tempfile.mkdtemp

    def mkdtemp(*args, **kwargs):
      path = real_mkdtemp(*args, **kwargs)
      self.created.append(path)
      self.addCleanup(shutil.rmtree, path, ignore_errors=True)
      return path

    p = mock.patch.object(docker_wifi_bridge.tempfile, 'mkdtemp', mkdtemp)
    p.start()
    self.addCleanup(p.stop)
    p = mock.patch.dict(os.environ, {'CIRQUE_VIRTUAL_WIFI_RUNTIME_DIR': ''})
    p.start()
    self.addCleanup(p.stop)

  def _assert_rolled_back(self):
    self.assertEqual(self.vserver._ap_registered_callbacks, [])
    self.assertEqual(self.vserver._ap_unregistered_callbacks, [])
    self.assertEqual(len(self.created), 1)
    self.assertFalse(os.path.exists(self.created[0]))

  def test_support_file_failure_removes_callbacks_and_runtime_dir(self):
    with mock.patch.object(
        DockerVirtualWiFiManager,
        '_ensure_support_files',
        side_effect=OSError('read-only'),
    ):
      with self.assertRaises(OSError):
        DockerVirtualWiFiManager(server=self.vserver)
    self._assert_rolled_back()

  def test_control_proxy_failure_removes_callbacks_and_runtime_dir(self):
    with mock.patch(
        'cirque.common.docker_transport.UnixToTcpProxy.start',
        side_effect=OSError('bind'),
    ):
      with self.assertRaises(OSError):
        DockerVirtualWiFiManager(server=self.vserver)
    self._assert_rolled_back()

  def test_data_proxy_failure_stops_control_proxy(self):
    with mock.patch(
        'cirque.common.docker_transport.UnixToTcpProxy.start',
        autospec=True,
        side_effect=[None, RuntimeError('data bind')],
    ), mock.patch(
        'cirque.common.docker_transport.UnixToTcpProxy.stop',
        autospec=True,
        side_effect=[None, OSError('stop failed')],
    ) as stop:
      with self.assertRaises(RuntimeError):
        DockerVirtualWiFiManager(server=self.vserver)
    self.assertEqual(stop.call_count, 2)
    self._assert_rolled_back()

  def test_bad_server_removes_owned_runtime_dir(self):
    with self.assertRaises(AttributeError):
      DockerVirtualWiFiManager(server=object())
    self.assertEqual(len(self.created), 1)
    self.assertFalse(os.path.exists(self.created[0]))

  def test_caller_runtime_dir_is_kept(self):
    runtime_dir = tempfile.mkdtemp(prefix='cirque_vwifi_keep_')
    self.addCleanup(shutil.rmtree, runtime_dir, ignore_errors=True)
    with mock.patch.object(
        DockerVirtualWiFiManager,
        '_ensure_support_files',
        side_effect=OSError('read-only'),
    ):
      with self.assertRaises(OSError):
        DockerVirtualWiFiManager(server=self.vserver, runtime_dir=runtime_dir)
    self.assertTrue(os.path.isdir(runtime_dir))
    self.assertEqual(self.vserver._ap_registered_callbacks, [])


class DockerVirtualWiFiManagerRegisterStationRollbackTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.runtime_dir = tempfile.mkdtemp(prefix='cirque_vwifi_reg_')
    self.addCleanup(shutil.rmtree, self.runtime_dir, ignore_errors=True)
    self.vserver = VirtualWiFiServer(pcap_dir=None)
    self.manager = DockerVirtualWiFiManager(
        server=self.vserver, runtime_dir=self.runtime_dir
    )
    self.addCleanup(self.manager.stop_all)

  def _tables(self, station_id):
    m = self.manager
    return tuple(
        table.get(station_id)
        for table in (m._station_indices, m._station_ips, m._station_is_ap)
    )

  def _fail_server_register(self):
    return mock.patch.object(
        self.vserver, 'register_station', side_effect=ValueError('bad')
    )

  def test_new_client_station_failure_drops_state_and_lease(self):
    with self._fail_server_register():
      with self.assertRaises(ValueError):
        self.manager.register_station('sta', 3)
    self.assertEqual(self._tables('sta'), (None, None, None))
    self.assertIsNone(self.manager.dhcp_server.get_lease('02:00:00:00:02:0d'))

  def test_existing_client_station_state_and_lease_restored(self):
    mac, _, _ = self.manager.register_station('sta', 3)
    before = self._tables('sta')
    self.manager.dhcp_server.reserve_lease(mac, '10.0.1.99')
    with self._fail_server_register():
      with self.assertRaises(ValueError):
        self.manager.register_station('sta', 4)
    self.assertEqual(self._tables('sta'), before)
    self.assertEqual(self.manager.dhcp_server.get_lease(mac), '10.0.1.99')
    self.assertIsNone(self.manager.dhcp_server.get_lease('02:00:00:00:02:0e'))
    self.assertIsNotNone(self.vserver.get_station('sta'))

  def test_same_mac_retry_restores_prior_lease(self):
    mac, _, _ = self.manager.register_station('sta', 3)
    self.manager.dhcp_server.reserve_lease(mac, '10.0.1.99')
    with self._fail_server_register():
      with self.assertRaises(ValueError):
        self.manager.register_station('sta', 3)
    self.assertEqual(self.manager.dhcp_server.get_lease(mac), '10.0.1.99')

  def test_ap_failure_stops_only_services_it_started(self):
    m = self.manager
    with mock.patch.object(m.dhcp_server, 'start'), mock.patch.object(
        m.dhcp_server, 'stop'
    ) as dhcp_stop, mock.patch.object(
        m.ra_server, 'start', side_effect=RuntimeError('ra')
    ), mock.patch.object(
        m.ra_server, 'stop', side_effect=OSError('ra stop')
    ) as ra_stop:
      with self.assertRaises(RuntimeError):
        m.register_station('ap', 0, is_ap=True)
    dhcp_stop.assert_called_once_with()
    ra_stop.assert_called_once_with()
    self.assertEqual(self._tables('ap'), (None, None, None))

  def test_ap_failure_keeps_already_running_services(self):
    m = self.manager
    m.dhcp_server._running = True
    m.ra_server._running = True
    try:
      with mock.patch.object(m.dhcp_server, 'stop') as dhcp_stop, (
          mock.patch.object(m.ra_server, 'stop')
      ) as ra_stop, self._fail_server_register():
        with self.assertRaises(ValueError):
          m.register_station('ap', 0, is_ap=True)
    finally:
      m.dhcp_server._running = False
      m.ra_server._running = False
    dhcp_stop.assert_not_called()
    ra_stop.assert_not_called()

  def test_lease_rollback_error_is_swallowed(self):
    with self._fail_server_register(), mock.patch.object(
        self.manager.dhcp_server,
        'release_lease',
        side_effect=RuntimeError('lease'),
    ):
      with self.assertRaises(ValueError):
        self.manager.register_station('sta', 5)
    self.assertEqual(self._tables('sta'), (None, None, None))


class StartApServicesRollbackTest(unittest.TestCase):
  """Covers _start_ap_services used by _ensure_ap_services/bind_ap_station."""

  def setUp(self):
    super().setUp()
    self.runtime_dir = tempfile.mkdtemp(prefix='cirque_vwifi_apsvc_')
    self.addCleanup(shutil.rmtree, self.runtime_dir, ignore_errors=True)
    self.manager = DockerVirtualWiFiManager(
        server=VirtualWiFiServer(pcap_dir=None), runtime_dir=self.runtime_dir
    )
    self.addCleanup(self.manager.stop_all)
    self.dhcp = mock.Mock(_running=False)
    self.ra = mock.Mock(_running=False)

  def test_ra_failure_stops_dhcp_started_by_this_call(self):
    self.ra.start.side_effect = RuntimeError('ra')
    self.dhcp.stop.side_effect = OSError('dhcp stop')
    with self.assertRaises(RuntimeError):
      self.manager._start_ap_services(self.dhcp, self.ra)
    self.dhcp.start.assert_called_once_with()
    self.dhcp.stop.assert_called_once_with()

  def test_ra_failure_keeps_already_running_dhcp(self):
    self.dhcp._running = True
    self.ra.start.side_effect = RuntimeError('ra')
    with self.assertRaises(RuntimeError):
      self.manager._start_ap_services(self.dhcp, self.ra)
    self.dhcp.stop.assert_not_called()

  def test_start_ra_false_only_starts_dhcp(self):
    self.manager._start_ap_services(self.dhcp, self.ra, start_ra=False)
    self.dhcp.start.assert_called_once_with()
    self.ra.start.assert_not_called()

  def test_bind_ap_station_ra_failure_stops_new_dhcp(self):
    ap_state = mock.Mock(
        ap_id='ap2',
        ipv4_subnet='10.0.2.0/24',
        ipv4_gateway='10.0.2.1',
        ipv6_gateway='fd11:33::1',
        ipv6_prefix='fd11:33::/64',
        bssid='02:00:00:00:01:09',
    )
    self.manager._ensure_ap_services(ap_state, start_if_running=False)
    dhcp = self.manager._dhcp_servers['ap2']
    ra = self.manager._ra_servers['ap2']
    with mock.patch.object(dhcp, 'start'), mock.patch.object(
        dhcp, 'stop'
    ) as dhcp_stop, mock.patch.object(
        ra, 'start', side_effect=RuntimeError('ra')
    ):
      with self.assertRaises(RuntimeError):
        self.manager.bind_ap_station('ap2_sta', ap_state)
    dhcp_stop.assert_called_once_with()


if __name__ == '__main__':
  unittest.main()
