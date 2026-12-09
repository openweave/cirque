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
"""Failure-injection tests: virtual BT start-up paths release what they took.

Every test makes one step of a multi-step start-up fail and checks that the
resources acquired by the earlier steps (sockets, FDs, threads, temporary
directories, child processes, map entries) are released again, and that
state which existed before the call is left untouched.
"""

import os
import shutil
import socket
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

from cirque.common.docker_transport import UnixToTcpProxy
from cirque.virtual_bt import adapter_bridge as adapter_mod
from cirque.virtual_bt import bluez_dbus_daemon
from cirque.virtual_bt import client as client_mod
from cirque.virtual_bt import docker_hci_bridge
from cirque.virtual_bt import server as server_mod
from cirque.virtual_bt.adapter_bridge import VirtualBluezAdapterBridge
from cirque.virtual_bt.docker_hci_bridge import DockerVirtualBtManager
from cirque.virtual_bt.server import VirtualBluetoothServer


def setUpModule():
  # Each manager gets its own private mkdtemp() runtime directory.
  env_patch = mock.patch.dict(os.environ)
  env_patch.start()
  unittest.addModuleCleanup(env_patch.stop)
  os.environ.pop('CIRQUE_VIRTUAL_BT_RUNTIME_DIR', None)


class _Abort(BaseException):
  """Non-Exception error, to check rollback also runs for BaseException."""


class _FailingThread(threading.Thread):

  def start(self):
    raise RuntimeError('injected thread start failure')


def _threading_with_failing_thread():
  """A stand-in `threading` module whose Thread.start() raises."""
  return types.SimpleNamespace(
      Thread=_FailingThread,
      RLock=threading.RLock,
      Lock=threading.Lock,
      Condition=threading.Condition,
      Event=threading.Event,
      current_thread=threading.current_thread,
  )


def _fd_is_closed(fd):
  try:
    os.fstat(fd)
  except OSError:
    return True
  return False


def _wait_not_alive(thread, timeout=3.0):
  thread.join(timeout)
  return not thread.is_alive()


class _ServerTestBase(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.server = VirtualBluetoothServer(host='127.0.0.1')
    self.server.start()
    self.addCleanup(self.server.stop)


class RegisterControllerRollbackTest(_ServerTestBase):
  """DockerVirtualBtManager.register_controller() is all-or-nothing."""

  def setUp(self):
    super().setUp()
    self.ctrl = self.server.create_controller(
        controller_id='hci0', dedicated_port=True
    )
    self.mgr = DockerVirtualBtManager(
        host='127.0.0.1',
        control_port=self.server.control_port,
        hci_port=0,
        phy_port=self.server.phy_port,
    )
    self.addCleanup(self.mgr.stop_all)

  def _register(self):
    return self.mgr.register_controller(
        'hci0', self.ctrl.state.bd_addr, self.ctrl.dedicated_hci_port
    )

  def _assert_nothing_registered(self):
    self.assertEqual(self.mgr.pty_bridges, {})
    self.assertEqual(self.mgr.adapter_bridges, {})
    self.assertEqual(self.mgr.hci_proxies, {})
    self.assertEqual(self.mgr.control_proxies, {})

  def _record_pty_bridges(self):
    """Records each VirtualPtyHciBridge started during the test."""
    started = []
    real_start = docker_hci_bridge.VirtualPtyHciBridge.start

    def _start(bridge):
      path = real_start(bridge)
      started.append((bridge, bridge.master_fd, bridge.slave_fd))
      return path

    self.enterContext(
        mock.patch.object(
            docker_hci_bridge.VirtualPtyHciBridge,
            'start',
            autospec=True,
            side_effect=_start,
        )
    )
    return started

  def _record_adapter_bridges(self):
    started = []
    real_start = VirtualBluezAdapterBridge.start

    def _start(bridge):
      real_start(bridge)
      started.append((bridge, bridge.h4_client, bridge._poll_thread))

    self.enterContext(
        mock.patch.object(
            docker_hci_bridge.VirtualBluezAdapterBridge,
            'start',
            autospec=True,
            side_effect=_start,
        )
    )
    return started

  def _fail_proxy_start_on_call(self, failing_call):
    """Makes the n-th UnixToTcpProxy.start() raise; records the others."""
    started = []
    calls = []
    real_start = UnixToTcpProxy.start

    def _start(proxy):
      calls.append(proxy)
      if len(calls) == failing_call:
        raise OSError('injected proxy bind failure')
      real_start(proxy)
      started.append(proxy)

    self.enterContext(
        mock.patch.object(
            UnixToTcpProxy, 'start', autospec=True, side_effect=_start
        )
    )
    return started

  def _assert_pty_released(self, pty_started):
    self.assertEqual(len(pty_started), 1)
    bridge, master_fd, slave_fd = pty_started[0]
    self.assertTrue(_fd_is_closed(master_fd))
    self.assertTrue(_fd_is_closed(slave_fd))
    self.assertFalse(os.path.lexists(bridge.symlink_path))
    self.assertIsNone(bridge._thread)

  def _assert_adapter_released(self, adapter_started):
    self.assertEqual(len(adapter_started), 1)
    bridge, h4, poll_thread = adapter_started[0]
    self.assertIsNone(bridge.h4_client)
    self.assertEqual(h4.sock.fileno(), -1)
    self.assertTrue(_wait_not_alive(poll_thread))

  def test_adapter_bridge_failure_stops_pty_bridge(self):
    pty_started = self._record_pty_bridges()
    with mock.patch.object(
        docker_hci_bridge.VirtualBluezAdapterBridge,
        'start',
        side_effect=RuntimeError('injected adapter failure'),
    ):
      with self.assertRaises(RuntimeError):
        self._register()
    self._assert_nothing_registered()
    self._assert_pty_released(pty_started)

  def test_hci_proxy_failure_stops_adapter_and_pty(self):
    pty_started = self._record_pty_bridges()
    adapter_started = self._record_adapter_bridges()
    self._fail_proxy_start_on_call(1)
    with self.assertRaises(OSError):
      self._register()
    self._assert_nothing_registered()
    self._assert_pty_released(pty_started)
    self._assert_adapter_released(adapter_started)

  def test_ctrl_proxy_failure_stops_every_started_component(self):
    pty_started = self._record_pty_bridges()
    adapter_started = self._record_adapter_bridges()
    proxies_started = self._fail_proxy_start_on_call(2)
    with self.assertRaises(OSError):
      self._register()
    self._assert_nothing_registered()
    self._assert_pty_released(pty_started)
    self._assert_adapter_released(adapter_started)
    self.assertEqual(len(proxies_started), 1)
    hci_proxy = proxies_started[0]
    self.assertIsNone(hci_proxy._listener)
    self.assertFalse(os.path.exists(hci_proxy.sock_path))

  def test_base_exception_also_rolls_back(self):
    pty_started = self._record_pty_bridges()
    with mock.patch.object(
        docker_hci_bridge.VirtualBluezAdapterBridge,
        'start',
        side_effect=_Abort(),
    ):
      with self.assertRaises(_Abort):
        self._register()
    self._assert_nothing_registered()
    self._assert_pty_released(pty_started)

  def test_success_path_registers_every_component(self):
    pty_path, bridge = self._register()
    self.assertIs(self.mgr.adapter_bridges['hci0'], bridge)
    self.assertEqual(self.mgr.pty_bridges['hci0'].symlink_path, pty_path)
    self.assertIn('hci0', self.mgr.hci_proxies)
    self.assertIn('hci0', self.mgr.control_proxies)
    self.assertTrue(os.path.lexists(pty_path))

  def test_failed_duplicate_registration_keeps_live_controller(self):
    _, live_bridge = self._register()
    live = {
        'pty': self.mgr.pty_bridges['hci0'],
        'adapter': self.mgr.adapter_bridges['hci0'],
        'hci': self.mgr.hci_proxies['hci0'],
        'ctrl': self.mgr.control_proxies['hci0'],
    }
    live_poll_thread = live_bridge._poll_thread
    with mock.patch.object(
        docker_hci_bridge.VirtualBluezAdapterBridge,
        'start',
        side_effect=RuntimeError('injected adapter failure'),
    ):
      with self.assertRaises(RuntimeError):
        self._register()
    self.assertIs(self.mgr.pty_bridges['hci0'], live['pty'])
    self.assertIs(self.mgr.adapter_bridges['hci0'], live['adapter'])
    self.assertIs(self.mgr.hci_proxies['hci0'], live['hci'])
    self.assertIs(self.mgr.control_proxies['hci0'], live['ctrl'])
    self.assertIsNotNone(live_bridge.h4_client)
    self.assertNotEqual(live_bridge.h4_client.sock.fileno(), -1)
    self.assertTrue(live_poll_thread.is_alive())
    self.assertIsNotNone(live['hci']._listener)
    self.assertIsNotNone(live['ctrl']._listener)
    self.assertFalse(_fd_is_closed(live['pty'].master_fd))


class RegisterControllerTmpSockDirRollbackTest(_ServerTestBase):
  """A /tmp socket directory created by a failed registration is removed."""

  def test_tmp_sock_dir_removed_on_failure(self):
    base = tempfile.mkdtemp(prefix='cirque_bt_rb_')
    self.addCleanup(lambda: shutil.rmtree(base, True))
    ctrl = self.server.create_controller(
        controller_id='hci0', dedicated_port=True
    )
    mgr = DockerVirtualBtManager(
        host='127.0.0.1',
        control_port=self.server.control_port,
        hci_port=0,
        runtime_dir=os.path.join(base, 'rt'),
    )
    self.addCleanup(mgr.stop_all)
    # Long enough that both the containers/ and the s/<hash> socket paths
    # exceed the AF_UNIX limit, forcing a tempfile.mkdtemp() under /tmp.
    long_dir = os.path.join(base, 'r' * 110)
    os.makedirs(long_dir)
    mgr.runtime_dir = mgr.containers_dir = long_dir
    created = []
    real_mkdtemp = tempfile.mkdtemp

    def _mkdtemp(*args, **kwargs):
      path = real_mkdtemp(*args, **kwargs)
      created.append(path)
      return path

    calls = []
    real_start = UnixToTcpProxy.start

    def _proxy_start(proxy):
      calls.append(proxy)
      if len(calls) == 2:
        raise OSError('injected ctrl proxy failure')
      real_start(proxy)

    with mock.patch.object(
        docker_hci_bridge.tempfile, 'mkdtemp', side_effect=_mkdtemp
    ), mock.patch.object(
        UnixToTcpProxy, 'start', autospec=True, side_effect=_proxy_start
    ):
      with self.assertRaises(OSError):
        mgr.register_controller(
            'hci0', ctrl.state.bd_addr, ctrl.dedicated_hci_port
        )
    sock_dirs = [p for p in created if os.path.basename(p).startswith('cbs_')]
    self.assertEqual(len(sock_dirs), 1, created)
    self.assertFalse(os.path.exists(sock_dirs[0]))
    self.assertEqual(mgr._tmp_sock_dirs, {})
    self.assertEqual(mgr._extra_sock_dirs, [])


class DockerManagerInitRollbackTest(unittest.TestCase):
  """DockerVirtualBtManager.__init__() releases proxies and runtime dir."""

  def _construct_with_failing_proxy(self, failing_call):
    created = []
    real_mkdtemp = tempfile.mkdtemp

    def _mkdtemp(*args, **kwargs):
      path = real_mkdtemp(*args, **kwargs)
      created.append(path)
      return path

    started = []
    calls = []
    real_start = UnixToTcpProxy.start

    def _start(proxy):
      calls.append(proxy)
      if len(calls) == failing_call:
        raise OSError('injected proxy bind failure')
      real_start(proxy)
      started.append(proxy)

    env = dict(os.environ)
    env.pop('CIRQUE_VIRTUAL_BT_RUNTIME_DIR', None)
    with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
        docker_hci_bridge.tempfile, 'mkdtemp', side_effect=_mkdtemp
    ), mock.patch.object(
        UnixToTcpProxy, 'start', autospec=True, side_effect=_start
    ):
      with self.assertRaises(OSError):
        DockerVirtualBtManager(
            host='127.0.0.1', control_port=1, hci_port=2, phy_port=3
        )
    self.assertEqual(len(created), 1, created)
    return created[0], started

  def test_control_proxy_failure_removes_runtime_dir(self):
    runtime_dir, started = self._construct_with_failing_proxy(1)
    self.assertEqual(started, [])
    self.assertFalse(os.path.exists(runtime_dir))

  def test_shared_hci_proxy_failure_stops_control_proxy(self):
    runtime_dir, started = self._construct_with_failing_proxy(2)
    self.assertEqual(len(started), 1)
    control_proxy = started[0]
    self.assertIsNone(control_proxy._listener)
    self.assertIsNone(control_proxy._accept_thread)
    self.assertFalse(os.path.exists(control_proxy.sock_path))
    self.assertFalse(os.path.exists(runtime_dir))


class AdapterBridgeStartRollbackTest(_ServerTestBase):
  """VirtualBluezAdapterBridge.start() releases its H4 client on failure."""

  def setUp(self):
    super().setUp()
    self.ctrl = self.server.create_controller(
        controller_id='hci0', dedicated_port=True
    )
    self.bridge = VirtualBluezAdapterBridge(
        controller_id='hci0',
        bd_addr=self.ctrl.state.bd_addr,
        host='127.0.0.1',
        dedicated_hci_port=self.ctrl.dedicated_hci_port,
    )
    self.addCleanup(self.bridge.stop)

  def test_reset_failure_closes_h4_client(self):
    clients = []

    def _reset(h4):
      clients.append(h4)
      raise TimeoutError('injected HCI reset timeout')

    with mock.patch.object(
        client_mod.H4TcpClient, 'reset', autospec=True, side_effect=_reset
    ):
      with self.assertRaises(TimeoutError):
        self.bridge.start()
    self.assertEqual(len(clients), 1)
    self.assertIsNone(self.bridge.h4_client)
    self.assertEqual(clients[0].sock.fileno(), -1)
    self.assertTrue(_wait_not_alive(clients[0]._rx_thread))
    self.assertFalse(self.bridge._running)
    self.assertIsNone(self.bridge._poll_thread)

  def test_poll_thread_failure_closes_h4_client(self):
    with mock.patch.object(
        adapter_mod, 'threading', _threading_with_failing_thread()
    ):
      with self.assertRaises(RuntimeError):
        self.bridge.start()
    self.assertIsNone(self.bridge.h4_client)
    self.assertFalse(self.bridge._running)


class PtyHciBridgeStartRollbackTest(unittest.TestCase):
  """VirtualPtyHciBridge.start() releases FDs and its symlink on failure."""

  def test_connect_failure_closes_fds_and_symlink(self):
    runtime_dir = tempfile.mkdtemp(prefix='cirque_pty_rollback_')
    self.addCleanup(shutil.rmtree, runtime_dir, ignore_errors=True)
    bridge = docker_hci_bridge.VirtualPtyHciBridge(
        controller_id='hci9',
        host='127.0.0.1',
        hci_tcp_port=1,
        runtime_dir=runtime_dir,
    )
    opened = []
    real_openpty = docker_hci_bridge.pty.openpty
    real_pipe = docker_hci_bridge.os.pipe

    def _openpty():
      fds = real_openpty()
      opened.extend(fds)
      return fds

    def _pipe():
      fds = real_pipe()
      opened.extend(fds)
      return fds

    with mock.patch.object(
        docker_hci_bridge.pty, 'openpty', side_effect=_openpty
    ), mock.patch.object(
        docker_hci_bridge.os, 'pipe', side_effect=_pipe
    ), mock.patch.object(
        docker_hci_bridge.socket,
        'create_connection',
        side_effect=OSError('unreachable'),
    ):
      with self.assertRaises(OSError):
        bridge.start()
    self.assertEqual(len(opened), 4)
    for fd in opened:
      with self.assertRaises(OSError):
        os.fstat(fd)
    self.assertFalse(os.path.lexists(bridge.symlink_path))
    self.assertIsNone(bridge.master_fd)
    self.assertIsNone(bridge._wake_w)  # pylint: disable=protected-access


class H4TcpClientInitRollbackTest(unittest.TestCase):
  """H4TcpClient.__init__() closes its socket if a later step fails."""

  def setUp(self):
    super().setUp()
    self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.addCleanup(self.listener.close)
    self.listener.bind(('127.0.0.1', 0))
    self.listener.listen(4)
    self.port = self.listener.getsockname()[1]
    self.socks = []
    real_create = socket.create_connection

    def _create(*args, **kwargs):
      sock = real_create(*args, **kwargs)
      self.socks.append(sock)
      return sock

    self.enterContext(
        mock.patch.object(
            client_mod.socket, 'create_connection', side_effect=_create
        )
    )

  def test_rx_thread_start_failure_closes_socket(self):
    with mock.patch.object(
        client_mod, 'threading', _threading_with_failing_thread()
    ):
      with self.assertRaises(RuntimeError):
        client_mod.H4TcpClient('127.0.0.1', self.port)
    self.assertEqual(len(self.socks), 1)
    self.assertEqual(self.socks[0].fileno(), -1)

  def test_bind_send_failure_closes_socket(self):
    with mock.patch.object(
        client_mod, 'H4StreamParser', side_effect=_Abort()
    ):
      with self.assertRaises(_Abort):
        client_mod.H4TcpClient(
            '127.0.0.1', self.port, bind_controller_id='hci0'
        )
    self.assertEqual(len(self.socks), 1)
    self.assertEqual(self.socks[0].fileno(), -1)


class ServerStartRollbackTest(unittest.TestCase):
  """VirtualBluetoothServer.start() closes bound listeners on failure."""

  def test_second_bind_failure_closes_first_listener(self):
    server = VirtualBluetoothServer(host='127.0.0.1')
    self.addCleanup(server.stop)
    bound = []
    real_bind = server._bind_listener

    def _bind(port):
      if len(bound) == 1:
        raise OSError('injected bind failure')
      sock = real_bind(port)
      bound.append(sock)
      return sock

    with mock.patch.object(server, '_bind_listener', side_effect=_bind):
      with self.assertRaises(OSError):
        server.start()
    self.assertEqual(len(bound), 1)
    self.assertEqual(bound[0].fileno(), -1)
    self.assertFalse(server._running)
    self.assertIsNone(server._control_sock)
    self.assertEqual(
        (server.control_port, server.hci_port, server.phy_port), (0, 0, 0)
    )
    # A retry binds fresh listeners instead of reporting stale ports.
    ports = server.start()
    self.assertTrue(all(p > 0 for p in ports))
    with socket.create_connection(('127.0.0.1', ports[0]), timeout=2.0):
      pass

  def test_accept_thread_failure_closes_all_listeners(self):
    server = VirtualBluetoothServer(host='127.0.0.1')
    self.addCleanup(server.stop)
    bound = []
    real_bind = server._bind_listener

    def _bind(port):
      sock = real_bind(port)
      bound.append(sock)
      return sock

    with mock.patch.object(
        server, '_bind_listener', side_effect=_bind
    ), mock.patch.object(
        server_mod, 'threading', _threading_with_failing_thread()
    ):
      with self.assertRaises(RuntimeError):
        server.start()
    self.assertEqual(len(bound), 3)
    self.assertTrue(all(s.fileno() == -1 for s in bound))
    self.assertFalse(server._running)


class ServerCreateControllerRollbackTest(_ServerTestBase):
  """create_controller() leaves no listener, entry or PHY endpoint behind."""

  def _create_with_failing_thread(self, **kwargs):
    bound = []
    real_bind = self.server._bind_listener

    def _bind(port):
      sock = real_bind(port)
      bound.append(sock)
      return sock

    with mock.patch.object(
        self.server, '_bind_listener', side_effect=_bind
    ), mock.patch.object(
        server_mod, 'threading', _threading_with_failing_thread()
    ):
      with self.assertRaises(RuntimeError):
        self.server.create_controller(dedicated_port=True, **kwargs)
    return bound

  def test_dedicated_listener_released(self):
    bound = self._create_with_failing_thread(
        controller_id='hciX', bd_addr='AA:BB:CC:DD:EE:01'
    )
    self.assertEqual(len(bound), 1)
    self.assertEqual(bound[0].fileno(), -1)
    self.assertNotIn('hciX', self.server._dedicated_listeners)
    self.assertIsNone(self.server.get_controller('hciX'))
    self.assertNotIn(
        'AA:BB:CC:DD:EE:01', self.server.phy_hub._local_listeners
    )
    # The ID is reusable afterwards.
    ctrl = self.server.create_controller(
        controller_id='hciX', dedicated_port=True
    )
    self.assertGreater(ctrl.dedicated_hci_port, 0)

  def test_live_controller_with_same_address_keeps_phy_endpoint(self):
    live = self.server.create_controller(
        controller_id='live', bd_addr='AA:BB:CC:DD:EE:02'
    )
    self._create_with_failing_thread(
        controller_id='dup', bd_addr='AA:BB:CC:DD:EE:02'
    )
    self.assertIs(self.server.get_controller('live'), live)
    self.assertEqual(
        self.server.phy_hub._local_listeners['AA:BB:CC:DD:EE:02'],
        live.on_phy_frame,
    )


class ConnectRemotePhyRollbackTest(_ServerTestBase):
  """connect_remote_phy() closes its socket if the reader cannot start."""

  def test_thread_start_failure_closes_socket(self):
    remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    self.addCleanup(remote.close)
    remote.bind(('127.0.0.1', 0))
    remote.listen(1)
    socks = []
    real_create = socket.create_connection

    def _create(*args, **kwargs):
      sock = real_create(*args, **kwargs)
      socks.append(sock)
      return sock

    with mock.patch.object(
        server_mod.socket, 'create_connection', side_effect=_create
    ), mock.patch.object(
        server_mod, 'threading', _threading_with_failing_thread()
    ):
      with self.assertRaises(RuntimeError):
        self.server.connect_remote_phy('127.0.0.1', remote.getsockname()[1])
    self.assertEqual(len(socks), 1)
    self.assertEqual(socks[0].fileno(), -1)
    self.assertEqual(self.server._remote_phy_socks, [])


class _FakeClock:
  """time module stand-in whose clock jumps 1 s per time() call."""

  def __init__(self):
    self._now = 1000.0

  def time(self):
    self._now += 1.0
    return self._now

  def sleep(self, _):
    pass


class BluezDbusStartRollbackTest(unittest.TestCase):
  """BluezDbusVirtualService never orphans its dbus-daemon child."""

  def setUp(self):
    super().setUp()
    self.dbus_dir = tempfile.mkdtemp(prefix='cirque_bt_dbus_rb_')
    self.addCleanup(lambda: shutil.rmtree(self.dbus_dir, True))
    self.svc = bluez_dbus_daemon.BluezDbusVirtualService(
        types.SimpleNamespace(dbus_dir=self.dbus_dir)
    )
    self.popen = self.enterContext(
        mock.patch.object(bluez_dbus_daemon.subprocess, 'Popen')
    )
    self.enterContext(
        mock.patch.object(
            bluez_dbus_daemon.shutil, 'which', return_value='/bin/dbus-daemon'
        )
    )

  def test_socket_timeout_terminates_and_reaps_daemon(self):
    proc = self.popen.return_value
    with mock.patch.object(bluez_dbus_daemon, 'time', _FakeClock()):
      self.assertFalse(self.svc._ensure_dedicated_dbus_daemon())
    proc.terminate.assert_called_once_with()
    proc.wait.assert_called()
    self.assertIsNone(self.svc._dbus_proc)

  def test_retry_reaps_daemon_of_previous_attempt(self):
    old_proc = mock.MagicMock(name='old_dbus_proc')
    self.svc._dbus_proc = old_proc
    with mock.patch.object(bluez_dbus_daemon, 'time', _FakeClock()):
      self.svc._ensure_dedicated_dbus_daemon()
    old_proc.terminate.assert_called_once_with()
    old_proc.wait.assert_called()

  def _fake_gi(self, register_error):
    gio = mock.MagicMock(name='Gio')
    gio.DBusNodeInfo.new_for_xml.side_effect = register_error
    repo = types.ModuleType('gi.repository')
    repo.Gio = gio
    repo.GLib = mock.MagicMock(name='GLib')
    gi = types.ModuleType('gi')
    gi.repository = repo
    return mock.patch.dict(sys.modules, {'gi': gi, 'gi.repository': repo})

  def _start_with_dedicated_daemon(self):
    proc = mock.MagicMock(name='dbus_proc')

    def _ensure():
      self.svc._dbus_proc = proc
      return True

    self.enterContext(
        mock.patch.object(
            self.svc, '_ensure_dedicated_dbus_daemon', side_effect=_ensure
        )
    )
    return proc

  def test_registration_error_resets_state_and_allows_retry(self):
    proc = self._start_with_dedicated_daemon()
    with self._fake_gi(RuntimeError('injected register failure')):
      self.assertFalse(self.svc.start())
    self.assertFalse(self.svc._running)
    self.assertIsNone(self.svc._conn)
    self.assertNotIn('default', self.svc._conns)
    self.assertIsNone(self.svc._loop)
    # The bus itself came up and stays available; stop() reaps it.
    proc.terminate.assert_not_called()
    self.svc.stop()
    proc.terminate.assert_called_once_with()

  def test_base_exception_releases_daemon(self):
    proc = self._start_with_dedicated_daemon()
    with self._fake_gi(_Abort()):
      with self.assertRaises(_Abort):
        self.svc.start()
    self.assertFalse(self.svc._running)
    self.assertIsNone(self.svc._conn)
    self.assertIsNone(self.svc._dbus_proc)
    proc.terminate.assert_called_once_with()
    proc.wait.assert_called()


if __name__ == '__main__':
  unittest.main()
