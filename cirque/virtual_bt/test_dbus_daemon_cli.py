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
"""Hermetic CLI, socket safety, and lifecycle tests for BlueZ D-Bus daemon."""

import io
import json
import os
import shutil
import signal
import socket
import stat
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

from cirque.virtual_bt import bluez_dbus_daemon
from cirque.virtual_bt.docker_hci_bridge import (
    DockerVirtualBtManager,
    VirtualPtyHciBridge,
    validate_controller_id,
)


class TestBluezDbusDaemonCli(unittest.TestCase):
  """Tests CLI argument parsing and D-Bus socket path helpers."""

  def test_bluez_parse_args_defaults_and_overrides(self) -> None:
    defaults = bluez_dbus_daemon.parse_args([])
    self.assertEqual(defaults.dbus_address, '')
    self.assertEqual(defaults.controller_id, 'hci0')
    self.assertEqual(defaults.bd_addr, '02:00:00:00:01:01')
    self.assertEqual(defaults.bt_host, '127.0.0.1')
    self.assertEqual(defaults.bt_control_port, 0)
    self.assertEqual(defaults.bt_hci_port, 0)
    self.assertEqual(defaults.bt_phy_port, 0)
    self.assertEqual(defaults.runtime_dir, '')
    self.assertEqual(defaults.log_level, 'INFO')

    custom = bluez_dbus_daemon.parse_args([
        '--dbus-address=unix:path=/run/dbus/system_bus_socket',
        '--controller-id=hci1',
        '--bd-addr=AA:BB:CC:11:22:33',
        '--bt-host=172.17.0.1',
        '--bt-control-port=7301',
        '--bt-hci-port=7302',
        '--bt-phy-port=7303',
        '--runtime-dir=/tmp/test-bluez-rt',
        '--log-level=DEBUG',
    ])
    self.assertEqual(
        custom.dbus_address, 'unix:path=/run/dbus/system_bus_socket'
    )
    self.assertEqual(custom.controller_id, 'hci1')
    self.assertEqual(custom.bd_addr, 'AA:BB:CC:11:22:33')
    self.assertEqual(custom.bt_host, '172.17.0.1')
    self.assertEqual(custom.bt_control_port, 7301)
    self.assertEqual(custom.bt_hci_port, 7302)
    self.assertEqual(custom.bt_phy_port, 7303)
    self.assertEqual(custom.runtime_dir, '/tmp/test-bluez-rt')
    self.assertEqual(custom.log_level, 'DEBUG')

  def test_extract_unix_socket_path(self) -> None:
    self.assertEqual(
        bluez_dbus_daemon._extract_unix_socket_path(
            'unix:path=/var/run/dbus/system_bus_socket,guid=123'
        ),
        '/var/run/dbus/system_bus_socket',
    )
    self.assertIsNone(
        bluez_dbus_daemon._extract_unix_socket_path(
            'tcp:host=127.0.0.1,port=5555'
        )
    )
    self.assertIsNone(bluez_dbus_daemon._extract_unix_socket_path('unix:path='))
    self.assertIsNone(bluez_dbus_daemon._extract_unix_socket_path(''))

  def test_wait_for_socket_file_rejects_symlink_and_regular_file(self) -> None:
    td = tempfile.mkdtemp(prefix='cirque_sock_sec_')
    self.addCleanup(shutil.rmtree, td, ignore_errors=True)
    secret_file = os.path.join(td, 'private_0600.txt')
    with open(secret_file, 'w', encoding='utf-8') as f:
      f.write('secret')
    os.chmod(secret_file, 0o600)
    symlink_path = os.path.join(td, 'symlink_dbus_sock')
    os.symlink(secret_file, symlink_path)

    svc = bluez_dbus_daemon.BluezDbusVirtualService(
        types.SimpleNamespace(
            dbus_dir=td, adapter_bridges={}, _lock=threading.RLock()
        )
    )
    self.assertFalse(
        svc._wait_for_socket_file(
            symlink_path, chmod_socket=False, timeout_s=0.2
        )
    )
    self.assertFalse(
        svc._wait_for_socket_file(
            symlink_path, chmod_socket=True, timeout_s=0.2
        )
    )
    self.assertFalse(
        svc._wait_for_socket_file(
            secret_file, chmod_socket=True, timeout_s=0.2
        )
    )
    self.assertFalse(svc.start(dbus_address=f'unix:path={symlink_path}'))
    self.assertEqual(stat.S_IMODE(os.stat(secret_file).st_mode), 0o600)

  def test_wait_for_socket_file_chmod_policy_on_real_unix_socket(self) -> None:
    td = tempfile.mkdtemp(prefix='cirque_sock_real_')
    self.addCleanup(shutil.rmtree, td, ignore_errors=True)
    sock_path = os.path.join(td, 'bus.sock')
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    self.addCleanup(srv.close)
    srv.bind(sock_path)
    os.chmod(sock_path, 0o600)

    svc = bluez_dbus_daemon.BluezDbusVirtualService(
        types.SimpleNamespace(
            dbus_dir=td, adapter_bridges={}, _lock=threading.RLock()
        )
    )
    self.assertTrue(
        svc._wait_for_socket_file(sock_path, chmod_socket=False, timeout_s=0.2)
    )
    self.assertEqual(stat.S_IMODE(os.lstat(sock_path).st_mode), 0o600)

    # External attach_bus_address must preserve 0o600; attach_container_bus
    # may chmod the container-owned socket to 0o666.
    svc._running = True
    fake_gi = types.ModuleType('gi')
    fake_repo = types.ModuleType('gi.repository')
    fake_gio = types.ModuleType('gi.repository.Gio')
    fake_gio.DBusConnectionFlags = types.SimpleNamespace(
        AUTHENTICATION_CLIENT=1, MESSAGE_BUS_CONNECTION=2
    )
    fake_gio.DBusConnection = types.SimpleNamespace(
        new_for_address_sync=lambda *_a: (_ for _ in ()).throw(
            RuntimeError('stop after socket wait')
        )
    )
    fake_repo.Gio = fake_gio
    fake_gi.repository = fake_repo
    with mock.patch.dict(
        sys.modules,
        {
            'gi': fake_gi,
            'gi.repository': fake_repo,
            'gi.repository.Gio': fake_gio,
        },
    ):
      self.assertFalse(
          svc.attach_bus_address('hci0', f'unix:path={sock_path}')
      )
      self.assertEqual(stat.S_IMODE(os.lstat(sock_path).st_mode), 0o600)
      self.assertFalse(svc.attach_container_bus('hci0', sock_path))
      self.assertEqual(stat.S_IMODE(os.lstat(sock_path).st_mode), 0o666)

  def test_controller_id_validation_rejects_traversal(self) -> None:
    for bad_id in (
        '',
        '../victim',
        'hci/0',
        '-bad',
        'hci-0',
        'bt-adapter-1',
        'hci.0',
        'a' * 65,
    ):
      with self.assertRaises(ValueError):
        validate_controller_id(bad_id)
      with mock.patch('sys.stderr', new_callable=io.StringIO):
        with self.assertRaises(SystemExit) as cm:
          bluez_dbus_daemon.parse_args([f'--controller-id={bad_id}'])
        self.assertNotEqual(cm.exception.code, 0)
    self.assertEqual(validate_controller_id('hci_0'), 'hci_0')

    td = tempfile.mkdtemp(prefix='cirque_cid_trav_')
    self.addCleanup(shutil.rmtree, td, ignore_errors=True)
    rt = os.path.join(td, 'runtime')
    os.makedirs(rt)
    victim = os.path.join(td, 'victim_outside_runtime.txt')
    with open(victim, 'w', encoding='utf-8') as f:
      f.write('important')

    with self.assertRaises(ValueError):
      VirtualPtyHciBridge(
          '../victim_outside_runtime.txt', '127.0.0.1', 1, runtime_dir=rt
      )
    mgr = DockerVirtualBtManager('127.0.0.1', 1, 0, runtime_dir=rt)
    self.addCleanup(mgr.stop_all)
    with self.assertRaises(ValueError):
      mgr.register_controller(
          '../victim_outside_runtime.txt', '02:00:00:00:01:01', 1
      )
    self.assertTrue(os.path.lexists(victim))

  def test_wait_for_bus_name_owner_found_error_and_timeout(self) -> None:
    self.assertFalse(
        bluez_dbus_daemon._wait_for_bus_name_owner(None, 'org.bluez', 0.05)
    )

    class _FakeVariant:

      def __init__(self, sig, val):
        self.sig = sig
        self.val = val

      def unpack(self):
        return self.val

    gi_mod = types.ModuleType('gi')
    repo_mod = types.ModuleType('gi.repository')
    glib_mod = types.ModuleType('gi.repository.GLib')
    glib_mod.Variant = _FakeVariant
    glib_mod.VariantType = lambda s: s
    repo_mod.GLib = glib_mod
    gi_mod.repository = repo_mod
    fake_mods = {
        'gi': gi_mod,
        'gi.repository': repo_mod,
        'gi.repository.GLib': glib_mod,
    }

    with mock.patch.dict(sys.modules, fake_mods):
      # Transient D-Bus error, then False, then True -> returns True.
      attempts = [0]

      class _EventualOwnerConn:

        def call_sync(self, *_args):
          attempts[0] += 1
          if attempts[0] == 1:
            raise RuntimeError('transient bus error')
          return _FakeVariant('(b)', (attempts[0] >= 3,))

      self.assertTrue(
          bluez_dbus_daemon._wait_for_bus_name_owner(
              _EventualOwnerConn(), 'org.bluez', timeout_s=1.0
          )
      )
      self.assertEqual(attempts[0], 3)

      # Always False / error -> times out cleanly and returns False.
      class _NeverOwnerConn:

        def call_sync(self, *_args):
          return _FakeVariant('(b)', (False,))

      self.assertFalse(
          bluez_dbus_daemon._wait_for_bus_name_owner(
              _NeverOwnerConn(), 'org.bluez', timeout_s=0.06
          )
      )

  def test_main_local_server_lifecycle_and_cleanup(self) -> None:
    created_rt = tempfile.mkdtemp(prefix='cirque_cli_main_')
    self.addCleanup(shutil.rmtree, created_rt, ignore_errors=True)
    events = []

    class _FakeServer:

      def __init__(self, **_kwargs):
        pass

      def start(self):
        return (7101, 7102, 7103)

      def create_controller(self, controller_id, bd_addr, dedicated_port=True):
        events.append(('create', controller_id, bd_addr, dedicated_port))
        return types.SimpleNamespace(dedicated_hci_port=7199)

      def stop(self):
        events.append(('server_stop',))

    class _FakeManager:

      def __init__(self, **_kwargs):
        pass

      def register_controller(self, controller_id, bd_addr, hci_port):
        events.append(('register', controller_id, bd_addr, hci_port))

      def stop_all(self):
        events.append(('manager_stop',))

    class _FakeService:

      def __init__(self, _mgr):
        self._conn = object()

      def start(self, dbus_address=None):
        events.append(('service_start', dbus_address))
        return True

      def export_adapter(self, controller_id):
        events.append(('export', controller_id))

      def stop(self):
        events.append(('service_stop',))

    class _ImmediateStopEvent:

      def is_set(self):
        return True

      def set(self):
        pass

      def wait(self, _timeout=None):
        return True

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM)
    stdout_buf = io.StringIO()
    with mock.patch.object(
        bluez_dbus_daemon, 'VirtualBluetoothServer', _FakeServer
    ), mock.patch.object(
        bluez_dbus_daemon, 'DockerVirtualBtManager', _FakeManager
    ), mock.patch.object(
        bluez_dbus_daemon, 'BluezDbusVirtualService', _FakeService
    ), mock.patch.object(
        bluez_dbus_daemon, '_wait_for_bus_name_owner', return_value=True
    ), mock.patch.object(
        bluez_dbus_daemon.threading, 'Event', return_value=_ImmediateStopEvent()
    ), mock.patch('sys.stdout', stdout_buf):
      rc = bluez_dbus_daemon.main([
          '--dbus-address=unix:path=/run/dbus/test_sock',
          '--controller-id=hci2',
          '--bd-addr=02:00:00:00:02:02',
          f'--runtime-dir={created_rt}',
      ])
    self.assertEqual(rc, 0)
    self.assertIs(signal.getsignal(signal.SIGINT), prev_int)
    self.assertIs(signal.getsignal(signal.SIGTERM), prev_term)
    self.assertEqual(
        events,
        [
            ('create', 'hci2', '02:00:00:00:02:02', True),
            ('register', 'hci2', '02:00:00:00:02:02', 7199),
            ('service_start', 'unix:path=/run/dbus/test_sock'),
            ('export', 'hci2'),
            ('service_stop',),
            ('manager_stop',),
            ('server_stop',),
        ],
    )
    payload = json.loads(stdout_buf.getvalue().strip())
    self.assertEqual(payload['status'], 'running')
    self.assertTrue(payload['owned'])
    self.assertEqual(payload['controller_id'], 'hci2')
    self.assertEqual(payload['bt_hci_port'], 7199)

  def test_main_returns_1_on_service_start_failure_and_remote_port(
      self,
  ) -> None:
    events = []

    class _FakeControlClient:

      def __init__(self, _host, _port):
        pass

      def create_controller(self, controller_id, bd_addr, dedicated_port=True):
        events.append(('rpc_create', controller_id, bd_addr, dedicated_port))
        return {'status': 'ok', 'hci_port': 7777}

    class _FakeManager:

      def __init__(self, **_kwargs):
        pass

      def register_controller(self, controller_id, bd_addr, hci_port):
        events.append(('register', controller_id, bd_addr, hci_port))

      def stop_all(self):
        events.append(('manager_stop',))

    class _FailingService:

      def __init__(self, _mgr):
        self._conn = None

      def start(self, dbus_address=None):
        events.append(('service_start', dbus_address))
        return False

      def stop(self):
        events.append(('service_stop',))

    with mock.patch.object(
        bluez_dbus_daemon, 'VirtualBtControlClient', _FakeControlClient
    ), mock.patch.object(
        bluez_dbus_daemon, 'DockerVirtualBtManager', _FakeManager
    ), mock.patch.object(
        bluez_dbus_daemon, 'BluezDbusVirtualService', _FailingService
    ):
      rc = bluez_dbus_daemon.main([
          '--dbus-address=unix:path=/run/dbus/missing_sock',
          '--bt-control-port=7301',
          '--controller-id=hci3',
      ])
    self.assertEqual(rc, 1)
    self.assertEqual(
        events,
        [
            ('rpc_create', 'hci3', '02:00:00:00:01:01', True),
            ('register', 'hci3', '02:00:00:00:01:01', 7777),
            ('service_start', 'unix:path=/run/dbus/missing_sock'),
            ('service_stop',),
            ('manager_stop',),
        ],
    )


if __name__ == '__main__':
  unittest.main()
