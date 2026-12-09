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
"""Failure-injection tests for capability startup rollback (no Docker)."""

from types import SimpleNamespace
import unittest
from unittest import mock

from cirque.capabilities import bluetoothcapability
from cirque.capabilities import wificapability
from cirque.capabilities.bluetoothcapability import BlueToothCapability
from cirque.capabilities.lanaccesscapability import LanAccessCapability
from cirque.capabilities.wificapability import WiFiCapability

_SHARED_ATTRS = (
    '_SHARED_VIRTUAL_SERVER',
    '_SHARED_DOCKER_MANAGER',
    '_SHARED_WPA_DBUS',
    '_SHARED_BLUEZ_DBUS',
)


class _SharedStateTestCase(unittest.TestCase):
  """Snapshots and restores the capability singletons and global lists."""

  def setUp(self):
    super().setUp()
    for cls, lst in (
        (WiFiCapability, WiFiCapability.WIFI_STATIONS_LIST),
        (BlueToothCapability, BlueToothCapability.BLE_ADAPTS_LIST),
    ):
      saved = {a: getattr(cls, a) for a in _SHARED_ATTRS if hasattr(cls, a)}
      saved_list = list(lst)
      self.addCleanup(self._restore, cls, saved, lst, saved_list)
      for attr in saved:
        setattr(cls, attr, None)
      lst.clear()

  @staticmethod
  def _restore(cls, saved, lst, saved_list):
    for attr, value in saved.items():
      setattr(cls, attr, value)
    lst[:] = saved_list


class TestWiFiServerStartRollback(_SharedStateTestCase):

  def _patch(self, name):
    patcher = mock.patch.object(wificapability, name)
    self.addCleanup(patcher.stop)
    return patcher.start()

  def test_failed_start_stops_services_and_clears_singleton(self):
    server_cls = self._patch('VirtualWiFiServer')
    mgr_cls = self._patch('DockerVirtualWiFiManager')
    wpa_cls = self._patch('WpaSupplicantDbusService')
    wpa_cls.return_value.start.side_effect = RuntimeError('dbus boom')
    with self.assertRaisesRegex(RuntimeError, 'dbus boom'):
      WiFiCapability.get_or_start_virtual_server()
    wpa_cls.return_value.stop.assert_called_once()
    mgr_cls.return_value.stop_all.assert_called_once()
    server_cls.return_value.stop.assert_called_once()
    for attr in ('_SHARED_VIRTUAL_SERVER', '_SHARED_DOCKER_MANAGER',
                 '_SHARED_WPA_DBUS'):
      self.assertIsNone(getattr(WiFiCapability, attr), attr)

    # The next call starts a fresh server instead of a poisoned singleton.
    wpa_cls.return_value.start.side_effect = None
    self.assertIs(
        WiFiCapability.get_or_start_virtual_server(), server_cls.return_value
    )
    self.assertEqual(server_cls.call_count, 2)

  def test_failed_server_start_stops_server(self):
    server_cls = self._patch('VirtualWiFiServer')
    mgr_cls = self._patch('DockerVirtualWiFiManager')
    server_cls.return_value.start.side_effect = OSError('bind boom')
    with self.assertRaises(OSError):
      WiFiCapability.get_or_start_virtual_server()
    server_cls.return_value.stop.assert_called_once()
    mgr_cls.assert_not_called()
    self.assertIsNone(WiFiCapability._SHARED_VIRTUAL_SERVER)


class TestWiFiStationRollback(_SharedStateTestCase):

  def test_register_failure_releases_slot_and_started_server(self):
    server = mock.MagicMock()
    mgr = mock.MagicMock()
    mgr.register_station.side_effect = RuntimeError('station boom')

    def fake_start(cls, **kwargs):
      cls._SHARED_VIRTUAL_SERVER = server
      cls._SHARED_DOCKER_MANAGER = mgr
      return server

    with mock.patch.object(
        WiFiCapability, 'get_or_start_virtual_server',
        classmethod(fake_start),
    ):
      with self.assertRaisesRegex(RuntimeError, 'station boom'):
        WiFiCapability(use_virtual_wifi_tcp=True)
    self.assertEqual(WiFiCapability.WIFI_STATIONS_LIST, [])
    mgr.unregister_station.assert_called_once_with('wifi0')
    # This call started the shared server and no station is left: stop it.
    mgr.stop_all.assert_called_once()
    server.stop.assert_called_once()
    self.assertIsNone(WiFiCapability._SHARED_VIRTUAL_SERVER)

  def test_register_failure_keeps_pre_existing_server_and_stations(self):
    server = mock.MagicMock()
    mgr = mock.MagicMock()
    mgr.register_station.side_effect = RuntimeError('station boom')
    WiFiCapability._SHARED_VIRTUAL_SERVER = server
    WiFiCapability._SHARED_DOCKER_MANAGER = mgr
    WiFiCapability.WIFI_STATIONS_LIST.append('wifi0')
    with self.assertRaises(RuntimeError):
      WiFiCapability(use_virtual_wifi_tcp=True)
    self.assertEqual(WiFiCapability.WIFI_STATIONS_LIST, ['wifi0'])
    mgr.unregister_station.assert_called_once_with('wifi1')
    server.stop.assert_not_called()
    self.assertIs(WiFiCapability._SHARED_VIRTUAL_SERVER, server)

  def test_legacy_disable_without_container_is_noop(self):
    cap = WiFiCapability.__new__(WiFiCapability)
    cap.logger = mock.MagicMock()
    cap.station_id = ''
    cap.use_virtual_wifi_tcp = False
    with mock.patch.object(cap, '_phy_namespace_restore') as restore:
      cap.disable_capability(None)
      cap.disable_capability(SimpleNamespace(container=None, name=None))
    restore.assert_not_called()
    cap.logger.exception.assert_not_called()


class TestBluetoothServerStartRollback(_SharedStateTestCase):

  def _patch(self, name):
    patcher = mock.patch.object(bluetoothcapability, name)
    self.addCleanup(patcher.stop)
    return patcher.start()

  def test_failed_start_stops_services_and_clears_singleton(self):
    server_cls = self._patch('VirtualBluetoothServer')
    mgr_cls = self._patch('DockerVirtualBtManager')
    dbus_cls = self._patch('BluezDbusVirtualService')
    dbus_cls.return_value.start.side_effect = RuntimeError('dbus boom')
    with self.assertRaisesRegex(RuntimeError, 'dbus boom'):
      BlueToothCapability.get_or_start_virtual_server()
    dbus_cls.return_value.stop.assert_called_once()
    mgr_cls.return_value.stop_all.assert_called_once()
    server_cls.return_value.stop.assert_called_once()
    for attr in ('_SHARED_VIRTUAL_SERVER', '_SHARED_DOCKER_MANAGER',
                 '_SHARED_BLUEZ_DBUS'):
      self.assertIsNone(getattr(BlueToothCapability, attr), attr)


class TestBluetoothControllerRollback(_SharedStateTestCase):

  def _install_shared(self):
    server = mock.MagicMock()
    server.get_controller.return_value = None
    server.create_controller.return_value = SimpleNamespace(
        state=SimpleNamespace(bd_addr='AA:BB:CC:DD:EE:01'),
        dedicated_hci_port=4242,
    )
    mgr = mock.MagicMock()
    BlueToothCapability._SHARED_VIRTUAL_SERVER = server
    BlueToothCapability._SHARED_DOCKER_MANAGER = mgr
    return server, mgr

  def test_register_failure_destroys_new_controller_and_slot(self):
    server, mgr = self._install_shared()
    BlueToothCapability.BLE_ADAPTS_LIST.append('hci0')
    mgr.register_controller.side_effect = RuntimeError('pty boom')
    with self.assertRaisesRegex(RuntimeError, 'pty boom'):
      BlueToothCapability(use_virtual_bt_tcp=True)
    mgr.unregister_controller.assert_called_once_with('hci1')
    server.destroy_controller.assert_called_once_with('hci1')
    self.assertEqual(BlueToothCapability.BLE_ADAPTS_LIST, ['hci0'])
    # The server was already running before this call: keep it.
    server.stop.assert_not_called()
    self.assertIs(BlueToothCapability._SHARED_VIRTUAL_SERVER, server)

  def test_rollback_keeps_pre_existing_controller(self):
    server, mgr = self._install_shared()
    server.get_controller.return_value = object()
    mgr.register_controller.side_effect = RuntimeError('pty boom')
    with self.assertRaises(RuntimeError):
      BlueToothCapability(use_virtual_bt_tcp=True)
    server.destroy_controller.assert_not_called()
    mgr.unregister_controller.assert_not_called()
    self.assertEqual(BlueToothCapability.BLE_ADAPTS_LIST, [])

  def test_failure_stops_server_started_by_this_call(self):
    server, mgr = self._install_shared()
    BlueToothCapability._SHARED_VIRTUAL_SERVER = None
    BlueToothCapability._SHARED_DOCKER_MANAGER = None
    server.create_controller.side_effect = RuntimeError('ctrl boom')

    def fake_start(cls, **kwargs):
      cls._SHARED_VIRTUAL_SERVER = server
      cls._SHARED_DOCKER_MANAGER = mgr
      return server

    with mock.patch.object(
        BlueToothCapability, 'get_or_start_virtual_server',
        classmethod(fake_start),
    ):
      with self.assertRaisesRegex(RuntimeError, 'ctrl boom'):
        BlueToothCapability(use_virtual_bt_tcp=True)
    self.assertEqual(BlueToothCapability.BLE_ADAPTS_LIST, [])
    server.stop.assert_called_once()
    mgr.stop_all.assert_called_once()
    self.assertIsNone(BlueToothCapability._SHARED_VIRTUAL_SERVER)


class TestLanAccessDisable(unittest.TestCase):

  def test_disable_without_enable_touches_no_rules(self):
    lan = SimpleNamespace(subnet='172.18.0.0/16', logger=mock.MagicMock())
    cap = LanAccessCapability(lan)
    target = 'cirque.capabilities.lanaccesscapability.'
    with mock.patch(target + 'manipulate_iptable_src_dst_rule') as rule:
      cap.disable_capability(SimpleNamespace(container=None))
      rule.assert_not_called()
      node = SimpleNamespace(description={'ipv4_addr': '172.18.0.5'})
      cap.enable_capability(node)
      cap.disable_capability(None)
      cap.disable_capability(None)
    self.assertEqual(rule.call_count, 4)
    self.assertEqual(
        [c.kwargs.get('add', True) for c in rule.call_args_list],
        [True, True, False, False],
    )


if __name__ == '__main__':
  unittest.main()
