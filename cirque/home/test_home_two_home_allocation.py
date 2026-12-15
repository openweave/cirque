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
"""Unit tests verifying two-home allocation and active server guards."""

import unittest
from unittest.mock import patch

from cirque.capabilities.bluetoothcapability import BlueToothCapability
from cirque.capabilities.wificapability import WiFiCapability
from cirque.common import container_runtime
from cirque.common.isolated_runtime_dirs import isolate_virtual_runtime_dirs
from cirque.home.home import CirqueHome


def setUpModule():
  unittest.addModuleCleanup(isolate_virtual_runtime_dirs())


class TestTwoHomeAllocation(unittest.TestCase):
  """Verifies BLE_ADAPTS_LIST and WIFI_STATIONS_LIST persist across active homes."""

  def setUp(self):
    super().setUp()
    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)
    BlueToothCapability.stop_virtual_server()
    WiFiCapability.stop_virtual_server()
    getattr(CirqueHome, '_ACTIVE_HOMES', set()).clear()
    BlueToothCapability.BLE_ADAPTS_LIST.clear()
    WiFiCapability.WIFI_STATIONS_LIST.clear()

  def tearDown(self):
    for home in list(getattr(CirqueHome, '_ACTIVE_HOMES', set())):
      home.destroy_home()
    BlueToothCapability.stop_virtual_server()
    WiFiCapability.stop_virtual_server()
    getattr(CirqueHome, '_ACTIVE_HOMES', set()).clear()
    BlueToothCapability.BLE_ADAPTS_LIST.clear()
    WiFiCapability.WIFI_STATIONS_LIST.clear()
    super().tearDown()

  @patch('docker.from_env')
  def test_two_home_allocation_preserves_lists(self, mock_docker):
    """Verifies real BlueToothCapability/WiFiCapability allocation across 2 homes."""
    del mock_docker
    home1 = CirqueHome(home_id='home1')
    home1.create_home([])

    # Exercise real capability allocation in home1.
    bt1 = home1._make_capability('Bluetooth', {'use_virtual_bt_tcp': True})
    wifi1 = home1._make_capability('WiFi', {'use_virtual_wifi_tcp': True})
    self.assertEqual(bt1.ble_adapt, 'hci0')
    self.assertEqual(wifi1.station_id, 'wifi0')
    self.assertEqual(BlueToothCapability.BLE_ADAPTS_LIST, ['hci0'])
    self.assertEqual(WiFiCapability.WIFI_STATIONS_LIST, ['wifi0'])

    # Create home2 while home1 is still active; allocations must NOT be wiped.
    home2 = CirqueHome(home_id='home2')
    home2.create_home([])
    self.assertIn('hci0', BlueToothCapability.BLE_ADAPTS_LIST)
    self.assertIn('wifi0', WiFiCapability.WIFI_STATIONS_LIST)

    # Exercise real capability allocation in home2 -> must receive hci1 & wifi1.
    bt2 = home2._make_capability('Bluetooth', {'use_virtual_bt_tcp': True})
    wifi2 = home2._make_capability('WiFi', {'use_virtual_wifi_tcp': True})
    self.assertEqual(bt2.ble_adapt, 'hci1')
    self.assertEqual(wifi2.station_id, 'wifi1')
    self.assertEqual(BlueToothCapability.BLE_ADAPTS_LIST, ['hci0', 'hci1'])
    self.assertEqual(WiFiCapability.WIFI_STATIONS_LIST, ['wifi0', 'wifi1'])

    # Destroy both homes and stop shared virtual servers.
    home1.destroy_home()
    home2.destroy_home()
    BlueToothCapability.stop_virtual_server()
    WiFiCapability.stop_virtual_server()

    # Creating home3 after all active homes and servers stopped clears lists.
    home3 = CirqueHome(home_id='home3')
    home3.create_home([])
    self.assertEqual(len(BlueToothCapability.BLE_ADAPTS_LIST), 0)
    self.assertEqual(len(WiFiCapability.WIFI_STATIONS_LIST), 0)
    home3.destroy_home()

  @patch('docker.from_env')
  def test_active_virtual_server_prevents_clearing(self, mock_docker):
    """Verifies active virtual BT/Wi-Fi servers prevent create_home from clearing."""
    del mock_docker
    bt_cap = BlueToothCapability(use_virtual_bt_tcp=True)
    wifi_cap = WiFiCapability(use_virtual_wifi_tcp=True)
    self.assertEqual(bt_cap.ble_adapt, 'hci0')
    self.assertEqual(wifi_cap.station_id, 'wifi0')

    home = CirqueHome(home_id='home_with_server')
    home.create_home([])

    self.assertIn('hci0', BlueToothCapability.BLE_ADAPTS_LIST)
    self.assertIn('wifi0', WiFiCapability.WIFI_STATIONS_LIST)
    home.destroy_home()


if __name__ == '__main__':
  unittest.main()
