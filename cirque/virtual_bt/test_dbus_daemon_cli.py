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
"""Hermetic CLI and D-Bus address parsing tests for BlueZ D-Bus daemon."""

import unittest

from cirque.virtual_bt import bluez_dbus_daemon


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


if __name__ == '__main__':
  unittest.main()
