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
"""Tests device creation ordering and core contracts in CirqueHome."""

import atexit
import os
from types import SimpleNamespace
import unittest
from unittest import mock

from cirque.common import container_runtime
from cirque.connectivity.homelan import HomeLan
from cirque.home.home import CirqueHome


class TestHomeApOrdering(unittest.TestCase):
  """Verifies device ordering, network normalization, capabilities, and teardown."""

  def setUp(self):
    super().setUp()
    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)
    self._homes = []

  def tearDown(self):
    for home in reversed(self._homes):
      home.destroy_home()
      CirqueHome._ACTIVE_HOMES.discard(home)
    self._homes.clear()
    super().tearDown()

  def _make_home(self, home_id='test_home', mock_docker=None):
    client = mock_docker or mock.MagicMock()
    with mock.patch('docker.from_env', return_value=client):
      home = CirqueHome(home_id=home_id)
    self._homes.append(home)
    return home

  def test_wifi_ap_created_first_stable_order_preserved(self):
    home = self._make_home(home_id='test_home_order')

    added_devices = []

    def fake_add_device(device_config):
      # Record device type and name in creation order.
      added_devices.append(device_config.get('name', device_config.get('type')))
      return f'mock_id_{len(added_devices)}'

    home.add_device = fake_add_device

    # Configuration where station devices are specified before the wifi_ap.
    home_config = {
        'mobile_device': {
            'name': 'mobile_device',
            'type': 'MobileDevice',
            'wifi_auto_connect': True,
            'ssid': 'TestSSID',
            'psk': 'TestPSK',
        },
        'chip_end_device': {
            'name': 'chip_end_device',
            'type': 'CHIPEndDevice',
            'wifi_auto_connect': False,
        },
        'ap_device': {
            'name': 'ap_device',
            'type': 'wifi_ap',
            'ssid': 'TestSSID',
            'psk': 'TestPSK',
        },
        'extra_station': {
            'name': 'extra_station',
            'type': 'generic_node',
        },
    }

    home.create_home(home_config)

    # wifi_ap MUST be first, and relative order of non-AP nodes preserved.
    self.assertEqual(
        added_devices,
        ['ap_device', 'mobile_device', 'chip_end_device', 'extra_station'],
    )

  def test_homelan_ipv6_inspects_and_cleans_up_on_close(self):
    mock_client = mock.MagicMock()
    mock_client.api.base_url = 'http+docker://localhost'
    mock_client.version.return_value = {'Components': [{'Name': 'Engine'}]}
    mock_client.info.return_value = {'SecurityOptions': []}
    mock_net = mock.MagicMock()
    mock_net.attrs = {
        'IPAM': {
            'Config': [
                {'Subnet': '172.18.0.0/16', 'Gateway': '172.18.0.1'},
                {'Subnet': '2001:470:9a1a::/48', 'Gateway': '2001:470:9a1a::1'},
            ]
        }
    }
    mock_client.networks.create.return_value = mock_net
    commands = []

    def fake_host_run(logger, cmd):
      del logger
      commands.append(cmd)
      return SimpleNamespace(returncode=0, stdout=b'', stderr=b'')

    with mock.patch(
        'cirque.connectivity.homelan.host_run', side_effect=fake_host_run
    ):
      lan = HomeLan(
          'TestHome_ipv6', internal=False, ipv6=True, docker_client=mock_client
      )
      self.assertEqual(lan.subnet, '2001:470:9a1a::/48')
      self.assertEqual(lan.gateway, '2001:470:9a1a::1')

      lan.close()
      self.assertIsNone(lan.subnet)
      mock_net.remove.assert_called_once()
      self.assertIn(
          [
              'ip6tables', '-t', 'nat', '-D', 'POSTROUTING',
              '-s', '2001:470:9a1a::/48', '!', '-o', 'docker0',
              '-j', 'MASQUERADE',
          ],
          commands,
      )
      self.assertNotIn('ip6tables -t nat -F', commands)
      self.assertFalse(
          any(isinstance(c, list) and '-F' in c for c in commands)
      )

      # Second close() (e.g. from __del__) is a no-op.
      lan.close()
      mock_net.remove.assert_called_once()

  def test_docker_network_case_insensitive_with_lan_access(self):
    """Verifies internal/Internal/ipv6/ipvlan normalize consistently."""
    for net_value in ('internal', 'Internal', 'INTERNAL'):
      with self.subTest(docker_network=net_value):
        home = self._make_home(home_id=f'home_{net_value}')
        fake_lan = SimpleNamespace(
            name=f'{home.home_id}_internal',
            subnet='172.30.0.0/16',
            logger=home.logger,
            close=mock.MagicMock(),
        )
        with (
            mock.patch('cirque.home.home.HomeLan', return_value=fake_lan) as m_lan,
            mock.patch('cirque.home.home.LanAccessCapability') as m_lac,
        ):
          caps = []
          cfg = {'docker_network': net_value, 'capability': ['LanAccess']}
          home._append_docker_network_capability(cfg, caps)
          home._make_lan_access_capability('LanAccess', cfg)

        m_lan.assert_called_once_with(
            f'{home.home_id}_internal',
            internal=True,
            docker_client=home.docker_client,
        )
        self.assertIs(home.internal_lan, fake_lan)
        self.assertIsNone(home.external_lan)
        # LanAccessCapability MUST receive the non-None internal HomeLan.
        m_lac.assert_called_once_with(fake_lan)

  def test_thread_capability_passes_allocated_unique_petition_id(self):
    """Verifies allocated ThreadSimPipe petition_id is passed, not raw 0."""
    home1 = self._make_home(home_id='thread_home_1')
    home2 = self._make_home(home_id='thread_home_2')

    with (
        mock.patch(
            'cirque.home.home.ThreadSimPipe.get_next_petition',
            side_effect=[101, 102, 103],
        ),
        mock.patch('cirque.home.home.ThreadCapability') as mock_tc,
    ):
      home1._make_thread_capability('Thread', {})
      home1._make_thread_capability('Thread', {'daemons': ('otbr-agent',)})
      home2._make_thread_capability(
          'Thread', {'thread_daemon': ['wpantund'], 'rcp_mode': True}
      )
      home1._make_thread_capability('Thread', {'thread_petition': 5})
      # Backward-compat alias still returns sequential integer node_id.
      self.assertEqual(home1._CirqueHome__next_thread_node_id(0), 3)

    self.assertEqual(
        mock_tc.call_args_list,
        [
            mock.call(1, 101, daemons=['wpantund'], rcp=False),
            mock.call(2, 101, daemons=['otbr-agent'], rcp=False),
            mock.call(1, 102, daemons=['wpantund'], rcp=True),
            mock.call(1, 103, daemons=['wpantund'], rcp=False),
        ],
    )

  def test_grpc_aligned_bluetooth_and_wifi_config_keys(self):
    """Verifies home.py accepts both native and gRPC config key names."""
    home = self._make_home(home_id='home_keys')

    with mock.patch('cirque.home.home.BlueToothCapability') as mock_bt:
      mock_bt._SHARED_VIRTUAL_SERVER = None
      home._make_bluetooth_capability(
          'Bluetooth',
          {
              'num_btvirts': 4,
              'bt_control_port': 5100,
              'bt_hci_port': 5101,
              'bt_phy_port': 5102,
              'bd_addr': 'AA:BB:CC:DD:EE:FF',
          },
      )
      mock_bt.assert_called_once_with(
          num_btvirts=4,
          use_virtual_bt_tcp=True,
          control_port=5100,
          hci_port=5101,
          phy_port=5102,
          bd_addr='AA:BB:CC:DD:EE:FF',
      )

    with mock.patch('cirque.home.home.WiFiCapability') as mock_wifi:
      mock_wifi._SHARED_VIRTUAL_SERVER = None
      home._make_wifi_capability(
          'WiFi',
          {
              'type': 'generic_node',
              'wifi_control_port': 6100,
              'wifi_mgmt_port': 6101,
              'wifi_data_port': 6102,
          },
      )
      mock_wifi.assert_called_once_with(
          use_virtual_wifi_tcp=True,
          auto_connect=False,
          is_ap=False,
          control_port=6100,
          mgmt_port=6101,
          data_port=6102,
          ssid=None,
          psk=None,
          ap_id=None,
          ipv4_subnet=None,
          ipv6_prefix=None,
          accept_ra=True,
      )

    with mock.patch('cirque.home.home.WiFiCapability') as mock_wifi:
      mock_wifi._SHARED_VIRTUAL_SERVER = None
      home._make_wifi_capability(
          'WiFi',
          {
              'type': 'generic_node',
              'wifi_accept_ra': False,
          },
      )
      self.assertFalse(mock_wifi.call_args.kwargs['accept_ra'])

    with mock.patch('cirque.home.home.DockerNode') as mock_node_cls:
      home._create_device_node(
          {
              'type': 'generic_node',
              'sysctls': {'net.ipv6.conf.all.accept_ra': 0},
          },
          [],
      )
      self.assertEqual(
          mock_node_cls.call_args.kwargs['sysctls'],
          {'net.ipv6.conf.all.accept_ra': 0},
      )

  def test_destroy_home_resilient_unregisters_atexit_and_skips_global_prune(self):
    """Verifies destroy_home tolerates stop/close errors and avoids global prune."""
    mock_docker = mock.MagicMock()
    home = self._make_home(home_id='home_teardown', mock_docker=mock_docker)

    bad_node = mock.MagicMock()
    bad_node.stop.side_effect = RuntimeError('container stop failed')
    good_node = mock.MagicMock()
    home.home['devices'] = {'bad': bad_node, 'good': good_node}

    bad_lan = mock.MagicMock()
    bad_lan.close.side_effect = RuntimeError('lan close failed')
    good_lan = mock.MagicMock()
    home.external_lan = bad_lan
    home.internal_lan = good_lan

    with (
        mock.patch.object(atexit, 'unregister', wraps=atexit.unregister) as m_unreg,
        mock.patch.dict(os.environ, {}, clear=False),
    ):
      os.environ.pop('CIRQUE_GLOBAL_PRUNE', None)
      home_id = home.destroy_home()

    self.assertEqual(home_id, 'home_teardown')
    self.assertIsNone(home.home)
    self.assertNotIn(home, CirqueHome._ACTIVE_HOMES)
    m_unreg.assert_called_once_with(home.destroy_home)
    bad_node.stop.assert_called_once()
    good_node.stop.assert_called_once()
    bad_lan.close.assert_called_once()
    good_lan.close.assert_called_once()
    mock_docker.containers.prune.assert_not_called()
    mock_docker.networks.prune.assert_not_called()

  def test_destroy_home_prunes_only_when_explicitly_requested(self):
    """Verifies prune=True triggers docker prune unless skip env is set."""
    mock_docker = mock.MagicMock()
    home = self._make_home(home_id='home_prune', mock_docker=mock_docker)
    with mock.patch.dict(os.environ, {}, clear=False):
      os.environ.pop('CIRQUE_SKIP_GLOBAL_PRUNE', None)
      home.destroy_home(prune=True)

    mock_docker.containers.prune.assert_called_once()
    mock_docker.networks.prune.assert_called_once()


if __name__ == '__main__':
  unittest.main()
