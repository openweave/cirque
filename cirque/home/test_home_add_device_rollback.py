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
"""Tests that a failed CirqueHome.add_device releases what it acquired."""

from types import SimpleNamespace
import unittest
from unittest import mock

from cirque.common import container_runtime
from cirque.home.home import CirqueHome
from cirque.nodes.dockernode import DockerNode
from cirque.nodes.wifiapnode import WiFiAPNode


class _FakeCapability:
  """Capability double that records enable/disable calls."""

  def __init__(self, name, events, enable_error=None):
    self.name = name
    self._events = events
    self._enable_error = enable_error
    self.disable_calls = 0

  def get_docker_run_args(self, docker_node):
    return {}

  def enable_capability(self, docker_node):
    self._events.append(('enable', self.name))
    if self._enable_error is not None:
      raise self._enable_error

  def disable_capability(self, docker_node):
    self.disable_calls += 1
    self._events.append(('disable', self.name))

  @property
  def description(self):
    return {}


class TestAddDeviceRollback(unittest.TestCase):
  """Injects failures at each add_device step and checks the rollback."""

  def setUp(self):
    super().setUp()
    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)
    self.events = []
    self.client = mock.MagicMock()
    self.container = mock.MagicMock()
    self.container.id = 'cid'
    self.client.containers.run.return_value = self.container
    with mock.patch('docker.from_env', return_value=self.client):
      self.home = CirqueHome(home_id='rollback_home')
    self.addCleanup(CirqueHome._ACTIVE_HOMES.discard, self.home)
    self.net_cap = _FakeCapability('Net', self.events)
    patcher = mock.patch.object(
        self.home,
        '_append_docker_network_capability',
        side_effect=lambda cfg, caps: caps.append(self.net_cap),
    )
    patcher.start()
    self.addCleanup(patcher.stop)

  def _disabled(self):
    return [name for kind, name in self.events if kind == 'disable']

  def test_capability_factory_failure_disables_created_capabilities(self):
    cap_a = _FakeCapability('A', self.events)
    with mock.patch.object(
        self.home,
        '_make_capability',
        side_effect=[cap_a, RuntimeError('factory boom')],
    ):
      with self.assertRaisesRegex(RuntimeError, 'factory boom'):
        self.home.add_device({'type': 'node', 'capability': ['A', 'B']})
    self.assertEqual(self._disabled(), ['A', 'Net'])
    self.assertEqual(self.home.home['devices'], {})
    self.client.containers.run.assert_not_called()

  def test_node_constructor_failure_disables_capabilities(self):
    cap_a = _FakeCapability('A', self.events)
    with (
        mock.patch.object(self.home, '_make_capability', return_value=cap_a),
        mock.patch(
            'cirque.home.home.DockerNode',
            side_effect=RuntimeError('ctor boom'),
        ),
    ):
      with self.assertRaisesRegex(RuntimeError, 'ctor boom'):
        self.home.add_device({'type': 'node', 'capability': ['A']})
    self.assertEqual(self._disabled(), ['A', 'Net'])
    self.assertEqual(self.home.home['devices'], {})

  def test_container_run_failure_disables_capabilities_once(self):
    cap_a = _FakeCapability('A', self.events)
    self.client.containers.run.side_effect = RuntimeError('run boom')
    with mock.patch.object(self.home, '_make_capability', return_value=cap_a):
      with self.assertRaisesRegex(RuntimeError, 'run boom'):
        self.home.add_device({'type': 'node', 'capability': ['A']})
    self.assertEqual(cap_a.disable_calls, 1)
    self.assertEqual(self.net_cap.disable_calls, 1)
    self.assertEqual(self.home.home['devices'], {})

  def test_enable_failure_stops_container_and_disables_once(self):
    cap_a = _FakeCapability('A', self.events)
    cap_b = _FakeCapability(
        'B', self.events, enable_error=RuntimeError('enable boom')
    )
    with mock.patch.object(
        self.home, '_make_capability', side_effect=[cap_a, cap_b]
    ):
      # Assert while the traceback still references the node, so cleanup
      # by DockerNode.__del__ cannot stand in for the rollback.
      try:
        self.home.add_device({'type': 'node', 'capability': ['A', 'B']})
      except RuntimeError as exc:
        self.assertEqual(str(exc), 'enable boom')
        self.container.stop.assert_called_once()
        self.container.remove.assert_called_once_with(force=True)
      else:
        self.fail('add_device did not raise')
    self.assertEqual(
        [c.disable_calls for c in (self.net_cap, cap_a, cap_b)], [1, 1, 1]
    )
    self.assertEqual(self.home.home['devices'], {})

  def test_container_none_returns_none_and_disables_capabilities(self):
    cap_a = _FakeCapability('A', self.events)
    self.client.containers.run.return_value = None
    with mock.patch.object(self.home, '_make_capability', return_value=cap_a):
      result = self.home.add_device({'type': 'node', 'capability': ['A']})
    self.assertIsNone(result)
    self.assertEqual(cap_a.disable_calls, 1)
    self.assertEqual(self.net_cap.disable_calls, 1)
    self.assertEqual(self.home.home['devices'], {})

  def test_success_path_registers_device_and_keeps_capabilities(self):
    cap_a = _FakeCapability('A', self.events)
    with mock.patch.object(self.home, '_make_capability', return_value=cap_a):
      result = self.home.add_device({'type': 'node', 'capability': ['A']})
    self.assertEqual(result, 'cid')
    self.assertIn('cid', self.home.home['devices'])
    self.assertEqual(self._disabled(), [])
    self.home.home['devices']['cid'].container = None


class _FakeWiFiCapability(_FakeCapability):
  use_virtual_wifi_tcp = True

  def __init__(self, events, **kwargs):
    super().__init__('WiFi', events)
    self.is_ap = kwargs.get('is_ap', False)
    self.auto_connect = kwargs.get('auto_connect', False)
    self.bind_ap_state = mock.MagicMock()


class TestWiFiAPNodeRollback(unittest.TestCase):
  """Covers the WiFiCapability and AP registration owned by WiFiAPNode."""

  def setUp(self):
    super().setUp()
    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)
    self.events = []
    self.created = []
    self.client = mock.MagicMock()
    self.server = mock.MagicMock()
    self.server.list_aps.return_value = [SimpleNamespace(ap_id='old_ap')]
    wifi_cls = mock.MagicMock(side_effect=self._make_wifi)
    wifi_cls._SHARED_VIRTUAL_SERVER = self.server
    wifi_cls.register_virtual_ap.return_value = None
    patcher = mock.patch('cirque.nodes.wifiapnode.WiFiCapability', wifi_cls)
    self.wifi_cls = patcher.start()
    self.addCleanup(patcher.stop)

  def _make_wifi(self, **kwargs):
    cap = _FakeWiFiCapability(self.events, **kwargs)
    self.created.append(cap)
    return cap

  def test_run_failure_disables_own_wifi_capability(self):
    lan = _FakeCapability('LanAccess', self.events)
    ap = WiFiAPNode(self.client, ssid='s', password='p', capabilities=[lan])
    self.client.containers.run.side_effect = RuntimeError('run boom')
    with self.assertRaises(RuntimeError):
      ap.run()
    ap.stop()  # What add_device does when run() raised before a container.
    ap.stop()  # Idempotent: a second stop must not disable again.
    self.assertEqual(lan.disable_calls, 1)
    self.assertEqual(self.created[0].disable_calls, 1)

  def test_post_start_failure_stops_container(self):
    container = mock.MagicMock()
    self.client.containers.run.return_value = container
    ap = WiFiAPNode(self.client, ssid='s', password='p')
    self.wifi_cls.register_virtual_ap.side_effect = RuntimeError('ap boom')
    with self.assertRaisesRegex(RuntimeError, 'ap boom'):
      ap.run()
    container.stop.assert_called_once()
    container.remove.assert_called_once_with(force=True)
    self.assertIsNone(ap.container)
    self.assertEqual(self.created[0].disable_calls, 1)

  def test_init_failure_releases_only_what_init_acquired(self):
    lan = _FakeCapability('LanAccess', self.events)
    self.wifi_cls.register_virtual_ap.return_value = SimpleNamespace(
        ap_id='new_ap'
    )
    with mock.patch.object(
        WiFiAPNode, '_apply_ap_state', side_effect=RuntimeError('state boom')
    ):
      with self.assertRaisesRegex(RuntimeError, 'state boom'):
        WiFiAPNode(self.client, ssid='s', password='p', capabilities=[lan])
    self.server.unregister_ap.assert_called_once_with('new_ap')
    self.assertEqual(self.created[0].disable_calls, 1)
    # Caller-provided capabilities are released by the caller (add_device).
    self.assertEqual(lan.disable_calls, 0)

  def test_init_failure_keeps_pre_existing_ap(self):
    self.wifi_cls.register_virtual_ap.return_value = SimpleNamespace(
        ap_id='old_ap'
    )
    with mock.patch.object(
        WiFiAPNode, '_apply_ap_state', side_effect=RuntimeError('state boom')
    ):
      with self.assertRaises(RuntimeError):
        WiFiAPNode(self.client, ssid='s', password='p')
    self.server.unregister_ap.assert_not_called()
    self.assertEqual(self.created[0].disable_calls, 1)

  def test_add_device_ap_init_failure_disables_each_capability_once(self):
    with mock.patch('docker.from_env', return_value=self.client):
      home = CirqueHome(home_id='rollback_ap_home')
    self.addCleanup(CirqueHome._ACTIVE_HOMES.discard, home)
    lan = _FakeCapability('LanAccess', self.events)
    self.wifi_cls.register_virtual_ap.side_effect = RuntimeError('ap boom')
    with (
        mock.patch.object(home, '_append_docker_network_capability'),
        mock.patch.object(home, '_make_capability', return_value=lan),
    ):
      with self.assertRaisesRegex(RuntimeError, 'ap boom'):
        home.add_device({'type': 'wifi_ap', 'capability': ['LanAccess']})
    self.assertEqual(lan.disable_calls, 1)
    self.assertEqual(self.created[0].disable_calls, 1)
    self.assertEqual(home.home['devices'], {})


class TestDockerNodeStopIdempotent(unittest.TestCase):

  def test_stop_without_container_disables_capabilities_once(self):
    events = []
    cap = _FakeCapability('A', events)
    node = DockerNode(mock.MagicMock(), 'node', [cap])
    node.stop()
    node.stop()
    self.assertEqual(cap.disable_calls, 1)
    self.assertIsNone(node.container)


if __name__ == '__main__':
  unittest.main()
