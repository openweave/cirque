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
"""Unit tests for DockerNode, WiFiAPNode, WeaveCapability, and ThreadCapability."""

import os
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from cirque.capabilities.threadcapability import ThreadCapability
from cirque.capabilities.weavecapability import WeaveCapability
from cirque.nodes.dockernode import DockerNode
from cirque.nodes.wifiapnode import WiFiAPNode


class TestDockerNode(unittest.TestCase):
  """Unit tests for DockerNode lifecycle, arg merging, and guard build."""

  def setUp(self):
    self.mock_client = MagicMock()
    self.mock_container = MagicMock()
    self.mock_container.exec_run.return_value = SimpleNamespace(
        exit_code=0, output=b'ok\n'
    )
    self.mock_client.containers.run.return_value = self.mock_container

  def test_stop_default_timeout(self):
    with patch.dict(os.environ, {}, clear=True):
      node = DockerNode(self.mock_client, 'default_node')
      node.container = self.mock_container
      node.stop()
      self.mock_container.stop.assert_called_once_with(timeout=0)

  def test_stop_coverage_mode_timeout_and_term(self):
    with patch.dict(os.environ, {'CIRQUE_COVERAGE': '1'}):
      node = DockerNode(self.mock_client, 'default_node')
      node.container = self.mock_container
      # Make exec_run return 1 after 1 check to simulate process exit
      self.mock_container.exec_run.side_effect = [
          SimpleNamespace(exit_code=0, output=b''),  # term_cmd
          SimpleNamespace(exit_code=1, output=b''),  # check_cmd -> exited
      ]
      node.stop()
      self.assertEqual(self.mock_container.exec_run.call_count, 2)
      term_arg = self.mock_container.exec_run.call_args_list[0][0][0]
      check_arg = self.mock_container.exec_run.call_args_list[1][0][0]
      self.assertIn("'[/]out/'", term_arg)
      self.assertIn("'[/]out/'", check_arg)
      self.mock_container.stop.assert_called_once_with(timeout=0)

  def test_stop_coverage_mode_fallback_timeout_when_process_lingers(self):
    with (
        patch.dict(os.environ, {'CIRQUE_COVERAGE': '1'}),
        patch('cirque.nodes.dockernode.time.sleep'),
    ):
      node = DockerNode(self.mock_client, 'default_node')
      node.container = self.mock_container
      self.mock_container.exec_run.return_value = SimpleNamespace(
          exit_code=0, output=b''
      )
      node.stop()
      self.mock_container.stop.assert_called_once_with(timeout=2)

  def test_stop_graceful_stop_env(self):
    with patch.dict(os.environ, {'CIRQUE_GRACEFUL_STOP': '1'}):
      node = DockerNode(self.mock_client, 'default_node')
      node.container = self.mock_container
      self.mock_container.exec_run.side_effect = [
          SimpleNamespace(exit_code=0, output=b''),
          SimpleNamespace(exit_code=1, output=b''),
      ]
      node.stop()
      self.mock_container.stop.assert_called_once_with(timeout=0)

  def test_build_ephemeral_udp_guard_uses_private_tempdir_and_lock(self):
    prev_cache = DockerNode._cached_ephemeral_udp_guard_b64
    DockerNode._cached_ephemeral_udp_guard_b64 = None
    observed_dirs = []
    gcc_calls = []

    def fake_gcc(cmd):
      gcc_calls.append(cmd)
      so_idx = cmd.index('-o') + 1
      so_path = cmd[so_idx]
      tmpdir = os.path.dirname(so_path)
      observed_dirs.append(tmpdir)
      self.assertNotEqual(so_path, '/tmp/cirque_no_ephemeral_reuseport.so')
      self.assertIn('cirque_udp_guard_', os.path.basename(tmpdir))
      self.assertEqual(stat.S_IMODE(os.stat(tmpdir).st_mode), 0o700)
      time.sleep(0.05)
      with open(so_path, 'wb') as f:
        f.write(b'\x7fELFfakeguard')
      return 0

    try:
      results = []
      errors = []

      def worker():
        try:
          results.append(DockerNode._build_ephemeral_udp_guard_b64())
        except Exception as exc:  # pylint: disable=broad-exception-caught
          errors.append(exc)

      with patch('cirque.nodes.dockernode.subprocess.check_call', fake_gcc):
        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
          t.start()
        for t in threads:
          t.join()

      self.assertEqual(errors, [])
      self.assertEqual(len(gcc_calls), 1)
      self.assertEqual(len(results), 6)
      self.assertTrue(all(r == results[0] and r for r in results))
      self.assertEqual(len(observed_dirs), 1)
      self.assertFalse(os.path.exists(observed_dirs[0]))
    finally:
      DockerNode._cached_ephemeral_udp_guard_b64 = prev_cache

  def test_run_merges_mixed_env_and_caller_kwargs_without_clobbering(self):
    xvnc_env = ['DISPLAY=:0', 'X_FLAG']
    wifi_env = {'VIRTUAL_WIFI_ENABLED': '1', 'SHARED': 'from_wifi'}
    cap_volumes = ['/cap/a:/cntr/a']

    cap1 = SimpleNamespace(
        name='XvncLike',
        get_docker_run_args=lambda n: {
            'environment': xvnc_env,
            'volumes': cap_volumes,
            'cap_add': ['NET_RAW'],
        },
        enable_capability=MagicMock(),
        disable_capability=MagicMock(),
    )
    cap2 = SimpleNamespace(
        name='WiFiLike',
        get_docker_run_args=lambda n: {
            'environment': wifi_env,
            'volumes': ['/cap/b:/cntr/b'],
            'labels': {'cap_label': '1'},
            'privileged': True,
        },
        enable_capability=MagicMock(),
        disable_capability=MagicMock(),
    )
    node = DockerNode(
        self.mock_client,
        'default_node',
        capabilities=[cap1, cap2],
        labels={'base_label': 'base'},
    )
    caller_caps = ['NET_ADMIN', 'SYS_TIME']
    caller_vols = ['/caller/c:/cntr/c']
    caller_env = {'SHARED': 'from_caller', 'EXTRA': '2'}
    caller_labels = {'caller_label': 'yes'}

    node.run(
        stdin_open=True,
        cap_add=caller_caps,
        volumes=caller_vols,
        environment=caller_env,
        labels=caller_labels,
    )

    self.mock_client.containers.run.assert_called_once()
    run_kwargs = self.mock_client.containers.run.call_args[1]
    self.assertTrue(run_kwargs['detach'])
    self.assertTrue(run_kwargs['stdin_open'])
    self.assertTrue(run_kwargs['privileged'])
    self.assertEqual(
        run_kwargs['cap_add'], ['NET_RAW', 'NET_ADMIN', 'SYS_TIME']
    )
    self.assertEqual(
        run_kwargs['volumes'],
        ['/cap/a:/cntr/a', '/cap/b:/cntr/b', '/caller/c:/cntr/c'],
    )
    self.assertEqual(
        run_kwargs['environment'],
        {
            'DISPLAY': ':0',
            'X_FLAG': None,
            'VIRTUAL_WIFI_ENABLED': '1',
            'SHARED': 'from_caller',
            'EXTRA': '2',
        },
    )
    self.assertEqual(
        run_kwargs['labels'],
        {'base_label': 'base', 'cap_label': '1', 'caller_label': 'yes'},
    )
    # Original mutable collections must not be mutated in place.
    self.assertEqual(xvnc_env, ['DISPLAY=:0', 'X_FLAG'])
    self.assertEqual(
        wifi_env, {'VIRTUAL_WIFI_ENABLED': '1', 'SHARED': 'from_wifi'}
    )
    self.assertEqual(cap_volumes, ['/cap/a:/cntr/a'])
    self.assertEqual(caller_caps, ['NET_ADMIN', 'SYS_TIME'])
    cap1.enable_capability.assert_called_once_with(node)
    cap2.enable_capability.assert_called_once_with(node)

  def test_run_returns_early_when_container_is_none(self):
    self.mock_client.containers.run.return_value = None
    cap = SimpleNamespace(
        name='DummyCap',
        get_docker_run_args=lambda n: {},
        enable_capability=MagicMock(),
        disable_capability=MagicMock(),
    )
    node = DockerNode(self.mock_client, 'default_node', capabilities=[cap])
    with patch.object(
        node, '_install_ephemeral_udp_reuseport_guard'
    ) as guard_mock:
      node.run()
      guard_mock.assert_not_called()
    cap.enable_capability.assert_not_called()

  def test_stop_continues_cleanup_when_capability_disable_raises(self):
    failing_cap = SimpleNamespace(
        name='FailingCap',
        disable_capability=MagicMock(side_effect=RuntimeError('boom')),
    )
    ok_cap = SimpleNamespace(
        name='OkCap',
        disable_capability=MagicMock(),
    )
    node = DockerNode(
        self.mock_client, 'default_node', capabilities=[failing_cap, ok_cap]
    )
    node.container = self.mock_container

    with patch.dict(os.environ, {}, clear=True):
      node.stop()

    failing_cap.disable_capability.assert_called_once_with(node)
    ok_cap.disable_capability.assert_called_once_with(node)
    self.mock_container.stop.assert_called_once_with(timeout=0)
    self.mock_container.remove.assert_called_once_with(force=True)
    self.assertIsNone(node.container)


class TestWiFiAPNodeHardening(unittest.TestCase):
  """Regression tests for WiFiAPNode hostapd injection and stop cleanup."""

  def _make_legacy_ap(self, ssid='TestSSID', password='TestPassword', caps=None):
    mock_client = MagicMock()
    mock_container = MagicMock()
    mock_container.exec_run.return_value = SimpleNamespace(
        exit_code=0, output=b''
    )
    mock_wifi_cap = SimpleNamespace(
        name='WiFi',
        use_virtual_wifi_tcp=False,
        is_ap=True,
        auto_connect=True,
        get_docker_run_args=lambda n: {'privileged': True},
        enable_capability=MagicMock(),
        disable_capability=MagicMock(),
    )
    all_caps = [mock_wifi_cap] + (list(caps) if caps else [])
    ap = WiFiAPNode(
        mock_client,
        ssid=ssid,
        password=password,
        capabilities=all_caps,
        use_virtual_wifi_tcp=False,
    )
    ap.container = mock_container
    return ap, mock_container, mock_wifi_cap

  def test_hostapd_field_update_rejects_control_chars(self):
    ap, mock_container, _ = self._make_legacy_ap(ssid='good\nctrl=1')
    with self.assertRaises(ValueError):
      ap._update_hostapd_ssid()
    ap.ssid = 'good\rbad'
    with self.assertRaises(ValueError):
      ap._update_hostapd_ssid()
    ap.password = 'pass\x00word'
    with self.assertRaises(ValueError):
      ap._update_hostapd_password()
    mock_container.exec_run.assert_not_called()

  def test_hostapd_field_update_literal_no_sed_or_shell_injection(self):
    tmpdir = tempfile.mkdtemp(prefix='cirque_hostapd_test_')
    self.addCleanup(shutil.rmtree, tmpdir, ignore_errors=True)
    conf_path = os.path.join(tmpdir, 'hostapd.conf')
    marker_path = os.path.join(tmpdir, 'pwned')
    with open(conf_path, 'w', encoding='utf-8') as f:
      f.write('interface=wlan0\nssid=\nwpa_passphrase=\n')

    nasty_ssid = f"net/1&2'3\\e$(touch {marker_path});id"
    nasty_psk = f"p&w/\\'$`touch {marker_path}`/e"
    ap, mock_container, _ = self._make_legacy_ap(
        ssid=nasty_ssid, password=nasty_psk
    )
    ap._HOSTAPD_CONF_PATH = conf_path

    def real_sh_exec(cmd):
      self.assertIsInstance(cmd, list)
      self.assertEqual(cmd[:2], ['sh', '-c'])
      proc = subprocess.run(cmd, check=False, capture_output=True)
      return SimpleNamespace(exit_code=proc.returncode, output=proc.stdout)

    mock_container.exec_run.side_effect = real_sh_exec
    try:
      ap._update_hostapd_ssid()
      ap._update_hostapd_password()
    finally:
      ap.container = None

    self.assertFalse(os.path.exists(marker_path))
    with open(conf_path, 'r', encoding='utf-8') as f:
      lines = f.read().splitlines()
    self.assertIn(f'ssid={nasty_ssid}', lines)
    self.assertIn(f'wpa_passphrase={nasty_psk}', lines)

  def test_run_preserves_both_sys_time_and_net_admin_cap_add(self):
    extra_cap = SimpleNamespace(
        name='ExtraCap',
        get_docker_run_args=lambda n: {'cap_add': ['SYS_TIME']},
        enable_capability=MagicMock(),
        disable_capability=MagicMock(),
    )
    ap, mock_container, _ = self._make_legacy_ap(caps=[extra_cap])
    ap.container = None
    ap._client.containers.run.return_value = mock_container
    with (
        patch.object(ap, '_setup_namespace_networking_env'),
        patch.object(ap, '_setup_network_forward_rules'),
        patch.object(ap, '_update_hostapd_ssid'),
        patch.object(ap, '_update_hostapd_password'),
        patch.object(ap, '_run_hostapd'),
        patch.object(ap, '_run_dnsmasq'),
        patch('cirque.nodes.wifiapnode.utils.sleep_time'),
    ):
      ap.run()
    try:
      run_kwargs = ap._client.containers.run.call_args[1]
      self.assertIn('SYS_TIME', run_kwargs['cap_add'])
      self.assertIn('NET_ADMIN', run_kwargs['cap_add'])
    finally:
      ap.container = None

  def test_stop_disables_all_attached_capabilities(self):
    extra_cap1 = SimpleNamespace(
        name='LanAccess',
        disable_capability=MagicMock(side_effect=RuntimeError('lan fail')),
    )
    extra_cap2 = SimpleNamespace(
        name='Pcap',
        disable_capability=MagicMock(),
    )
    ap, mock_container, mock_wifi_cap = self._make_legacy_ap(
        caps=[extra_cap1, extra_cap2]
    )
    ap.stop()

    mock_wifi_cap.disable_capability.assert_called_once_with(ap)
    extra_cap1.disable_capability.assert_called_once_with(ap)
    extra_cap2.disable_capability.assert_called_once_with(ap)
    mock_container.stop.assert_called_once_with(timeout=0)
    mock_container.remove.assert_called_once_with(force=True)
    self.assertIsNone(ap.container)


class TestWeaveAndThreadCapabilities(unittest.TestCase):
  """Regression tests for WeaveCapability and ThreadCapability hardening."""

  def test_weave_capability_validates_paths_and_daemon_argv(self):
    cert_dir = os.path.realpath(tempfile.mkdtemp(prefix='cirque_weave_cert_'))
    self.addCleanup(shutil.rmtree, cert_dir, ignore_errors=True)
    cert = os.path.join(cert_dir, 'cert')
    with open(cert, 'w', encoding='utf-8') as f:
      f.write('cert')
    with self.assertRaises(ValueError):
      WeaveCapability(cert + ':ro')
    with self.assertRaises(ValueError):
      WeaveCapability(cert, '/mnt/target:rw')
    with self.assertRaises(ValueError):
      WeaveCapability(cert, daemon='nldaemon; id')

    cap = WeaveCapability(cert, '/mnt/config', daemon='nldaemon')
    self.assertEqual(
        cap.get_docker_run_args(None)['volumes'], [f'{cert}:/mnt/config']
    )
    mock_container = MagicMock()
    cap.disable_capability(SimpleNamespace(container=mock_container))
    mock_container.exec_run.assert_called_once_with(['killall', 'nldaemon'])

  def test_thread_capability_validates_daemons_and_is_idempotent(self):
    with patch('cirque.capabilities.threadcapability.ThreadSimPipe') as pipe_cls:
      with self.assertRaises(ValueError):
        ThreadCapability(1, 0, daemons=['wpantund; id'])
      with self.assertRaises(ValueError):
        ThreadCapability(1, 0, daemons=['otbr agent'])
      pipe_cls.assert_not_called()

      mock_pipe = MagicMock()
      pipe_cls.return_value = mock_pipe
      cap = ThreadCapability(1, 0, daemons=['wpantund', 'otbr-agent'])
      mock_container = MagicMock()
      node = SimpleNamespace(container=mock_container)

      cap.disable_capability(node)
      cap.disable_capability(node)

      mock_container.exec_run.assert_any_call(['killall', 'wpantund'])
      mock_container.exec_run.assert_any_call(['killall', 'otbr-agent'])
      self.assertEqual(mock_container.exec_run.call_count, 2)
      mock_pipe.close.assert_called_once()
      self.assertIsNone(cap.thread_endpoint)


if __name__ == '__main__':
  unittest.main()
