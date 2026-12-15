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
"""Unit tests for runtime detection, least-privilege, and Podman mode."""

import ipaddress
import os
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from cirque.capabilities.bluetoothcapability import BlueToothCapability
from cirque.capabilities.dockernetworkcapability import DockerNetworkCapability
from cirque.capabilities.lanaccesscapability import LanAccessCapability
from cirque.capabilities.mountcapability import MountCapability
from cirque.capabilities.pcapcapability import PcapCapability
from cirque.capabilities.threadcapability import ThreadCapability
from cirque.capabilities.weavecapability import WeaveCapability
from cirque.capabilities.wificapability import WiFiCapability
from cirque.common import container_runtime
from cirque.common import utils
from cirque.common.utils import Return
from cirque.connectivity.ethbridge import EthBridge
from cirque.connectivity.homelan import HomeLan
from cirque.connectivity.ipnamespace import IpNameSpace
from cirque.nodes.dockernode import DockerNode


class ContainerRuntimeTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)

  def test_get_configured_runtime_defaults_and_validation(self):
    with mock.patch.dict(os.environ, {}, clear=True):
      self.assertEqual(container_runtime.get_configured_runtime(), 'auto')
    with mock.patch.dict(os.environ, {'CIRQUE_CONTAINER_RUNTIME': '  '}):
      self.assertEqual(container_runtime.get_configured_runtime(), 'auto')
    with mock.patch.dict(os.environ, {'CIRQUE_CONTAINER_RUNTIME': 'PODMAN'}):
      self.assertEqual(container_runtime.get_configured_runtime(), 'podman')
    with mock.patch.dict(os.environ, {'CIRQUE_CONTAINER_RUNTIME': 'bogus'}):
      with self.assertRaises(ValueError):
        container_runtime.get_configured_runtime()

  def test_use_privileged_containers(self):
    with mock.patch.dict(os.environ, {}, clear=True):
      self.assertFalse(container_runtime.use_privileged_containers())
    with mock.patch.dict(os.environ, {'CIRQUE_PRIVILEGED_CONTAINERS': '1'}):
      self.assertTrue(container_runtime.use_privileged_containers())

  def test_resolve_podman_socket_precedence(self):
    with mock.patch.dict(
        os.environ,
        {'CIRQUE_PODMAN_SOCKET': '/custom/podman.sock'},
        clear=True,
    ):
      self.assertEqual(
          container_runtime.resolve_podman_socket(),
          'unix:///custom/podman.sock',
      )
    with mock.patch.dict(
        os.environ,
        {'CIRQUE_PODMAN_SOCKET': 'unix:///already/uri.sock'},
        clear=True,
    ):
      self.assertEqual(
          container_runtime.resolve_podman_socket(),
          'unix:///already/uri.sock',
      )
    with mock.patch.dict(
        os.environ, {'XDG_RUNTIME_DIR': '/run/user/1234'}, clear=True
    ):
      self.assertEqual(
          container_runtime.resolve_podman_socket(),
          'unix:///run/user/1234/podman/podman.sock',
      )
    with (
        mock.patch.dict(os.environ, {}, clear=True),
        mock.patch('os.getuid', return_value=4321),
    ):
      self.assertEqual(
          container_runtime.resolve_podman_socket(),
          'unix:///run/user/4321/podman/podman.sock',
      )

  def test_create_container_client_modes(self):
    def _fake_docker_client(base_url=None):
      return SimpleNamespace(source='DockerClient', base_url=base_url)

    def _fake_from_env():
      return SimpleNamespace(source='from_env', base_url=None)

    with mock.patch('docker.DockerClient', side_effect=_fake_docker_client):
      client = container_runtime.create_container_client(
          base_url='unix:///x.sock'
      )
      self.assertEqual(client.source, 'DockerClient')
      self.assertEqual(client.base_url, 'unix:///x.sock')

    with (
        mock.patch.dict(
            os.environ,
            {
                'CIRQUE_CONTAINER_RUNTIME': 'podman',
                'XDG_RUNTIME_DIR': '/run/user/999',
            },
            clear=True,
        ),
        mock.patch('docker.DockerClient', side_effect=_fake_docker_client),
    ):
      client = container_runtime.create_container_client()
      self.assertEqual(client.source, 'DockerClient')
      self.assertEqual(
          client.base_url, 'unix:///run/user/999/podman/podman.sock'
      )

    with (
        mock.patch.dict(
            os.environ,
            {
                'CIRQUE_CONTAINER_RUNTIME': 'podman',
                'DOCKER_HOST': 'unix:///tmp/custom-podman.sock',
            },
            clear=True,
        ),
        mock.patch('docker.DockerClient', side_effect=_fake_docker_client),
    ):
      client = container_runtime.create_container_client()
      self.assertEqual(client.source, 'DockerClient')
      self.assertEqual(client.base_url, 'unix:///tmp/custom-podman.sock')

    with mock.patch('docker.from_env', side_effect=_fake_from_env):
      client = container_runtime.create_container_client(runtime='docker')
      self.assertEqual(client.source, 'from_env')

    with self.assertRaises(ValueError):
      container_runtime.create_container_client(runtime='invalid')

  def test_create_container_client_auto_falls_back_to_podman(self):
    def _fake_docker_client(base_url=None):
      return SimpleNamespace(source='DockerClient', base_url=base_url)

    with (
        mock.patch.dict(
            os.environ, {'XDG_RUNTIME_DIR': '/run/user/777'}, clear=True
        ),
        mock.patch('docker.from_env', side_effect=RuntimeError('no docker')),
        mock.patch('os.path.exists', return_value=True),
        mock.patch('docker.DockerClient', side_effect=_fake_docker_client),
    ):
      res = container_runtime.create_container_client(runtime='auto')
      self.assertEqual(res.source, 'DockerClient')
      self.assertEqual(
          res.base_url, 'unix:///run/user/777/podman/podman.sock'
      )

    container_runtime.clear_runtime_cache()
    with (
        mock.patch.dict(
            os.environ, {'XDG_RUNTIME_DIR': '/run/user/777'}, clear=True
        ),
        mock.patch('docker.from_env', side_effect=RuntimeError('no docker')),
        mock.patch('os.path.exists', return_value=False),
    ):
      with self.assertRaises(RuntimeError):
        container_runtime.create_container_client(runtime='auto')

  def test_detect_runtime_docker_and_podman(self):
    podman_client = mock.MagicMock()
    podman_client.api.base_url = (
        'http+unix://%2Frun%2Fuser%2F1000%2Fpodman.sock'
    )
    podman_client.version.return_value = {
        'Platform': {'Name': 'linux/amd64'},
        'Components': [{'Name': 'Podman Engine', 'Version': '5.8.6'}],
    }
    podman_client.info.return_value = {
        'SecurityOptions': ['name=seccomp', 'name=rootless'],
        'ServerVersion': '5.8.6',
    }
    with mock.patch.dict(os.environ, {}, clear=True):
      info = container_runtime.detect_runtime(podman_client)
    self.assertEqual(info.runtime, 'podman')
    self.assertTrue(info.is_podman)
    self.assertTrue(info.is_rootless)
    self.assertEqual(info.cli, 'podman')

    docker_client = mock.MagicMock()
    docker_client.api.base_url = 'http+docker://localhost'
    docker_client.version.return_value = {
        'Platform': {'Name': 'Docker Engine'},
        'Components': [{'Name': 'Engine', 'Version': '29.8.0'}],
    }
    docker_client.info.return_value = {
        'SecurityOptions': ['name=apparmor'],
        'ServerVersion': '29.8.0',
    }
    with mock.patch.dict(os.environ, {}, clear=True):
      info = container_runtime.detect_runtime(docker_client)
    self.assertEqual(info.runtime, 'docker')
    self.assertFalse(info.is_podman)
    self.assertFalse(info.is_rootless)

    # Heuristic fallback for Podman socket under /run/user/ and client=None.
    broken_client = mock.MagicMock()
    broken_client.api.base_url = 'unix:///run/user/1000/podman/podman.sock'
    broken_client.version.side_effect = RuntimeError('boom')
    broken_client.info.side_effect = RuntimeError('boom')
    with mock.patch.dict(os.environ, {}, clear=True):
      info = container_runtime.detect_runtime(broken_client)
    self.assertTrue(info.is_podman)
    self.assertTrue(info.is_rootless)

    with (
        mock.patch.dict(
            os.environ, {'CIRQUE_CONTAINER_RUNTIME': 'podman'}, clear=True
        ),
        mock.patch('os.geteuid', return_value=1000),
    ):
      self.assertTrue(container_runtime.is_rootless_runtime(None))

    # Platform name containing podman and ServerVersion containing podman.
    plat_client = mock.MagicMock()
    plat_client.api.base_url = 'unix:///tmp/sock'
    plat_client.version.return_value = {'Platform': {'Name': 'Podman'}}
    plat_client.info.return_value = {'ServerVersion': 'podman-5.0'}
    with mock.patch.dict(os.environ, {}, clear=True):
      info = container_runtime.detect_runtime(plat_client)
    self.assertTrue(info.is_podman)

    # Non-/run/user/ socket uses version() Components & info() SecurityOptions.
    comp_client = mock.MagicMock()
    comp_client.api.base_url = 'unix:///tmp/custom.sock'
    comp_client.version.return_value = {
        'Components': [{'Name': 'Podman Engine'}]
    }
    comp_client.info.return_value = {'SecurityOptions': ['name=rootless']}
    with mock.patch.dict(os.environ, {}, clear=True):
      info = container_runtime.detect_runtime(comp_client)
    self.assertTrue(info.is_podman)
    self.assertTrue(info.is_rootless)

    # Non-/run/user/ socket handles version()/info() exceptions cleanly.
    err_client = mock.MagicMock()
    err_client.api.base_url = 'unix:///tmp/err.sock'
    err_client.version.side_effect = RuntimeError('ver boom')
    err_client.info.side_effect = RuntimeError('info boom')
    with mock.patch.dict(os.environ, {}, clear=True):
      info = container_runtime.detect_runtime(err_client)
    self.assertFalse(info.is_podman)
    self.assertFalse(info.is_rootless)

    # Client without .api returns cleanly and rootful client passes
    # require_rootful_feature.
    no_api_client = type('NoApi', (), {})()
    with mock.patch.dict(os.environ, {}, clear=True):
      container_runtime.require_rootful_feature('Legacy', no_api_client)

  def test_cirque_podman_socket_overrides_docker_host(self):
    def _fake_docker_client(base_url=None):
      return SimpleNamespace(source='DockerClient', base_url=base_url)

    with (
        mock.patch.dict(
            os.environ,
            {
                'CIRQUE_CONTAINER_RUNTIME': 'podman',
                'CIRQUE_PODMAN_SOCKET': '/custom/override-podman.sock',
                'DOCKER_HOST': 'unix:///tmp/other-podman.sock',
            },
            clear=True,
        ),
        mock.patch('docker.DockerClient', side_effect=_fake_docker_client),
    ):
      res = container_runtime.create_container_client()
    self.assertEqual(res.source, 'DockerClient')
    self.assertEqual(res.base_url, 'unix:///custom/override-podman.sock')

  def test_detect_runtime_run_user_skips_info_and_version(self):
    podman_client = mock.MagicMock()
    podman_client.api.base_url = (
        'http+unix://%2Frun%2Fuser%2F1000%2Fpodman%2Fpodman.sock'
    )
    with mock.patch.dict(os.environ, {}, clear=True):
      info = container_runtime.detect_runtime(podman_client)
    self.assertTrue(info.is_podman)
    self.assertTrue(info.is_rootless)
    podman_client.info.assert_not_called()
    podman_client.version.assert_not_called()

    # docker-py 7.x keeps api.base_url='http+docker://localhost' and stores
    # the real socket path on api._custom_adapter.socket_path.
    adapter_client = mock.MagicMock()
    adapter_client.api.base_url = 'http+docker://localhost'
    adapter_client.api._custom_adapter.socket_path = (
        '/run/user/1000/podman/podman.sock'
    )
    with mock.patch.dict(os.environ, {}, clear=True):
      info2 = container_runtime.detect_runtime(adapter_client)
    self.assertTrue(info2.is_podman)
    self.assertTrue(info2.is_rootless)
    self.assertEqual(
        info2.base_url, 'unix:///run/user/1000/podman/podman.sock'
    )
    adapter_client.info.assert_not_called()
    adapter_client.version.assert_not_called()

  def test_runtime_and_client_cache_hit_miss_and_clear(self):
    class _FakeClient:

      def __init__(self, base_url):
        self.api = type('Api', (), {'base_url': base_url})()
        self.version_calls = 0
        self.info_calls = 0

      def version(self):
        self.version_calls += 1
        return {'Platform': {'Name': 'Docker Engine'}}

      def info(self):
        self.info_calls += 1
        return {'SecurityOptions': ['name=apparmor']}

    c1 = _FakeClient('http+docker://localhost')
    with mock.patch.dict(os.environ, {}, clear=True):
      i1 = container_runtime.detect_runtime(c1)
      i2 = container_runtime.detect_runtime(c1)
      self.assertIs(i1, i2)
      self.assertEqual(c1.info_calls, 1)
      self.assertEqual(c1.version_calls, 1)

      container_runtime.clear_runtime_cache()
      i3 = container_runtime.detect_runtime(c1)
      self.assertIsNot(i1, i3)
      self.assertEqual(c1.info_calls, 2)

    # _CLIENT_CACHE caches clients and resets on clear_runtime_cache().
    created = []

    def _make_client(**kwargs):
      inst = _FakeClient(kwargs['base_url'])
      created.append(inst)
      return inst

    with (
        mock.patch.dict(
            os.environ,
            {
                'CIRQUE_CONTAINER_RUNTIME': 'podman',
                'XDG_RUNTIME_DIR': '/run/user/888',
            },
            clear=True,
        ),
        mock.patch.object(
            container_runtime.docker, 'DockerClient', new=_make_client
        ),
    ):
      a = container_runtime.create_container_client()
      b = container_runtime.create_container_client()
      self.assertIs(a, b)
      self.assertEqual(len(created), 1)

      container_runtime.clear_runtime_cache()
      c = container_runtime.create_container_client()
      self.assertIsNot(a, c)
      self.assertEqual(len(created), 2)

  def test_auto_mode_direct_podman_without_docker_sock(self):
    created = []

    def _make_client(**kwargs):
      inst = type('DirectClient', (), {'base_url': kwargs['base_url']})()
      created.append(inst)
      return inst

    def _fail_from_env():
      raise AssertionError('from_env should not be called')

    def _exists(path):
      if path == '/var/run/docker.sock':
        return False
      return path == '/run/user/777/podman/podman.sock'

    with (
        mock.patch.dict(
            os.environ, {'XDG_RUNTIME_DIR': '/run/user/777'}, clear=True
        ),
        mock.patch.object(
            container_runtime.docker, 'from_env', new=_fail_from_env
        ),
        mock.patch.object(
            container_runtime.docker, 'DockerClient', new=_make_client
        ),
        mock.patch('os.path.exists', side_effect=_exists),
    ):
      res = container_runtime.create_container_client(runtime='auto')
    self.assertEqual(len(created), 1)
    self.assertIs(res, created[0])
    self.assertEqual(res.base_url, 'unix:///run/user/777/podman/podman.sock')

  def test_detect_runtime_auto_mode_infers_podman_and_keys_env_vars(self):
    # 1) DOCKER_HOST pointing to podman socket in auto mode with client=None.
    with mock.patch.dict(
        os.environ,
        {'DOCKER_HOST': 'unix:///run/user/1000/podman/podman.sock'},
        clear=True,
    ):
      info_podman = container_runtime.detect_runtime(None)
    self.assertEqual(info_podman.runtime, 'podman')
    self.assertTrue(info_podman.is_podman)
    self.assertTrue(info_podman.is_rootless)
    self.assertEqual(info_podman.cli, 'podman')
    self.assertEqual(
        info_podman.base_url, 'unix:///run/user/1000/podman/podman.sock'
    )

    # 2) Changing DOCKER_HOST without clearing cache must not return stale
    #    cached Podman metadata.
    with mock.patch.dict(
        os.environ,
        {'DOCKER_HOST': 'unix:///var/run/docker.sock'},
        clear=True,
    ):
      info_docker = container_runtime.detect_runtime(None)
    self.assertEqual(info_docker.runtime, 'docker')
    self.assertFalse(info_docker.is_podman)
    self.assertFalse(info_docker.is_rootless)
    self.assertEqual(info_docker.cli, 'docker')

    # 3) DOCKER_HOST unset, /var/run/docker.sock absent, podman.sock present.
    def _exists_podman(path):
      if path == '/var/run/docker.sock':
        return False
      return path == '/run/user/777/podman/podman.sock'

    with (
        mock.patch.dict(
            os.environ, {'XDG_RUNTIME_DIR': '/run/user/777'}, clear=True
        ),
        mock.patch('os.path.exists', side_effect=_exists_podman),
    ):
      info_inferred = container_runtime.detect_runtime(None)
    self.assertEqual(info_inferred.runtime, 'podman')
    self.assertTrue(info_inferred.is_podman)
    self.assertTrue(info_inferred.is_rootless)
    self.assertEqual(info_inferred.cli, 'podman')
    self.assertEqual(
        info_inferred.base_url, 'unix:///run/user/777/podman/podman.sock'
    )

    # 4) Changing XDG_RUNTIME_DIR / CIRQUE_PODMAN_SOCKET without clearing cache
    #    uses a distinct cache key.
    with (
        mock.patch.dict(
            os.environ,
            {
                'XDG_RUNTIME_DIR': '/run/user/888',
                'CIRQUE_PODMAN_SOCKET': '/nonexistent/podman.sock',
            },
            clear=True,
        ),
        mock.patch('os.path.exists', return_value=False),
    ):
      info_missing = container_runtime.detect_runtime(None)
    self.assertEqual(info_missing.runtime, 'docker')
    self.assertFalse(info_missing.is_podman)

  def test_get_or_create_client_closes_losing_client_on_cold_cache_race(self):
    winner = mock.MagicMock()
    loser = mock.MagicMock()
    key = ('race-test', 'key-1')

    def _losing_factory():
      # Simulate another thread populating the cache while factory() runs.
      with container_runtime._CACHE_LOCK:
        container_runtime._CLIENT_CACHE[key] = winner
      return loser

    result = container_runtime._get_or_create_client(key, _losing_factory)
    self.assertIs(result, winner)
    loser.close.assert_called_once_with()

    # Exceptions raised by loser.close() must be suppressed.
    winner2 = mock.MagicMock()
    loser2 = mock.MagicMock()
    loser2.close.side_effect = RuntimeError('close failed')
    key2 = ('race-test', 'key-2')

    def _losing_factory_close_error():
      with container_runtime._CACHE_LOCK:
        container_runtime._CLIENT_CACHE[key2] = winner2
      return loser2

    result2 = container_runtime._get_or_create_client(
        key2, _losing_factory_close_error
    )
    self.assertIs(result2, winner2)
    loser2.close.assert_called_once_with()

  def test_require_rootful_feature_fail_fast(self):
    podman_client = mock.MagicMock()
    podman_client.api.base_url = 'unix:///run/user/1000/podman/podman.sock'
    podman_client.version.return_value = {
        'Components': [{'Name': 'Podman Engine'}]
    }
    podman_client.info.return_value = {'SecurityOptions': ['name=rootless']}
    with self.assertRaises(RuntimeError) as ctx:
      container_runtime.require_rootful_feature(
          'Legacy hwsim', podman_client, alternative='Use virtual Wi-Fi.'
      )
    self.assertIn('Legacy hwsim', str(ctx.exception))
    self.assertIn('Use virtual Wi-Fi.', str(ctx.exception))

    # Legacy features fail fast in rootless mode.
    with mock.patch.dict(
        os.environ, {'CIRQUE_CONTAINER_RUNTIME': 'podman'}, clear=True
    ):
      with mock.patch('os.geteuid', return_value=1000):
        with self.assertRaises(RuntimeError):
          BlueToothCapability(use_virtual_bt_tcp=False)
        with self.assertRaises(RuntimeError):
          WiFiCapability(use_virtual_wifi_tcp=False)
        with self.assertRaises(RuntimeError):
          HomeLan('test_ipvlan', docker_client=podman_client)
        bridge = EthBridge(
            'br0',
            0,
            ipaddress.IPv4Network('10.200.0.0/24'),
            ipaddress.IPv6Network('fd00:1::/64'),
        )
        with self.assertRaises(RuntimeError):
          bridge.open()
        ns = IpNameSpace(bridge)
        with self.assertRaises(RuntimeError):
          ns.open()


class LeastPrivilegeAndPhase3Test(unittest.TestCase):

  def setUp(self):
    super().setUp()
    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)

  def test_dockernode_merges_cap_add_and_drops_sys_time(self):
    client = mock.MagicMock()
    client.containers.run.return_value = mock.MagicMock()

    cap = mock.MagicMock()
    cap.name = 'DummyCap'
    cap.get_docker_run_args.return_value = {
        'cap_add': ['NET_RAW', 'NET_ADMIN'],
        'volumes': ['/a:/a'],
        'environment': {'FOO': '1'},
    }
    node = DockerNode(client, 'generic_node_image', capabilities=[cap])
    with mock.patch.dict(os.environ, {}, clear=True):
      node.run(stdin_open=True, cap_add=['NET_ADMIN'], environment={'BAR': '2'})

    run_kwargs = client.containers.run.call_args[1]
    self.assertNotIn('privileged', run_kwargs)
    self.assertNotIn('SYS_TIME', run_kwargs['cap_add'])
    self.assertEqual(run_kwargs['cap_add'], ['NET_RAW', 'NET_ADMIN'])
    self.assertEqual(run_kwargs['environment'], {'BAR': '2', 'FOO': '1'})
    self.assertTrue(run_kwargs['stdin_open'])
    self.assertFalse(hasattr(DockerNode, '_ephemeral_udp_guard_so_path'))

  def test_capabilities_least_privilege_and_deduplicated_mounts(self):
    with tempfile.TemporaryDirectory() as tmp:
      host_dir = os.path.join(tmp, 'host')
      os.makedirs(host_dir, exist_ok=True)
      cert_file = os.path.join(tmp, 'cert')
      with open(cert_file, 'w', encoding='utf-8') as f:
        f.write('cert')
      with mock.patch.dict(os.environ, {}, clear=True):
        mount_cap = MountCapability([(host_dir, '/guest')])
        mount_args = mount_cap.get_docker_run_args(None)
        self.assertNotIn('privileged', mount_args)

        weave_args = WeaveCapability(cert_file).get_docker_run_args(None)
        self.assertNotIn('privileged', weave_args)
        self.assertEqual(weave_args['cap_add'], ['NET_ADMIN'])

        with mock.patch(
            'cirque.capabilities.threadcapability.ThreadSimPipe'
        ) as pipe_cls:
          pipe_cls.return_value.pipe_path_for_user = '/dev/pts/42'
          tcap = ThreadCapability(1, 0)
          targs = tcap.get_docker_run_args(None)
        self.assertNotIn('privileged', targs)
        self.assertEqual(targs['devices'], ['/dev/net/tun:/dev/net/tun'])
        self.assertEqual(targs['volumes'], ['/dev/pts/42:/dev/ttyUSB0'])
        self.assertEqual(targs['cap_add'], ['NET_ADMIN', 'NET_RAW'])

        net_cap = DockerNetworkCapability('lan0', 'ipv6')
        with mock.patch.object(
            PcapCapability, 'get_active_pcap_dir', return_value='/tmp/pcaps'
        ):
          nargs = net_cap.get_docker_run_args(None)
        self.assertEqual(nargs.get('cap_add'), ['NET_RAW'])

      with mock.patch.dict(
          os.environ, {'CIRQUE_PRIVILEGED_CONTAINERS': '1'}, clear=True
      ):
        self.assertTrue(
            MountCapability([(host_dir, '/b')]).get_docker_run_args(None).get(
                'privileged'
            )
        )

  def test_rootless_netns_iptables_and_lan_access(self):
    logger = mock.MagicMock()
    with mock.patch.object(
        utils, 'host_run', return_value=Return(0, b'', b'')
    ) as mock_run:
      utils.manipulate_iptable_src_dst_rule(
          logger,
          '10.10.0.2',
          '10.10.0.0/24',
          'ACCEPT',
          add=True,
          rootless_netns=True,
      )
    mock_run.assert_called_once_with(
        logger,
        [
            'podman',
            'unshare',
            '--rootless-netns',
            'iptables',
            '-I',
            'FORWARD',
            '-s',
            '10.10.0.2',
            '-d',
            '10.10.0.0/24',
            '-j',
            'ACCEPT',
        ],
    )

    fake_lan = mock.MagicMock()
    fake_lan.subnet = '10.10.0.0/24'
    fake_lan.is_rootless = True
    fake_node = mock.MagicMock()
    fake_node.description = {'ipv4_addr': '10.10.0.5'}
    lan_cap = LanAccessCapability(fake_lan)
    with mock.patch(
        'cirque.capabilities.lanaccesscapability.'
        'manipulate_iptable_src_dst_rule'
    ) as mock_ipt:
      lan_cap.enable_capability(fake_node)
      lan_cap.disable_capability(fake_node)
    self.assertEqual(mock_ipt.call_count, 4)
    for call in mock_ipt.call_args_list:
      self.assertTrue(call.kwargs.get('rootless_netns'))

  def test_create_container_client_missing_docker_sdk_raises_import_error(self):
    with mock.patch.object(container_runtime, 'docker', None):
      with self.assertRaisesRegex(ImportError, 'docker Python package'):
        container_runtime.create_container_client()

  def test_legacy_wifi_and_bt_fail_fast_on_auto_podman_fallback(self):
    rootless_client = mock.MagicMock()
    rootless_client.api.base_url = 'unix:///run/user/1000/podman/podman.sock'
    rootless_client.version.return_value = {'Platform': {'Name': 'Podman'}}
    rootless_client.info.return_value = {'SecurityOptions': ['name=rootless']}
    fake_node = mock.MagicMock()
    fake_node._client = rootless_client

    with mock.patch.dict(os.environ, {'CIRQUE_CONTAINER_RUNTIME': 'auto'}):
      wifi = WiFiCapability.__new__(WiFiCapability)
      wifi.use_virtual_wifi_tcp = False
      with self.assertRaisesRegex(RuntimeError, 'Legacy Wi-Fi'):
        wifi.get_docker_run_args(fake_node)
      with self.assertRaisesRegex(RuntimeError, 'Legacy Wi-Fi'):
        wifi.enable_capability(fake_node)

      bt = BlueToothCapability.__new__(BlueToothCapability)
      bt.use_virtual_bt_tcp = False
      bt.ble_adapt = 'hci0'
      bt.ble_adapt_id = 0
      with self.assertRaisesRegex(RuntimeError, 'Legacy Bluetooth'):
        bt.get_docker_run_args(fake_node)
      with self.assertRaisesRegex(RuntimeError, 'Legacy Bluetooth'):
        bt.enable_capability(fake_node)

  def test_wifi_capability_promote_secondaries_least_privilege(self):
    wifi = WiFiCapability.__new__(WiFiCapability)
    wifi.use_virtual_wifi_tcp = True
    wifi.virtual_wifi_host = '127.0.0.1'
    wifi.station_id = 'wifi0'
    wifi.mac_addr = '02:00:00:00:02:01'
    wifi.ipv4_addr = '10.0.1.11'
    wifi.ipv6_addr = ''
    wifi.control_port = 1
    wifi.mgmt_port = 2
    wifi.data_port = 3
    wifi.is_ap = False
    with (
        mock.patch.dict(os.environ, {}, clear=True),
        mock.patch.object(WiFiCapability, '_SHARED_DOCKER_MANAGER', None),
    ):
      args = wifi.get_docker_run_args(mock.MagicMock(capabilities=[]))
    self.assertNotIn('privileged', args)
    self.assertEqual(args['cap_add'], ['NET_ADMIN', 'NET_RAW'])
    self.assertEqual(
        args['sysctls']['net.ipv4.conf.all.promote_secondaries'], 1
    )
    self.assertEqual(
        args['sysctls']['net.ipv4.conf.default.promote_secondaries'], 1
    )

  def test_dockernode_and_wifiapnode_stop_resilient_to_netns_500(self):
    from cirque.nodes.wifiapnode import WiFiAPNode

    node = DockerNode.__new__(DockerNode)
    node.capabilities = []
    node.logger = mock.MagicMock()
    container = mock.MagicMock()
    container.stop.side_effect = RuntimeError(
        'rootless netns: kill network process: permission denied'
    )
    node.container = container
    node.stop()
    container.remove.assert_called_once_with(force=True)
    self.assertIsNone(node.container)

    ap = WiFiAPNode.__new__(WiFiAPNode)
    ap.logger = mock.MagicMock()
    ap._teardown = mock.MagicMock()
    ap_container = mock.MagicMock()
    ap_container.stop.side_effect = RuntimeError(
        'rootless netns: kill network process: permission denied'
    )
    ap.container = ap_container
    ap.stop()
    ap_container.remove.assert_called_once_with(force=True)
    self.assertIsNone(ap.container)

  def test_homelan_close_removes_network_when_subnet_is_none(self):
    lan = HomeLan.__new__(HomeLan)
    lan._HomeLan__name = 'orphan_lan'
    lan._HomeLan__ipv6 = False
    lan._client = mock.MagicMock()
    lan._network = mock.MagicMock()
    lan._runtime = container_runtime.ContainerRuntimeInfo(
        runtime='podman', is_podman=True, is_rootless=True, cli='podman'
    )
    lan._netavark_isolated = False
    lan.logger = mock.MagicMock()
    lan.subnet = None
    lan.gateway = None
    net_ref = lan._network
    lan.close()
    net_ref.remove.assert_called_once_with()
    self.assertIsNone(lan._network)

  def test_docker_transport_chmod_warning_logged(self):
    from cirque.common import docker_transport

    with tempfile.TemporaryDirectory() as tmp:
      dbus_dir = os.path.join(tmp, 'station0', 'dbus')
      with (
          mock.patch('os.chmod', side_effect=OSError('EPERM')),
          mock.patch.object(docker_transport.logger, 'warning') as mock_warn,
      ):
        docker_transport.ensure_dbus_system_local_conf(tmp)
        docker_transport.prepare_container_dbus_dir(dbus_dir)
      self.assertGreaterEqual(mock_warn.call_count, 2)

  def test_dbus_system_local_conf_mounted_only_in_rootless_runtime(self):
    rootful_client = mock.MagicMock()
    rootful_client.api.base_url = 'http+docker://localhost'
    rootful_client.version.return_value = {
        'Platform': {'Name': 'Docker Engine'}
    }
    rootful_client.info.return_value = {'SecurityOptions': ['name=apparmor']}
    rootful_node = SimpleNamespace(
        _client=rootful_client, capabilities=[], type='generic'
    )

    rootless_client = mock.MagicMock()
    rootless_client.api.base_url = 'unix:///run/user/1000/podman/podman.sock'
    rootless_node = SimpleNamespace(
        _client=rootless_client, capabilities=[], type='generic'
    )

    with tempfile.TemporaryDirectory() as tmp:
      bt_mgr = SimpleNamespace(
          runtime_dir=tmp,
          bin_dir=os.path.join(tmp, 'bin'),
          org_bluez_conf_path=os.path.join(tmp, 'org.bluez.conf'),
          hciconfig_path=os.path.join(tmp, 'hciconfig'),
          get_container_dbus_dir=lambda adapt: os.path.join(tmp, adapt, 'dbus'),
      )
      bt = BlueToothCapability.__new__(BlueToothCapability)
      bt.use_virtual_bt_tcp = True
      bt.ble_adapt = 'hci0'
      bt.ble_adapt_id = 0
      bt.virtual_bt_host = '127.0.0.1'
      bt.control_port = 1
      bt.hci_port = 2
      bt.dedicated_hci_port = 3
      bt.phy_port = 4
      bt.bd_addr = '00:11:22:33:44:55'

      wifi_mgr = SimpleNamespace(
          runtime_dir=tmp,
          bin_dir=os.path.join(tmp, 'bin'),
          wpa_conf_path=os.path.join(tmp, 'wpa.conf'),
          iwlist_path=os.path.join(tmp, 'iwlist'),
          get_container_dbus_dir=lambda sid: os.path.join(tmp, sid, 'dbus'),
      )
      wifi = WiFiCapability.__new__(WiFiCapability)
      wifi.use_virtual_wifi_tcp = True
      wifi.virtual_wifi_host = '127.0.0.1'
      wifi.station_id = 'wifi0'
      wifi.mac_addr = '02:00:00:00:02:01'
      wifi.ipv4_addr = '10.0.1.11'
      wifi.ipv6_addr = ''
      wifi.control_port = 1
      wifi.mgmt_port = 2
      wifi.data_port = 3
      wifi.is_ap = False

      with (
          mock.patch.dict(os.environ, {}, clear=True),
          mock.patch.object(
              BlueToothCapability, '_SHARED_DOCKER_MANAGER', bt_mgr
          ),
          mock.patch.object(
              WiFiCapability, '_SHARED_DOCKER_MANAGER', wifi_mgr
          ),
      ):
        bt_rootful_vols = bt.get_docker_run_args(rootful_node)['volumes']
        wifi_rootful_vols = wifi.get_docker_run_args(rootful_node)['volumes']
        self.assertFalse(
            any('/etc/dbus-1/system-local.conf' in v for v in bt_rootful_vols)
        )
        self.assertFalse(
            any('/etc/dbus-1/system-local.conf' in v for v in wifi_rootful_vols)
        )

        bt_rootless_vols = bt.get_docker_run_args(rootless_node)['volumes']
        wifi_rootless_vols = wifi.get_docker_run_args(rootless_node)['volumes']
        expected_mount = (
            f'{os.path.join(tmp, "dbus_system_local.conf")}:'
            '/etc/dbus-1/system-local.conf:ro'
        )
        self.assertIn(expected_mount, bt_rootless_vols)
        self.assertIn(expected_mount, wifi_rootless_vols)


if __name__ == '__main__':
  unittest.main()
