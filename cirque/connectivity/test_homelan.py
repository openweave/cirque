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

"""Hermetic unit tests for HomeLan network API and Docker/Podman handling."""

import gc
import ipaddress
import os
import subprocess
import unittest
from unittest import mock

from cirque.common import container_runtime
from cirque.common.utils import Return
from cirque.connectivity import homelan


class HomeLanGatewayTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)
    self.commands = []
    self.subprocess_calls = []
    self.create_calls = []
    self.inspect_attrs = {}
    self.mock_network = mock.MagicMock()
    self.mock_network.attrs = {}
    self.mock_client = mock.MagicMock()
    self.mock_client.api.base_url = 'http+docker://localhost'
    self.mock_client.version.return_value = {
        'Components': [{'Name': 'Engine', 'Version': '29.8.0'}]
    }
    self.mock_client.info.return_value = {
        'SecurityOptions': ['name=apparmor'],
    }
    self.mock_client.networks.create.side_effect = self._fake_create
    self.mock_client.networks.get.return_value = self.mock_network

    host_run_patcher = mock.patch.object(
        homelan, 'host_run', side_effect=self._fake_host_run)
    self.mock_host_run = host_run_patcher.start()
    self.addCleanup(host_run_patcher.stop)
    self._real_subprocess_run = subprocess.run
    subprocess_patcher = mock.patch.object(
        homelan.subprocess, 'run', side_effect=self._fake_subprocess_run)
    self.mock_subprocess_run = subprocess_patcher.start()
    self.addCleanup(subprocess_patcher.stop)
    iptable_patcher = mock.patch.object(homelan,
                                        'manipulate_iptable_src_dst_rule')
    self.mock_iptable = iptable_patcher.start()
    self.addCleanup(iptable_patcher.stop)

  def _fake_create(self, name, **kwargs):
    self.create_calls.append((name, kwargs))
    self.mock_network.attrs = dict(self.inspect_attrs)
    return self.mock_network

  def _fake_host_run(self, logger, cmd, *args, **kwargs):
    del logger, args, kwargs  # Unused.
    self.commands.append(cmd)
    return Return(0, b'', b'')

  def _fake_subprocess_run(self, cmd, *args, **kwargs):
    del args, kwargs  # Unused.
    self.subprocess_calls.append(cmd)
    return subprocess.CompletedProcess(cmd, 0, b'', b'')

  def _make_lan(self, *args, **kwargs):
    kwargs.setdefault('docker_client', self.mock_client)
    lan = homelan.HomeLan(*args, **kwargs)
    self.addCleanup(lan.close)
    return lan

  def _set_podman_rootless(self):
    self.mock_client.api.base_url = 'unix:///run/user/1000/podman/podman.sock'
    self.mock_client.version.return_value = {
        'Components': [{'Name': 'Podman Engine', 'Version': '5.8.6'}]
    }
    self.mock_client.info.return_value = {
        'SecurityOptions': ['name=rootless'],
    }

  def test_external_lan_without_inspect_gateway_derives_gateway(self):
    self.inspect_attrs = {'IPAM': {'Config': [{'Subnet': '10.148.53.0/24'}]}}

    lan = self._make_lan('home_test_external')

    self.assertEqual(lan.subnet, '10.148.53.0/24')
    self.assertEqual(lan.gateway, '10.148.53.1')
    self.assertEqual(self.mock_iptable.call_count, 3)
    for call in self.mock_iptable.call_args_list:
      _, src, dst, _ = call.args
      self.assertIsNotNone(src)
      self.assertIsNotNone(dst)
      self.assertFalse(call.kwargs.get('rootless_netns'))
    self.mock_iptable.assert_any_call(
        lan.logger, '10.148.53.1', '10.148.53.0/24', 'ACCEPT',
        rootless_netns=False)
    self.mock_iptable.assert_any_call(
        lan.logger, '10.148.53.0/24', '10.148.53.1', 'ACCEPT',
        rootless_netns=False)

  def test_create_passes_gateway_matching_subnet(self):
    self.inspect_attrs = {'IPAM': {'Config': [{'Subnet': '10.148.53.0/24'}]}}

    self._make_lan('home_test_cmd')

    _, kwargs = self.create_calls[0]
    pools = kwargs['ipam']['Config']
    self.assertEqual(len(pools), 1)
    network = ipaddress.ip_network(pools[0]['Subnet'])
    self.assertEqual(ipaddress.ip_address(pools[0]['Gateway']),
                     network.network_address + 1)

  def test_ipv6_create_passes_dual_stack_pools_and_gateways(self):
    self.inspect_attrs = {
        'IPAM': {
            'Config': [
                {'Subnet': '10.148.53.0/24'},
                {'Subnet': homelan.IPV6_SUBNET},
            ]
        }
    }

    lan = self._make_lan('home_test_ipv6', ipv6=True)

    _, kwargs = self.create_calls[0]
    self.assertTrue(kwargs.get('enable_ipv6'))
    pools = kwargs['ipam']['Config']
    self.assertEqual(len(pools), 2)
    for pool in pools:
      network = ipaddress.ip_network(pool['Subnet'])
      self.assertIn(ipaddress.ip_address(pool['Gateway']), network)
    self.assertEqual(lan.subnet, homelan.IPV6_SUBNET)
    self.assertEqual(lan.gateway, '2001:470:9a1a::1')

  def test_inspect_gateway_is_preserved_when_present(self):
    self.inspect_attrs = {
        'IPAM': {
            'Config': [{'Subnet': '10.148.53.0/24', 'Gateway': '10.148.53.254'}]
        }
    }

    lan = self._make_lan('home_test_preserve')

    self.assertEqual(lan.gateway, '10.148.53.254')

  def test_internal_lan_without_inspect_gateway_derives_gateway(self):
    self.inspect_attrs = {'IPAM': {'Config': [{'Subnet': '172.30.0.0/16'}]}}

    lan = self._make_lan('home_test_internal', internal=True)

    _, kwargs = self.create_calls[0]
    self.assertTrue(kwargs.get('internal'))
    self.assertNotIn('ipam', kwargs)
    self.assertEqual(lan.gateway, '172.30.0.1')
    for call in self.mock_iptable.call_args_list:
      self.assertNotIn(None, call.args)

  def test_ipv6_close_deletes_only_instance_nat_rule_without_flushing(self):
    self.inspect_attrs = {
        'IPAM': {
            'Config': [
                {'Subnet': '10.148.53.0/24'},
                {'Subnet': homelan.IPV6_SUBNET},
            ]
        }
    }

    lan = self._make_lan('home_test_ipv6_targeted', ipv6=True)
    add_cmd = [
        'ip6tables', '-t', 'nat', '-A', 'POSTROUTING',
        '-s', homelan.IPV6_SUBNET, '!', '-o', 'docker0', '-j', 'MASQUERADE',
    ]
    self.assertIn(add_cmd, self.commands)

    lan.close()
    del_cmd = [
        'ip6tables', '-t', 'nat', '-D', 'POSTROUTING',
        '-s', homelan.IPV6_SUBNET, '!', '-o', 'docker0', '-j', 'MASQUERADE',
    ]
    self.assertIn(del_cmd, self.commands)
    for cmd in self.commands:
      self.assertIsInstance(cmd, list)
      self.assertNotIn('-F', cmd)

  def test_ipv6_retry_fallback_subnet_deleted_on_close(self):
    create_attempts = {'count': 0}

    def retry_create(name, **kwargs):
      self.create_calls.append((name, kwargs))
      create_attempts['count'] += 1
      if create_attempts['count'] == 1:
        raise RuntimeError('Pool overlaps with other one')
      pools = kwargs['ipam']['Config']
      v6_sub = [p['Subnet'] for p in pools if ':' in p['Subnet']][0]
      self.mock_network.attrs = {'IPAM': {'Config': [{'Subnet': v6_sub}]}}
      return self.mock_network

    self.mock_client.networks.create.side_effect = retry_create
    lan = self._make_lan('home_test_ipv6_retry', ipv6=True)
    self.assertTrue(lan.subnet.startswith('fd00:c17c:'))
    added_subnet = lan.subnet

    lan.close()
    self.assertIn(
        [
            'ip6tables', '-t', 'nat', '-A', 'POSTROUTING',
            '-s', added_subnet, '!', '-o', 'docker0', '-j', 'MASQUERADE',
        ],
        self.commands,
    )
    self.assertIn(
        [
            'ip6tables', '-t', 'nat', '-D', 'POSTROUTING',
            '-s', added_subnet, '!', '-o', 'docker0', '-j', 'MASQUERADE',
        ],
        self.commands,
    )

  def test_create_ipvlan_network_uses_argv_lists_and_python_parsing(self):
    route_out = (
        b'default via 192.168.50.1 dev eth0 proto dhcp src 192.168.50.42 metric 100\n'
    )
    addr_out = (
        b'2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n'
        b'    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff\n'
        b'    inet 192.168.50.42/24 brd 192.168.50.255 scope global eth0\n'
        b'    inet6 fe80::1/64 scope link\n'
    )
    self.inspect_attrs = {
        'IPAM': {
            'Config': [{'Subnet': '192.168.50.0/24', 'Gateway': '192.168.50.1'}]
        }
    }

    def ipvlan_host_run(logger, cmd, *args, **kwargs):
      del logger, args, kwargs
      self.commands.append(cmd)
      if cmd == ['ip', 'route', 'show', 'default']:
        return Return(0, route_out, b'')
      if cmd == ['ip', 'addr', 'show', 'eth0']:
        return Return(0, addr_out, b'')
      return Return(0, b'', b'')

    self.mock_host_run.side_effect = ipvlan_host_run
    lan = self._make_lan('home_test_ipvlan')

    for cmd in self.commands:
      self.assertIsInstance(cmd, list)
    self.assertIn(['ip', 'route', 'show', 'default'], self.commands)
    self.assertIn(['ip', 'addr', 'show', 'eth0'], self.commands)
    name, kwargs = self.create_calls[0]
    self.assertEqual(name, 'home_test_ipvlan')
    self.assertEqual(kwargs['driver'], 'ipvlan')
    self.assertEqual(kwargs['options'], {'parent': 'eth0'})
    self.assertEqual(len(kwargs['ipam']['Config']), 1)
    self.assertEqual(kwargs['ipam']['Config'][0]['Subnet'], '192.168.50.0/24')
    self.assertEqual(kwargs['ipam']['Config'][0]['Gateway'], '192.168.50.1')
    self.assertEqual(lan.subnet, '192.168.50.0/24')
    self.assertEqual(lan.gateway, '192.168.50.1')

  def test_create_ipvlan_network_aborts_cleanly_when_route_lookup_fails(self):
    def fail_route(logger, cmd, *args, **kwargs):
      del logger, args, kwargs
      self.commands.append(cmd)
      return Return(1, b'', b'RTNETLINK answers: Network is unreachable')

    self.mock_host_run.side_effect = fail_route
    lan = self._make_lan('home_bad_ipvlan')

    self.assertEqual(self.commands, [['ip', 'route', 'show', 'default']])
    self.assertEqual(self.create_calls, [])
    self.assertIsNone(lan.subnet)

  def test_rootless_podman_skips_host_ip6tables_and_disables_snooping(self):
    self._set_podman_rootless()
    self.inspect_attrs = {
        'Options': {'com.docker.network.bridge.name': 'podman1'},
        'subnets': [
            {'subnet': '10.148.53.0/24', 'gateway': '10.148.53.1'},
            {'subnet': homelan.IPV6_SUBNET, 'gateway': homelan.IPV6_GATEWAY},
        ],
    }

    lan = self._make_lan('home_podman_ipv6', ipv6=True)

    self.assertTrue(lan.is_podman)
    self.assertTrue(lan.is_rootless)
    self.assertEqual(lan.subnet, homelan.IPV6_SUBNET)
    self.assertEqual(lan.gateway, homelan.IPV6_GATEWAY)
    # Never invokes host ip6tables in rootless mode.
    self.assertFalse(
        any('ip6tables' in str(c) for c in self.commands)
    )
    # Disables multicast_snooping inside rootless-netns via direct argv.
    snooping_cmds = [
        c for c in self.subprocess_calls
        if isinstance(c, list)
        and c[:5] == ['podman', 'unshare', '--rootless-netns', 'sh', '-c']
    ]
    self.assertEqual(len(snooping_cmds), 1)
    argv = snooping_cmds[0]
    self.assertEqual(argv[6:], ['_', 'podman1'])
    self.assertIn('multicast_snooping', argv[5])
    # Verify sh -c script syntax directly with real /bin/sh -n.
    syntax_check = self._real_subprocess_run(
        ['sh', '-n', '-c', argv[5]],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    self.assertEqual(syntax_check.returncode, 0, syntax_check.stderr)

    lan.close()
    self.mock_network.remove.assert_called_once()
    self.assertFalse(
        any('ip6tables' in str(c) for c in self.commands)
    )

  def test_rootless_podman_netavark_isolate_option(self):
    self._set_podman_rootless()
    self.inspect_attrs = {'IPAM': {'Config': [{'Subnet': '10.148.53.0/24'}]}}

    with mock.patch.dict(os.environ, {'CIRQUE_PODMAN_NETAVARK_ISOLATE': '1'}):
      lan = self._make_lan('home_podman_iso')

    _, kwargs = self.create_calls[0]
    self.assertEqual(kwargs.get('options'), {'isolate': 'true'})
    self.assertEqual(self.mock_iptable.call_count, 0)
    lan.close()
    self.assertEqual(self.mock_iptable.call_count, 0)

  def test_rootless_podman_ipv4_batches_snooping_and_iptables(self):
    self._set_podman_rootless()
    self.inspect_attrs = {
        'Options': {'com.docker.network.bridge.name': 'podman2'},
        'subnets': [
            {'subnet': '10.148.53.0/24', 'gateway': '10.148.53.1'},
        ],
    }

    lan = self._make_lan('home_podman_ipv4')
    # Setup should use one podman unshare invocation for snooping + 3 rules.
    self.assertEqual(len(self.subprocess_calls), 1)
    self.assertEqual(self.mock_iptable.call_count, 0)
    setup_cmd = self.subprocess_calls[0]
    self.assertEqual(
        setup_cmd[:5], ['podman', 'unshare', '--rootless-netns', 'sh', '-c']
    )
    self.assertEqual(
        setup_cmd[6:], ['_', '-I', '10.148.53.0/24', '10.148.53.1', 'podman2']
    )
    script = setup_cmd[5]
    self.assertIn('multicast_snooping', script)
    drop_idx = script.index('-j DROP')
    accept1_idx = script.index('-s "$3" -d "$2" -j ACCEPT')
    accept2_idx = script.index('-s "$2" -d "$3" -j ACCEPT')
    self.assertLess(drop_idx, accept1_idx)
    self.assertLess(accept1_idx, accept2_idx)
    syntax_check = self._real_subprocess_run(
        ['sh', '-n', '-c', script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    self.assertEqual(syntax_check.returncode, 0, syntax_check.stderr)

    lan.close()
    # Teardown should use a single podman unshare invocation for -D rules.
    self.assertEqual(len(self.subprocess_calls), 2)
    teardown_cmd = self.subprocess_calls[1]
    self.assertEqual(
        teardown_cmd[:5],
        ['podman', 'unshare', '--rootless-netns', 'sh', '-c'],
    )
    self.assertEqual(
        teardown_cmd[6:], ['_', '-D', '10.148.53.0/24', '10.148.53.1']
    )
    self.assertNotIn('multicast_snooping', teardown_cmd[5])

  def test_init_failure_before_runtime_does_not_raise_in_close_or_del(self):
    """Partial __init__ failure leaves safe defaults for close()/__del__()."""
    with mock.patch.object(
        homelan, 'create_container_client', side_effect=RuntimeError('no cli')
    ):
      partial_client = homelan.HomeLan.__new__(homelan.HomeLan)
      with self.assertRaises(RuntimeError):
        partial_client.__init__('home_fail_client')
      self.assertIsNone(partial_client._client)
      self.assertIsNone(partial_client._runtime)
      partial_client.close()
      del partial_client
      gc.collect()

    with mock.patch.object(
        homelan, 'detect_runtime', side_effect=RuntimeError('bad runtime')
    ):
      partial_rt = homelan.HomeLan.__new__(homelan.HomeLan)
      with self.assertRaises(RuntimeError):
        partial_rt.__init__('home_fail_rt', docker_client=self.mock_client)
      self.assertIsNone(partial_rt._runtime)
      self.assertIsNone(partial_rt._network)
      # Even if subnet was set before runtime failure, close() guards _runtime.
      partial_rt.subnet = '10.148.53.0/24'
      partial_rt.close()
      self.assertIsNone(partial_rt.subnet)
      del partial_rt
      gc.collect()


if __name__ == '__main__':
  unittest.main()
