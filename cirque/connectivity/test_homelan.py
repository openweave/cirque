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

"""Hermetic unit tests for HomeLan docker network gateway handling."""

import ipaddress
import json
import unittest
from unittest import mock

from cirque.common.utils import Return
from cirque.connectivity import homelan


def _inspect_payload(ipam_configs):
  return json.dumps([{'IPAM': {'Config': ipam_configs}}]).encode()


class HomeLanGatewayTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.commands = []
    self.inspect_configs = []
    host_run_patcher = mock.patch.object(
        homelan, 'host_run', side_effect=self._fake_host_run)
    self.mock_host_run = host_run_patcher.start()
    self.addCleanup(host_run_patcher.stop)
    iptable_patcher = mock.patch.object(homelan,
                                        'manipulate_iptable_src_dst_rule')
    self.mock_iptable = iptable_patcher.start()
    self.addCleanup(iptable_patcher.stop)

  def _fake_host_run(self, logger, cmd, *args, **kwargs):
    del logger, args, kwargs  # Unused.
    self.commands.append(cmd)
    if isinstance(cmd, list) and cmd[:3] == ['docker', 'network', 'inspect']:
      return Return(0, _inspect_payload(self.inspect_configs), b'')
    return Return(0, b'', b'')

  def _make_lan(self, *args, **kwargs):
    lan = homelan.HomeLan(*args, **kwargs)
    # Close while host_run is still patched so __del__ never touches the host.
    self.addCleanup(lan.close)
    return lan

  def _create_cmd(self):
    return next(c for c in self.commands
                if isinstance(c, list) and c[:3] == ['docker', 'network',
                                                     'create'])

  def test_external_lan_without_inspect_gateway_derives_gateway(self):
    # Some Docker engines (e.g. GitHub Actions runners) omit `Gateway` from
    # `docker network inspect` IPAM config when `--subnet` is passed alone.
    self.inspect_configs = [{'Subnet': '10.148.53.0/24'}]

    lan = self._make_lan('home_test_external')

    self.assertEqual(lan.subnet, '10.148.53.0/24')
    self.assertEqual(lan.gateway, '10.148.53.1')
    self.assertEqual(self.mock_iptable.call_count, 3)
    for call in self.mock_iptable.call_args_list:
      _, src, dst, _ = call.args
      self.assertIsNotNone(src)
      self.assertIsNotNone(dst)
    self.mock_iptable.assert_any_call(lan.logger, '10.148.53.1',
                                      '10.148.53.0/24', 'ACCEPT')
    self.mock_iptable.assert_any_call(lan.logger, '10.148.53.0/24',
                                      '10.148.53.1', 'ACCEPT')

  def test_create_cmd_passes_gateway_matching_subnet(self):
    self.inspect_configs = [{'Subnet': '10.148.53.0/24'}]

    self._make_lan('home_test_cmd')

    cmd = self._create_cmd()
    subnets = [a.split('=', 1)[1] for a in cmd if a.startswith('--subnet=')]
    gateways = [a.split('=', 1)[1] for a in cmd if a.startswith('--gateway=')]
    self.assertEqual(len(subnets), 1)
    self.assertEqual(len(gateways), 1)
    network = ipaddress.ip_network(subnets[0])
    self.assertEqual(ipaddress.ip_address(gateways[0]),
                     network.network_address + 1)

  def test_ipv6_create_cmd_passes_gateway_for_each_subnet(self):
    self.inspect_configs = [{'Subnet': '10.148.53.0/24'},
                            {'Subnet': homelan.IPV6_SUBNET}]

    lan = self._make_lan('home_test_ipv6', ipv6=True)

    cmd = self._create_cmd()
    subnets = [a.split('=', 1)[1] for a in cmd if a.startswith('--subnet=')]
    gateways = [a.split('=', 1)[1] for a in cmd if a.startswith('--gateway=')]
    self.assertEqual(len(subnets), 2)
    self.assertEqual(len(gateways), 2)
    for subnet in subnets:
      network = ipaddress.ip_network(subnet)
      self.assertTrue(
          any(ipaddress.ip_address(gw) in network for gw in gateways))
    self.assertEqual(lan.subnet, homelan.IPV6_SUBNET)
    self.assertEqual(lan.gateway, '2001:470:9a1a::1')

  def test_inspect_gateway_is_preserved_when_present(self):
    self.inspect_configs = [{'Subnet': '10.148.53.0/24',
                             'Gateway': '10.148.53.254'}]

    lan = self._make_lan('home_test_preserve')

    self.assertEqual(lan.gateway, '10.148.53.254')

  def test_internal_lan_without_inspect_gateway_derives_gateway(self):
    self.inspect_configs = [{'Subnet': '172.30.0.0/16'}]

    lan = self._make_lan('home_test_internal', internal=True)

    self.assertNotIn('--gateway', ' '.join(self._create_cmd()))
    self.assertEqual(lan.gateway, '172.30.0.1')
    for call in self.mock_iptable.call_args_list:
      self.assertNotIn(None, call.args)

  def test_ipv6_close_deletes_only_instance_nat_rule_without_flushing(self):
    self.inspect_configs = [
        {'Subnet': '10.148.53.0/24'},
        {'Subnet': homelan.IPV6_SUBNET},
    ]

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

    def retry_host_run(logger, cmd, *args, **kwargs):
      del logger, args, kwargs
      self.commands.append(cmd)
      if isinstance(cmd, list) and cmd[:3] == ['docker', 'network', 'create']:
        create_attempts['count'] += 1
        if create_attempts['count'] == 1:
          return Return(1, b'', b'Pool overlaps with other one')
        return Return(0, b'', b'')
      if isinstance(cmd, list) and cmd[:3] == ['docker', 'network', 'inspect']:
        # Return the fallback subnet from the second create command.
        last_create = [
            c for c in self.commands
            if isinstance(c, list) and c[:3] == ['docker', 'network', 'create']
        ][-1]
        v6_sub = [
            a.split('=', 1)[1]
            for a in last_create
            if a.startswith('--subnet=') and ':' in a
        ][0]
        return Return(0, _inspect_payload([{'Subnet': v6_sub}]), b'')
      return Return(0, b'', b'')

    self.mock_host_run.side_effect = retry_host_run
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
    self.inspect_configs = [
        {'Subnet': '192.168.50.0/24', 'Gateway': '192.168.50.1'}
    ]

    def ipvlan_host_run(logger, cmd, *args, **kwargs):
      del logger, args, kwargs
      self.commands.append(cmd)
      if cmd == ['ip', 'route', 'show', 'default']:
        return Return(0, route_out, b'')
      if cmd == ['ip', 'addr', 'show', 'eth0']:
        return Return(0, addr_out, b'')
      if isinstance(cmd, list) and cmd[:3] == ['docker', 'network', 'inspect']:
        return Return(0, _inspect_payload(self.inspect_configs), b'')
      return Return(0, b'', b'')

    self.mock_host_run.side_effect = ipvlan_host_run
    lan = self._make_lan('home_test_ipvlan')

    for cmd in self.commands:
      self.assertIsInstance(cmd, list)
    self.assertIn(['ip', 'route', 'show', 'default'], self.commands)
    self.assertIn(['ip', 'addr', 'show', 'eth0'], self.commands)
    self.assertIn(
        [
            'docker', 'network', 'create', '-d', 'ipvlan',
            '--subnet=192.168.50.0/24', '--gateway=192.168.50.1',
            '-o', 'parent=eth0', 'home_test_ipvlan',
        ],
        self.commands,
    )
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
    self.assertIsNone(lan.subnet)


if __name__ == '__main__':
  unittest.main()
