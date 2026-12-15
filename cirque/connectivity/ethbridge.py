# Copyright 2020 Google LLC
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

from threading import Lock
import logging
import subprocess
import ipaddress

from pyroute2 import IPRoute

from cirque.common.container_runtime import require_rootful_feature

_LOGGER = logging.getLogger(__name__)


class EthBridge:

  @staticmethod
  def manage_nat_rule(network, action):
    iptable_cmd = 'iptables' if network.version == 4 else 'ip6tables'
    assert action in {'add', 'del', 'delete'}
    action_arg = '-A' if action == 'add' else '-D'
    subprocess.call([
        iptable_cmd, '-t', 'nat', action_arg, 'POSTROUTING', '-s',
        str(network), '-j', 'MASQUERADE'
    ])

  def __init__(self, bridge_name, bridge_id, ipv4_network, ipv6_network):
    self.ipv4_network = ipv4_network
    self.__ipv4_addr_gen = iter(self.ipv4_network.hosts())
    self.ipv6_network = ipv6_network
    self.__ipv6_addr_gen = iter(self.ipv6_network.hosts())
    self.__addr_mtx = Lock()
    self.ipv4_addr, self.ipv6_addr = self.get_new_device_addr()
    self.bridge_name = bridge_name
    self.bridge_id = bridge_id
    self.bridge_link_id = None
    self.ns_id = 0

  def open(self):
    require_rootful_feature(
        'EthBridge',
        alternative='Use container bridge networks (HomeLan) in rootless mode.',
    )
    link_added = False
    nat_added = []
    try:
      with IPRoute() as ipr:
        ipr.link('add', ifname=self.bridge_name, kind='bridge')
        link_added = True
        self.bridge_link_id = ipr.link_lookup(ifname=self.bridge_name)[0]
        print(self.bridge_link_id)
        ipr.addr(
            'add',
            index=self.bridge_link_id,
            address=str(self.ipv4_addr),
            prefixlen=self.ipv4_network.prefixlen)
        ipr.addr(
            'add',
            index=self.bridge_link_id,
            address=str(self.ipv6_addr),
            prefixlen=self.ipv6_network.prefixlen)
        for network in (self.ipv4_network, self.ipv6_network):
          EthBridge.manage_nat_rule(network, action='add')
          nat_added.append(network)
        ipr.link('set', index=self.bridge_link_id, state='up')
    except BaseException:
      # Undo only what this call created; a pre-existing bridge with the
      # same name (link add failed) is left untouched.
      for network in reversed(nat_added):
        try:
          EthBridge.manage_nat_rule(network, action='del')
        except Exception as exc:  # pylint: disable=broad-except
          _LOGGER.debug('NAT rule rollback failed: %s', exc)
      if link_added:
        try:
          with IPRoute() as ipr:
            ipr.link('delete', ifname=self.bridge_name)
        except Exception as exc:  # pylint: disable=broad-except
          _LOGGER.debug('Bridge rollback failed: %s', exc)
        self.bridge_link_id = None
      raise

  def get_new_device_addr(self):
    with self.__addr_mtx:
      return next(self.__ipv4_addr_gen), next(self.__ipv6_addr_gen)

  @property
  def ipv4_prefix_len(self):
    return self.ipv4_network.prefixlen

  @property
  def ipv6_prefix_len(self):
    return self.ipv6_network.prefixlen

  def get_new_ns_id(self):
    self.ns_id += 1
    return self.ns_id

  def close(self):
    if self.bridge_link_id is not None and self.bridge_name is not None:
      with IPRoute() as ipr:
        ipr.link('delete', ifname=self.bridge_name)
      self.bridge_name = None
      self.bridge_id = None
      self.bridge_link_id = None
      if self.ipv4_network is not None:
        EthBridge.manage_nat_rule(self.ipv4_network, action='del')
      if self.ipv6_network is not None:
        EthBridge.manage_nat_rule(self.ipv6_network, action='del')
    self.ipv4_network = None
    self.ipv6_network = None

  def __del__(self):
    self.close()
