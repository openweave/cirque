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

import ipaddress
import os
import random
import subprocess

from docker.types import IPAMConfig, IPAMPool

from cirque.common.cirquelog import CirqueLog
from cirque.common.container_runtime import (
    create_container_client,
    detect_runtime,
    require_rootful_feature,
)
from cirque.common.utils import host_run, manipulate_iptable_src_dst_rule

IPV6_SUBNET = "2001:470:9a1a::/48"
IPV6_GATEWAY = "2001:470:9a1a::1"


def _first_host(subnet):
  """Returns the first host address of `subnet` (Docker's default gateway)."""
  network = ipaddress.ip_network(subnet, strict=False)
  return str(network.network_address + 1)


def _parse_default_route(output):
  """Extracts (interface, gateway) from `ip route show default` output."""
  interface = ''
  gateway = ''
  for raw_line in output.splitlines():
    tokens = raw_line.split()
    if not tokens or tokens[0] != 'default':
      continue
    line_gw = ''
    line_dev = ''
    for idx, tok in enumerate(tokens):
      if tok == 'via' and idx + 1 < len(tokens):
        line_gw = tokens[idx + 1]
      elif tok == 'dev' and idx + 1 < len(tokens):
        line_dev = tokens[idx + 1]
    if line_dev and line_gw:
      return line_dev, line_gw
    if not interface and line_dev:
      interface = line_dev
    if not gateway and line_gw:
      gateway = line_gw
  return interface, gateway


def _parse_ipv4_subnet(output):
  """Extracts the primary IPv4 subnet CIDR from `ip addr show` output."""
  for raw_line in output.splitlines():
    tokens = raw_line.split()
    if len(tokens) >= 2 and tokens[0] == 'inet':
      cidr = tokens[1]
      try:
        return str(ipaddress.IPv4Network(cidr, strict=False))
      except ValueError:
        return cidr
  return ''


def _ipv6_masquerade_rule(subnet):
  """Returns the ip6tables POSTROUTING NAT rule spec for `subnet`."""
  return [
      'POSTROUTING',
      '-s',
      subnet,
      '!',
      '-o',
      'docker0',
      '-j',
      'MASQUERADE',
  ]


def _extract_ipam_configs(attrs):
  """Extracts IPAM subnet/gateway entries from Docker or Podman attrs."""
  if not isinstance(attrs, dict):
    return []
  ipam_configs = attrs.get('IPAM', {}).get('Config') or []
  if ipam_configs:
    return ipam_configs
  # Fallback for libpod-style payloads using top-level lowercase `subnets`.
  subnets = attrs.get('subnets') or []
  normalized = []
  for entry in subnets:
    if isinstance(entry, dict) and entry.get('subnet'):
      normalized.append({
          'Subnet': entry.get('subnet'),
          'Gateway': entry.get('gateway'),
      })
  return normalized


class HomeLan:

  _ipv6_nat_subnet = None

  def __init__(self, name, internal=False, ipv6=False, docker_client=None):
    self.logger = CirqueLog.get_cirque_logger('lan_{}'.format(name))
    self.__name = name
    self.__internal = internal
    self.__ipv6 = ipv6
    self._client = None
    self._runtime = None
    self._network = None
    self._bridge_interface = None
    self._netavark_isolated = False
    self.subnet = None
    self.gateway = None
    self._ipv6_nat_subnet = None
    self._client = docker_client or create_container_client()
    self._runtime = detect_runtime(self._client)
    if 'ipvlan' in self.__name:
      require_rootful_feature(
          'ipvlan network',
          self._client,
          alternative='Use standard bridge or IPv6 docker_network instead.',
      )
      self._create_ipvlan_network()
    else:
      self._create_docker_network()
      self._inspect_network_properties()
      # bypass disable mutual access for ipv4
      # in ipv6 feature.
      disable_mutual_access = (
          not self.__ipv6
          and 'ipv6' not in self.__name
          and not self._netavark_isolated
      )
      if self._runtime.is_rootless and disable_mutual_access and self.subnet:
        self._disable_container_mutual_access(disable_snooping=True)
      else:
        if self._runtime.is_rootless:
          self._disable_bridge_multicast_snooping()
        if disable_mutual_access:
          self._disable_container_mutual_access()

  @property
  def is_rootless(self):
    return self._runtime.is_rootless

  @property
  def is_podman(self):
    return self._runtime.is_podman

  def _create_docker_network(self):
    max_retries = 10
    used_subnet = IPV6_SUBNET
    last_error = None
    use_netavark_isolate = (
        self._runtime.is_podman
        and not self.__ipv6
        and 'ipv6' not in self.__name
        and os.environ.get('CIRQUE_PODMAN_NETAVARK_ISOLATE', '0').strip() == '1'
    )
    for attempt in range(max_retries):
      create_kwargs = {
          'driver': 'bridge',
          'internal': self.__internal,
      }
      if use_netavark_isolate:
        create_kwargs['options'] = {'isolate': 'true'}

      if not self.__internal:
        # Always provide a random IPv4 subnet to prevent pool exhaustion.
        v4_subnet = (
            f'10.{random.randint(100, 250)}.{random.randint(0, 250)}.0/24'
        )
        # Pin the gateway too: some Docker engines omit IPAM `Gateway`
        # from `network inspect` when only `subnet` is given.
        pools = [IPAMPool(subnet=v4_subnet, gateway=_first_host(v4_subnet))]

        if self.__ipv6:
          # Use standard IPv6 on attempt 0, random on retries.
          if attempt == 0:
            used_subnet = IPV6_SUBNET
            alt_gw = IPV6_GATEWAY
          else:
            subnet_id = random.randint(1, 0xFFFF)
            used_subnet = f'fd00:c17c:{subnet_id:04x}::/64'
            alt_gw = f'fd00:c17c:{subnet_id:04x}::1'
          pools.append(IPAMPool(subnet=used_subnet, gateway=alt_gw))
          create_kwargs['enable_ipv6'] = True

        create_kwargs['ipam'] = IPAMConfig(pool_configs=pools)

      try:
        self._network = self._client.networks.create(
            self.__name, **create_kwargs
        )
        self._netavark_isolated = use_netavark_isolate
        last_error = None
        break
      except Exception as exc:  # pylint: disable=broad-exception-caught
        last_error = exc
        self.logger.warning(
            'network create failed on attempt %d: %s', attempt, exc
        )

    if last_error is not None:
      self.logger.error(
          'Failed to create home lan %s: %s', self.__name, last_error
      )
      return

    if self.__ipv6 and not self._runtime.is_rootless:
      self._enable_ipv6_external_access(used_subnet)

  def _create_ipvlan_network(self):
    ret = host_run(self.logger, ['ip', 'route', 'show', 'default'])
    if ret.returncode != 0:
      self.logger.error(
          'Failed to get default route for creating ipvlan %s: %s',
          self.__name, ret.stderr)
      return
    interface, gateway = _parse_default_route(
        ret.stdout.decode('utf-8', errors='replace')
    )
    if not interface or not gateway:
      self.logger.error(
          'Failed to parse default interface/gateway for creating ipvlan %s',
          self.__name)
      return
    ret = host_run(self.logger, ['ip', 'addr', 'show', interface])
    if ret.returncode != 0:
      self.logger.error(
          'Failed to get subnetwork for creating ipvlan %s: %s',
          self.__name, ret.stderr)
      return
    subnet = _parse_ipv4_subnet(ret.stdout.decode('utf-8', errors='replace'))
    if not subnet:
      self.logger.error(
          'Failed to parse subnetwork on %s for creating ipvlan %s',
          interface, self.__name)
      return
    try:
      self._network = self._client.networks.create(
          self.__name,
          driver='ipvlan',
          options={'parent': interface},
          ipam=IPAMConfig(
              pool_configs=[IPAMPool(subnet=subnet, gateway=gateway)]
          ),
      )
    except Exception as exc:  # pylint: disable=broad-exception-caught
      self.logger.error(
          'Failed to create ipvlan %s: %s', self.__name, exc)
    self._inspect_network_properties()

  def _run_rootless_netns_sh(self, script, *args):
    cmd = [
        'podman',
        'unshare',
        '--rootless-netns',
        'sh',
        '-c',
        script,
        '_',
        *args,
    ]
    try:
      ret = subprocess.run(
          cmd,
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          check=False,
      )
    except OSError as exc:
      self.logger.debug('Rootless netns command failed: %s', exc)
      return None
    if ret.returncode != 0:
      self.logger.debug(
          'Rootless netns command exited %d: %s',
          ret.returncode,
          ret.stderr,
      )
    return ret

  def _manipulate_rootless_iptables_batch(
      self, add=True, disable_snooping=False
  ):
    action_flag = '-I' if add else '-D'
    script_parts = []
    args = [action_flag, self.subnet, self.gateway]
    if (
        disable_snooping
        and self._bridge_interface
        and os.environ.get('CIRQUE_DISABLE_MULTICAST_SNOOPING', '1').strip()
        != '0'
    ):
      script_parts.append(
          'p="/sys/devices/virtual/net/$4/bridge/multicast_snooping"; '
          'if [ -w "$p" ] && [ "$(cat "$p" 2>/dev/null)" != "0" ]; then '
          'echo 0 > "$p"; fi'
      )
      args.append(self._bridge_interface)
    script_parts.append(
        'iptables "$1" FORWARD -s "$2" -d "$2" -j DROP; '
        'iptables "$1" FORWARD -s "$3" -d "$2" -j ACCEPT; '
        'iptables "$1" FORWARD -s "$2" -d "$3" -j ACCEPT'
    )
    self._run_rootless_netns_sh('; '.join(script_parts), *args)

  def _disable_container_mutual_access(self, disable_snooping=False):
    if not self.subnet:
      return
    rootless = self._runtime.is_rootless
    if rootless:
      self._manipulate_rootless_iptables_batch(
          add=True, disable_snooping=disable_snooping
      )
      return
    manipulate_iptable_src_dst_rule(
        self.logger, self.subnet, self.subnet, 'DROP',
        rootless_netns=False,
    )
    manipulate_iptable_src_dst_rule(
        self.logger, self.gateway, self.subnet, 'ACCEPT',
        rootless_netns=False,
    )
    manipulate_iptable_src_dst_rule(
        self.logger, self.subnet, self.gateway, 'ACCEPT',
        rootless_netns=False,
    )

  def _disable_bridge_multicast_snooping(self):
    """Best-effort disable of IGMP/MLD snooping on rootless Netavark bridges."""
    if os.environ.get('CIRQUE_DISABLE_MULTICAST_SNOOPING', '1').strip() == '0':
      return
    bridge = self._bridge_interface
    if not bridge:
      return
    script = (
        'p="/sys/devices/virtual/net/$1/bridge/multicast_snooping"; '
        'if [ -w "$p" ] && [ "$(cat "$p" 2>/dev/null)" != "0" ]; then '
        'echo 0 > "$p"; fi'
    )
    self._run_rootless_netns_sh(script, bridge)

  def _disable_ipv6_external_access(self):
    if self._runtime.is_rootless:
      return
    target_subnet = self._ipv6_nat_subnet or self.subnet or IPV6_SUBNET
    delete_command = [
        'ip6tables',
        '-t',
        'nat',
        '-D',
        *_ipv6_masquerade_rule(target_subnet),
    ]
    ret = host_run(self.logger, delete_command)
    if ret.returncode != 0:
      self.logger.debug("Unable to delete nat rule from ipv6...")
    self._ipv6_nat_subnet = None

  def _enable_ipv6_external_access(self, subnet=None):
    if self._runtime.is_rootless:
      return
    target_subnet = subnet or self.subnet or IPV6_SUBNET
    self._ipv6_nat_subnet = target_subnet
    ip6tables_command = [
        'ip6tables',
        '-t',
        'nat',
        '-A',
        *_ipv6_masquerade_rule(target_subnet),
    ]
    ret = host_run(self.logger, ip6tables_command)
    if ret.returncode != 0:
      self.logger.debug("Fail to setup ipv6 external access in ip6tables")

  def _inspect_network_properties(self):
    try:
      net = self._network or self._client.networks.get(self.__name)
      if hasattr(net, 'reload'):
        net.reload()
      self._network = net
      attrs = getattr(net, 'attrs', None) or {}
    except Exception as exc:  # pylint: disable=broad-exception-caught
      self.logger.error('Failed to inspect home lan %s: %s', self.__name, exc)
      return
    self.logger.debug('network inspect attrs: %s', attrs)
    options = attrs.get('Options') or {}
    self._bridge_interface = (
        options.get('com.docker.network.bridge.name')
        or attrs.get('network_interface')
    )
    network_configs = _extract_ipam_configs(attrs)
    if not network_configs:
      return
    for cfg in network_configs:
      subnet = cfg.get('Subnet', '')
      if self.__ipv6 and ':' in subnet:
        self.subnet = subnet
        self.gateway = cfg.get('Gateway')
        break
      elif not self.__ipv6 and '.' in subnet:
        self.subnet = subnet
        self.gateway = cfg.get('Gateway')
        break
    if not self.subnet:
      self.subnet = network_configs[0].get('Subnet')
      self.gateway = network_configs[0].get('Gateway')
    if self.subnet and not self.gateway:
      self.gateway = _first_host(self.subnet)

  def close(self):
    if self._network is not None or self.subnet:
      if self._client is not None:
        try:
          net = self._network or self._client.networks.get(self.__name)
          net.remove()
        except Exception as exc:  # pylint: disable=broad-exception-caught
          self.logger.error(
              'Failed to remove home lan %s: %s', self.__name, exc
          )
      self._network = None
    if not self.subnet and not getattr(self, '_ipv6_nat_subnet', None):
      return
    if self._runtime is None:
      self.gateway = None
      self.subnet = None
      return
    if self.__ipv6 and not self._runtime.is_rootless:
      self._disable_ipv6_external_access()
    if (
        self.subnet
        and not self.__ipv6
        and all(nwk not in self.__name for nwk in ('ipv6', 'ipvlan'))
        and not self._netavark_isolated
    ):
      if self._runtime.is_rootless:
        self._manipulate_rootless_iptables_batch(add=False)
      else:
        manipulate_iptable_src_dst_rule(
            self.logger, self.subnet, self.subnet, 'DROP', add=False,
            rootless_netns=False,
        )
        manipulate_iptable_src_dst_rule(
            self.logger, self.gateway, self.subnet, 'ACCEPT', add=False,
            rootless_netns=False,
        )
        manipulate_iptable_src_dst_rule(
            self.logger, self.subnet, self.gateway, 'ACCEPT', add=False,
            rootless_netns=False,
        )
    self.gateway = None
    self.subnet = None

  @property
  def name(self):
    return self.__name

  @property
  def internal(self):
    return self.__internal

  def __del__(self):
    self.close()

  _HomeLan__create_docker_network = _create_docker_network
  _HomeLan__create_ipvlan_network = _create_ipvlan_network
  _HomeLan__disable_container_mutual_access = _disable_container_mutual_access
  _HomeLan__disable_ipv6_external_access = _disable_ipv6_external_access
  _HomeLan__enable_ipv6_external_access = _enable_ipv6_external_access
  _HomeLan__inspect_network_properties = _inspect_network_properties
