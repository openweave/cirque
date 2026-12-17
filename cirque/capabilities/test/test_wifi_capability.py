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

import logging
import os
import re
from types import SimpleNamespace
import unittest
from unittest import mock
import docker

import cirque.common.utils as utils

from cirque.common.cirquelog import CirqueLog
from cirque.common.container_runtime import create_container_client
from cirque.capabilities.wificapability import WiFiCapability
from cirque.common.isolated_runtime_dirs import isolate_virtual_runtime_dirs
from cirque.nodes.dockernode import DockerNode
from cirque.nodes.wifiapnode import WiFiAPNode


def setUpModule():
  unittest.addModuleCleanup(isolate_virtual_runtime_dirs())


class TestWiFiFeature(unittest.TestCase):

  @classmethod
  def setUpClass(cls):
    CirqueLog.setup_cirque_logger(level=logging.DEBUG)
    docker_client = create_container_client()

    # bring up WiFi AP Node
    cls.ap = WiFiAPNode(docker_client)
    cls.ap.run()
    cls.wifi_capability = WiFiCapability()

    cls.generic_node = DockerNode(
        docker_client, 'generic_node_image', capabilities=[cls.wifi_capability])
    kwargs = {'stdin_open': True}
    cls.generic_node.run(**kwargs)

    cls.ap_ssid = cls.ap.get_wifi_ssid()
    cls.ap_psk = cls.ap.get_wifi_password()

  @classmethod
  def tearDownClass(cls):
    print('tearing down tests...')
    cls.generic_node.stop()
    cls.ap.stop()

  def test_001_scan_available_wifi_network(self):
    ret = self.generic_node.container.exec_run('iwlist wlan0 scanning')
    self.assertEqual(ret.exit_code, 0)
    ssid = re.findall(rb'\s+ESSID:"([^"]+)"', ret.output)[0].decode('utf-8')
    self.assertEqual(ssid, self.ap_ssid)

  def test_002_connect_to_desired_wifi_network(self):
    print('')
    self._connect_to_desired_wifi(self.generic_node, self.ap_ssid, self.ap_psk)

    self.assertTrue(
        hasattr(self.generic_node, 'wifi_ipv4') and self.generic_node.wifi_ipv4)

  def test_003_check_wifi_connectivity(self):
    print('')
    self._check_wifi_connectivity(self.generic_node)

  def _request_ip_addr_from_dhcp_server(self, docker_node):
    ret = docker_node.container.exec_run('dhcpcd wlan0')
    ipaddr = re.search(rb'wlan0: leased (\d+\.\d+\.\d+\.\d+) for (\d+) seconds',
                       ret.output)
    self.assertIsNotNone(
        ipaddr,
        f'dhcpcd wlan0 failed (rc={ret.exit_code}): {ret.output!r}',
    )
    docker_node.wifi_ipv4 = ipaddr.group(1).decode('utf-8')
    default_route = re.search(
        rb'wlan0: adding default route via (\d+\.\d+\.\d+\.\d+)', ret.output)
    self.assertIsNotNone(default_route)
    docker_node.logger.info('Successfully requested ip: %s from: %s',
                            docker_node.wifi_ipv4,
                            default_route.group(1).decode('utf-8'))

  def _connect_to_desired_wifi(self, docker_node, ssid, psk):
    docker_node.logger.info('connecting to desired ssid: %s', ssid)
    docker_node.logger.info('flushing wlan0 ip address...')
    ret = docker_node.container.exec_run("sh -c 'wpa_passphrase {} {} >> \
                /etc/wpa_supplicant/wpa_supplicant.conf'".format(ssid, psk))
    ret = docker_node.container.exec_run('killall wpa_supplicant')
    ret = self.wifi_capability.start_wpa_supplicant_service(docker_node)
    self.assertEqual(ret.exit_code, 0)
    utils.sleep_time(docker_node.logger, 2, 'restart wpa_supplicant')
    self._request_ip_addr_from_dhcp_server(docker_node)

  def _check_wifi_connectivity(self, docker_node):
    dhcpserver = docker_node.wifi_ipv4[:docker_node.wifi_ipv4.rfind('.')] + '.1'
    docker_node.logger.info(
        'checking connectivity with dhcp server: %s', dhcpserver)
    ret = docker_node.container.exec_run('ping -c 3 {}'.format(dhcpserver))
    loss_num = re.search(rb'(\d+)% packet loss', ret.output)
    docker_node.logger.info(ret.output.rstrip().split(b'\n')[1])
    if loss_num.group(1) == b'100':
      self.fail('unable to ping dhcp server, no wifi connectivity!!')
    docker_node.logger.info(
        '%s%% packet loss, connectivity to dhcp server is good!!',
        loss_num.group(1).decode('utf-8'))

  _TestWiFiFeature__request_ip_addr_from_dhcp_server = (
      _request_ip_addr_from_dhcp_server
  )
  _TestWiFiFeature__connect_to_desired_wifi = _connect_to_desired_wifi
  _TestWiFiFeature__check_wifi_connectivity = _check_wifi_connectivity


class TestWiFiCapabilitySysctls(unittest.TestCase):
  """Unit tests for WiFiCapability IPv6 RA opt-out and sysctl override merge."""

  @staticmethod
  def _make_wifi_cap(accept_ra=True):
    cap = WiFiCapability.__new__(WiFiCapability)
    cap.use_virtual_wifi_tcp = True
    cap.virtual_wifi_host = '127.0.0.1'
    cap.station_id = 'wifi0'
    cap.mac_addr = '02:00:00:00:02:01'
    cap.ipv4_addr = '10.0.1.11'
    cap.ipv6_addr = ''
    cap.control_port = 1
    cap.mgmt_port = 2
    cap.data_port = 3
    cap.is_ap = False
    cap.accept_ra = bool(accept_ra)
    return cap

  def test_default_accept_ra_preserves_ipv6_ra_sysctls(self):
    cap = self._make_wifi_cap(accept_ra=True)
    node = SimpleNamespace(capabilities=[cap], type='generic')
    with (
        mock.patch.dict(os.environ, {}, clear=True),
        mock.patch.object(WiFiCapability, '_SHARED_DOCKER_MANAGER', None),
    ):
      run_args = cap.get_docker_run_args(node)
    sysctls = run_args['sysctls']
    self.assertEqual(sysctls['net.ipv4.conf.all.promote_secondaries'], 1)
    self.assertEqual(sysctls['net.ipv4.conf.default.promote_secondaries'], 1)
    self.assertEqual(sysctls['net.ipv6.conf.all.disable_ipv6'], 0)
    self.assertEqual(sysctls['net.ipv6.conf.all.accept_ra'], 2)
    self.assertEqual(sysctls['net.ipv6.conf.default.accept_ra'], 2)
    self.assertEqual(sysctls['net.ipv6.conf.default.autoconf'], 1)

  def test_accept_ra_false_disables_ipv6_ra_and_autoconf(self):
    cap = self._make_wifi_cap(accept_ra=False)
    node = SimpleNamespace(capabilities=[cap], type='generic')
    with (
        mock.patch.dict(os.environ, {}, clear=True),
        mock.patch.object(WiFiCapability, '_SHARED_DOCKER_MANAGER', None),
    ):
      run_args = cap.get_docker_run_args(node)
    sysctls = run_args['sysctls']
    self.assertEqual(sysctls['net.ipv4.conf.all.promote_secondaries'], 1)
    self.assertEqual(sysctls['net.ipv4.conf.default.promote_secondaries'], 1)
    self.assertEqual(sysctls['net.ipv6.conf.all.disable_ipv6'], 0)
    self.assertEqual(sysctls['net.ipv6.conf.all.accept_ra'], 0)
    self.assertEqual(sysctls['net.ipv6.conf.default.accept_ra'], 0)
    self.assertEqual(sysctls['net.ipv6.conf.default.autoconf'], 0)

  def test_init_accept_ra_flag_persisted(self):
    with mock.patch.object(
        WiFiCapability, '_setup_virtual_wifi_station', return_value=None
    ):
      cap_default = WiFiCapability(use_virtual_wifi_tcp=True)
      cap_opt_out = WiFiCapability(use_virtual_wifi_tcp=True, accept_ra=False)
    self.assertTrue(cap_default.accept_ra)
    self.assertFalse(cap_opt_out.accept_ra)

  def test_dockernode_explicit_sysctls_override_wifi_defaults(self):
    client = mock.MagicMock()
    client.containers.run.return_value = mock.MagicMock()
    cap = self._make_wifi_cap(accept_ra=True)
    cap.enable_capability = mock.MagicMock()
    cap.disable_capability = mock.MagicMock()
    node = DockerNode(
        client,
        'generic_node_image',
        capabilities=[cap],
        sysctls={
            'net.ipv6.conf.all.accept_ra': 0,
            'net.ipv6.conf.default.accept_ra': 0,
            'net.ipv6.conf.default.autoconf': 0,
        },
    )
    with (
        mock.patch.dict(os.environ, {}, clear=True),
        mock.patch.object(WiFiCapability, '_SHARED_DOCKER_MANAGER', None),
    ):
      node.run()
    node.container = None
    sysctls = client.containers.run.call_args[1]['sysctls']
    self.assertEqual(sysctls['net.ipv6.conf.all.accept_ra'], 0)
    self.assertEqual(sysctls['net.ipv6.conf.default.accept_ra'], 0)
    self.assertEqual(sysctls['net.ipv6.conf.default.autoconf'], 0)
    self.assertEqual(sysctls['net.ipv6.conf.all.disable_ipv6'], 0)
    self.assertEqual(sysctls['net.ipv4.conf.all.promote_secondaries'], 1)

  def test_enable_virtual_wifi_tcp_propagates_accept_ra_to_manager(self):
    for accept_ra_flag, node_sysctls, expected in (
        (True, None, True),
        (False, None, False),
        (True, {'net.ipv6.conf.all.accept_ra': 0}, False),
        (True, {'net.ipv6.conf.wlan0.accept_ra': '0'}, False),
        (True, {'net.ipv6.conf.default.accept_ra': 'FALSE'}, False),
        (False, {'net.ipv6.conf.wlan0.accept_ra': '2'}, True),
    ):
      cap = self._make_wifi_cap(accept_ra=accept_ra_flag)
      cap.ssid = None
      cap.psk = None
      cap.auto_connect = False
      cap._shared_bt_adapt = None
      mgr = mock.MagicMock()
      mgr.containers_dir = '/tmp/fake_containers'
      node = SimpleNamespace(
          capabilities=[cap],
          type='CHIPEndDevice',
          container=mock.MagicMock(),
          sysctls=node_sysctls,
      )
      with (
          mock.patch.object(WiFiCapability, '_SHARED_DOCKER_MANAGER', mgr),
          mock.patch.object(WiFiCapability, '_SHARED_WPA_DBUS', None),
          mock.patch.object(
              WiFiCapability, '_prepare_container_dbus_socket'
          ),
      ):
        rc = cap._enable_virtual_wifi_tcp(node)
      self.assertEqual(rc, 0)
      mgr.setup_container_interface.assert_called_once()
      self.assertIs(
          mgr.setup_container_interface.call_args.kwargs['accept_ra'],
          expected,
      )


if __name__ == '__main__':
  unittest.main(verbosity=2)
