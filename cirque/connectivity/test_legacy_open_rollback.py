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
"""Legacy connectivity open() calls roll back what they set up on failure."""

import ipaddress
import threading
import unittest
from unittest import mock

from cirque.connectivity import ethbridge
from cirque.connectivity import ipnamespace
from cirque.connectivity import socatpipepair
from cirque.connectivity.ethbridge import EthBridge
from cirque.connectivity.ipnamespace import IpNameSpace
from cirque.connectivity.socatpipepair import SocatPipePair


class SocatPipePairOpenRollbackTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.proc = mock.MagicMock(name='Popen()')
    self.proc.stderr.readline.return_value = b'N PTY is /dev/pts/7\n'
    p = mock.patch.object(
        socatpipepair.subprocess, 'Popen', return_value=self.proc
    )
    p.start()
    self.addCleanup(p.stop)

  def test_pts_parse_failure_reaps_socat(self):
    self.proc.stderr.readline.side_effect = UnicodeDecodeError(
        'utf-8', b'\xff', 0, 1, 'bad'
    )
    pair = SocatPipePair()
    with self.assertRaises(UnicodeDecodeError):
      pair.open()
    self.proc.terminate.assert_called_once_with()
    self.proc.wait.assert_called_once_with(timeout=2.0)
    self.assertIsNone(pair.socat)

  def test_drain_thread_failure_reaps_socat(self):

    class _UnstartableThread(threading.Thread):

      def start(self):
        raise RuntimeError("can't start new thread")

    pair = SocatPipePair()
    with mock.patch.object(
        socatpipepair.threading, 'Thread', _UnstartableThread
    ):
      with self.assertRaises(RuntimeError):
        pair.open()
    self.proc.terminate.assert_called_once_with()
    self.assertIsNone(pair.socat)

  def test_close_tolerates_already_reaped_socat(self):
    self.proc.terminate.side_effect = ProcessLookupError
    pair = SocatPipePair()
    pair.open()
    self.assertEqual(pair.pipe0, '/dev/pts/7')
    pair.close()
    self.assertIsNone(pair.socat)
    pair.close()  # Idempotent.


class EthBridgeOpenRollbackTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.ipr = mock.MagicMock(name='IPRoute()')
    self.ipr.__enter__.return_value = self.ipr
    self.ipr.link_lookup.return_value = [42]
    p = mock.patch.object(ethbridge, 'IPRoute', return_value=self.ipr)
    p.start()
    self.addCleanup(p.stop)
    self.nat = mock.MagicMock(name='manage_nat_rule')
    p = mock.patch.object(EthBridge, 'manage_nat_rule', self.nat)
    p.start()
    self.addCleanup(p.stop)
    self.v4 = ipaddress.ip_network('10.9.0.0/24')
    self.v6 = ipaddress.ip_network('fd00:9::/64')
    self.bridge = EthBridge('cbr9', 9, self.v4, self.v6)
    # Keep __del__ from touching the mocks after the test.
    self.addCleanup(setattr, self.bridge, 'bridge_name', None)
    self.addCleanup(setattr, self.bridge, 'ipv4_network', None)
    self.addCleanup(setattr, self.bridge, 'ipv6_network', None)

  def test_link_up_failure_removes_nat_rules_and_bridge(self):

    def link(cmd, **kwargs):
      if cmd == 'set':
        raise OSError('link up failed')
      del kwargs

    self.ipr.link.side_effect = link
    with self.assertRaises(OSError):
      self.bridge.open()
    self.assertEqual(
        self.nat.call_args_list,
        [
            mock.call(self.v4, action='add'),
            mock.call(self.v6, action='add'),
            mock.call(self.v6, action='del'),
            mock.call(self.v4, action='del'),
        ],
    )
    self.ipr.link.assert_any_call('delete', ifname='cbr9')
    self.assertIsNone(self.bridge.bridge_link_id)

  def test_existing_bridge_is_not_deleted(self):
    self.ipr.link.side_effect = OSError('File exists')
    with self.assertRaises(OSError):
      self.bridge.open()
    self.assertEqual(self.ipr.link.call_count, 1)
    self.nat.assert_not_called()

  def test_rollback_errors_do_not_mask_original(self):
    self.ipr.addr.side_effect = [None, ValueError('addr')]

    def link(cmd, **kwargs):
      del kwargs
      if cmd == 'delete':
        raise OSError('busy')

    self.ipr.link.side_effect = link
    with self.assertRaises(ValueError):
      self.bridge.open()
    self.ipr.link.assert_any_call('delete', ifname='cbr9')
    self.nat.assert_not_called()

  def test_nat_rollback_error_is_swallowed(self):
    def nat(network, action):
      if action == 'del' or network.version == 6:
        raise FileNotFoundError('ip6tables')

    self.nat.side_effect = nat
    with self.assertRaises(FileNotFoundError):
      self.bridge.open()
    self.ipr.link.assert_any_call('delete', ifname='cbr9')


class IpNameSpaceOpenRollbackTest(unittest.TestCase):

  def setUp(self):
    super().setUp()
    self.ipr = mock.MagicMock(name='IPRoute()')
    self.ipr.__enter__.return_value = self.ipr
    self.ipr.link_lookup.return_value = [7]
    p = mock.patch.object(ipnamespace, 'IPRoute', return_value=self.ipr)
    p.start()
    self.addCleanup(p.stop)
    self.netns = mock.MagicMock(name='NetNS()')
    self.netns.link_lookup.return_value = [3]
    p = mock.patch.object(
        ipnamespace.pyroute2, 'NetNS', return_value=self.netns, create=True
    )
    p.start()
    self.addCleanup(p.stop)
    bridge = mock.MagicMock(name='EthBridge')
    bridge.bridge_id = 1
    bridge.get_new_ns_id.return_value = 2
    bridge.get_new_device_addr.return_value = ('10.0.0.5', 'fd00::5')
    self.ns = IpNameSpace(bridge)

  def test_route_failure_removes_veth_and_namespace(self):
    self.netns.route.side_effect = OSError('route')
    with self.assertRaises(OSError):
      self.ns.open()
    self.ipr.link.assert_any_call('delete', ifname='veth12')
    self.netns.close.assert_called_once_with()
    self.netns.remove.assert_called_once_with()
    self.assertIsNone(self.ns.netns)
    self.assertIsNone(self.ns.host_interface_id)

  def test_namespace_removed_even_if_veth_delete_fails(self):
    self.netns.route.side_effect = OSError('route')

    def link(cmd, **kwargs):
      del kwargs
      if cmd == 'delete':
        raise RuntimeError('veth busy')

    self.ipr.link.side_effect = link
    with self.assertRaises(OSError):
      self.ns.open()
    self.netns.remove.assert_called_once_with()
    self.assertIsNone(self.ns.netns)
    self.ns.host_interface_id = None  # Keep __del__ quiet.


if __name__ == '__main__':
  unittest.main()
