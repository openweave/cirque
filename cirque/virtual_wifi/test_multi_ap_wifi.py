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
"""Comprehensive hermetic unit tests for Multi-AP Virtual Wi-Fi features."""

import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from cirque.capabilities.wificapability import WiFiCapability
from cirque.common import docker_transport
from cirque.connectivity.rf_channel_simulator import RfChannelSimulator

try:
  from cirque.home.home import CirqueHome
  from cirque.nodes.wifiapnode import WiFiAPNode
  from cirque.restservice import service as rest_service

  _HAS_HOME_DEPS = True
except ImportError:
  CirqueHome = None
  WiFiAPNode = None
  rest_service = None
  _HAS_HOME_DEPS = False
from cirque.virtual_wifi.docker_wifi_bridge import (
    DockerVirtualWiFiManager,
    VirtualDhcpServer,
    VirtualRaServer,
)
from cirque.virtual_wifi.lease import wait_for_device_wlan0_ipv4
from cirque.virtual_wifi.server import (
    VirtualWiFiApState,
    VirtualWiFiServer,
    eui64_ipv6_address,
    eui64_link_local,
    resolve_ap_network_config,
)
from cirque.virtual_wifi.wpa_ctrl_socket import resolve_ctrl_reply_path
from cirque.virtual_wifi.wpa_dbus_daemon import (
    WPA_IFACE_PATH,
    WpaSupplicantDbusService,
)
from gi.repository import GLib, Gio


def _recv_frame(sock: socket.socket, timeout: float = 0.25):
  sock.settimeout(timeout)
  try:
    hdr = sock.recv(2)
    if len(hdr) < 2:
      return None
    flen = struct.unpack('!H', hdr)[0]
    buf = bytearray()
    while len(buf) < flen:
      chunk = sock.recv(flen - len(buf))
      if not chunk:
        return None
      buf.extend(chunk)
    return bytes(buf)
  except (socket.timeout, OSError):
    return None


def _make_recording_conn(emit_fn):
  return SimpleNamespace(
      register_object=lambda *a, **kw: 1,
      emit_signal=emit_fn,
      close=lambda cancellable=None: None,
  )


class TestMultiApL2L3Isolation(unittest.TestCase):
  """Tests L2 BSS isolation, DHCP/RA subnets, RF lookup, and switch/revert."""

  def setUp(self):
    super().setUp()
    self.tmp_dir = tempfile.mkdtemp(prefix='multi_ap_l2l3_')
    self.addCleanup(shutil.rmtree, self.tmp_dir, ignore_errors=True)
    self.server = VirtualWiFiServer(host='127.0.0.1')
    self.server.start()
    self.addCleanup(self.server.stop)
    self.mgr = DockerVirtualWiFiManager(
        server=self.server, runtime_dir=self.tmp_dir
    )
    self.addCleanup(self.mgr.stop_all)

  def test_subnet_auto_allocation_and_validation(self):
    ap0 = self.server.register_ap('SSID_0', 'Pass0000', ap_id='ap0')
    ap1 = self.server.register_ap('SSID_1', 'Pass1111', ap_id='ap1')
    ap2 = self.server.register_ap(
        'SSID_2',
        'Pass2222',
        ap_id='ap2',
        ipv4_subnet='10.0.50.0/24',
        ipv6_prefix='fd11:22:0:50::/64',
    )
    self.assertEqual(ap0.ipv4_subnet, '10.0.1.0/24')
    self.assertEqual(ap0.ipv4_gateway, '10.0.1.1')
    self.assertEqual(ap0.ipv6_prefix, 'fd11:22::/64')
    self.assertEqual(ap0.ipv6_gateway, 'fd11:22::1')
    self.assertEqual(ap0.bssid, '02:00:00:00:01:01')

    self.assertEqual(ap1.ipv4_subnet, '10.0.2.0/24')
    self.assertEqual(ap1.ipv4_gateway, '10.0.2.1')
    self.assertEqual(ap1.ipv6_prefix, 'fd11:22:0:2::/64')
    self.assertEqual(ap1.ipv6_gateway, 'fd11:22:0:2::1')
    self.assertEqual(ap1.bssid, '02:00:00:00:01:02')

    self.assertEqual(ap2.ipv4_subnet, '10.0.50.0/24')
    self.assertEqual(ap2.ipv4_gateway, '10.0.50.1')
    self.assertEqual(ap2.ipv6_prefix, 'fd11:22:0:50::/64')
    self.assertEqual(ap2.ipv6_gateway, 'fd11:22:0:50::1')

    with self.assertRaises(ValueError):
      resolve_ap_network_config(
          ipv4_subnet='10.0.50.0/24', ipv4_gateway='10.0.99.1'
      )
    with self.assertRaises(ValueError):
      resolve_ap_network_config(
          ipv6_prefix='fd11:22:0:50::/64', ipv6_gateway='fd11:22:0:99::1'
      )

  def test_eui64_and_ap_state_sync(self):
    self.assertEqual(
        eui64_ipv6_address('fd11:22::/64', '02:00:00:00:02:0b'),
        'fd11:22::ff:fe00:20b',
    )
    self.assertEqual(
        eui64_ipv6_address('fd11:22:0:2::/64', '02:00:00:00:02:0b'),
        'fd11:22:0:2:0:ff:fe00:20b',
    )
    self.assertEqual(eui64_link_local('02:00:00:00:01:02'), 'fe80::ff:fe00:102')
    st = VirtualWiFiApState(
        ap_id='ap9',
        ssid='S',
        psk='P',
        ipv4_addr='10.0.9.1',
        ipv6_addr='fd11:22:0:9::1',
    )
    self.assertEqual(st.ipv4_gateway, '10.0.9.1')
    self.assertEqual(st.ipv6_gateway, 'fd11:22:0:9::1')

  def test_l2_bss_isolation_and_non_learning_pseudo_stations(self):
    ap0 = self.server.register_ap('AP0', 'Pass0000', ap_id='ap0')
    ap1 = self.server.register_ap('AP1', 'Pass1111', ap_id='ap1')

    # Check per-AP DHCP/RA pseudo-stations are non-learning and bound to APs.
    dhcp0 = self.server.get_station('dhcp_server')
    dhcp1 = self.server.get_station('dhcp_server:ap1')
    self.assertIsNotNone(dhcp0)
    self.assertIsNotNone(dhcp1)
    self.assertTrue(dhcp0.is_non_learning)
    self.assertTrue(dhcp1.is_non_learning)
    self.assertEqual(dhcp1.associated_ap_id, 'ap1')
    # Stop periodic RA transmitters so only our explicit test frames traverse.
    self.mgr.ra_server.stop()
    self.mgr._ra_servers['ap1'].stop()

    # Register two stations on ap0 and one on ap1 with real socketpairs.
    socks = {}
    for sid, ap, mac in (
        ('s0a', ap0, '02:00:00:00:02:10'),
        ('s0b', ap0, '02:00:00:00:02:11'),
        ('s1a', ap1, '02:00:00:00:02:12'),
        ('ap0_br', ap0, ap0.bssid),
        ('ap1_br', ap1, ap1.bssid),
    ):
      is_br = sid.endswith('_br')
      st = self.server.register_station(
          sid, mac_addr=mac, ap_id=ap.ap_id, is_ap_bridge=is_br
      )
      st.state = 'completed'
      sa, sb = socket.socketpair()
      self.addCleanup(sa.close)
      self.addCleanup(sb.close)
      self.server._data_clients[sid] = sa
      socks[sid] = sb

    # Broadcast from s0a reaches s0b and ap0_br, NEVER s1a or ap1_br.
    bcast = (
        b'\xff\xff\xff\xff\xff\xff'
        + bytes.fromhex('020000000210')
        + b'\x08\x06'
        + b'\x00' * 28
    )
    self.server._relay_l2_frame('s0a', bcast)
    self.assertIsNotNone(_recv_frame(socks['s0b']))
    self.assertIsNotNone(_recv_frame(socks['ap0_br']))
    self.assertIsNone(_recv_frame(socks['s1a'], timeout=0.05))
    self.assertIsNone(_recv_frame(socks['ap1_br'], timeout=0.05))

    # Non-learning pseudo-station transmitting with ap1.bssid must NOT hijack
    # ap1_br's MAC in _bss_mac_to_station; frame stays inside ap1 BSS.
    ra_like = (
        bytes.fromhex('333300000001')
        + bytes.fromhex(ap1.bssid.replace(':', ''))
        + b'\x86\xdd'
        + b'\x00' * 40
    )
    self.server._relay_l2_frame('dhcp_server:ap1', ra_like)
    self.assertIsNotNone(_recv_frame(socks['s1a']))
    self.assertIsNotNone(_recv_frame(socks['ap1_br']))
    self.assertIsNone(_recv_frame(socks['s0a'], timeout=0.05))
    self.assertEqual(
        self.server._bss_mac_to_station.get(
            ('ap1', bytes.fromhex(ap1.bssid.replace(':', '')))
        ),
        'ap1_br',
    )

    # Unicast from s1a to ap1.bssid goes to ap1_br, never dhcp_server:ap1.
    uni_ap1 = (
        bytes.fromhex(ap1.bssid.replace(':', ''))
        + bytes.fromhex('020000000212')
        + b'\x08\x00'
        + b'\x45'
        + b'\x00' * 27
    )
    self.server._relay_l2_frame('s1a', uni_ap1)
    self.assertIsNotNone(_recv_frame(socks['ap1_br']))
    self.assertIsNone(_recv_frame(socks['s0a'], timeout=0.05))

    # Unicast from s0a to s1a's MAC must be dropped (not leaked across BSSs).
    cross_uni = (
        bytes.fromhex('020000000212')
        + bytes.fromhex('020000000210')
        + b'\x08\x00'
        + b'\x45'
        + b'\x00' * 27
    )
    self.server._relay_l2_frame('s0a', cross_uni)
    self.assertIsNone(_recv_frame(socks['s1a'], timeout=0.05))

    # mDNS (01:00:5e:00:00:fb), DHCPv4 broadcast (ff:ff:ff:ff:ff:ff), and
    # IPv6 Router Solicitation (33:33:00:00:00:02) stay isolated inside ap0 BSS.
    for dst_hex, ethertype in (
        ('01005e0000fb', b'\x08\x00'),
        ('ffffffffffff', b'\x08\x00'),
        ('333300000002', b'\x86\xdd'),
    ):
      pkt = (
          bytes.fromhex(dst_hex)
          + bytes.fromhex('020000000210')
          + ethertype
          + b'\x00' * 40
      )
      self.server._relay_l2_frame('s0a', pkt)
      self.assertIsNotNone(_recv_frame(socks['s0b']))
      self.assertIsNotNone(_recv_frame(socks['ap0_br']))
      self.assertIsNone(_recv_frame(socks['s1a'], timeout=0.05))
      self.assertIsNone(_recv_frame(socks['ap1_br'], timeout=0.05))

    # Unregistering ap1 cleans up its per-AP DHCP/RA servers.
    self.server.unregister_ap('ap1')
    self.assertNotIn('ap1', self.mgr._dhcp_servers)
    self.assertNotIn('ap1', self.mgr._ra_servers)

  def test_per_ap_rf_signal_lookup_no_leak(self):
    rf = RfChannelSimulator.get_shared()
    orig_enabled = rf.config.enabled
    self.addCleanup(lambda: setattr(rf.config, 'enabled', orig_enabled))
    rf.config.enabled = True
    rf.set_node_position('sta_rf', 0.0, 0.0, 0.0)
    rf.set_node_position('ap0', 1.0, 0.0, 0.0)
    rf.set_node_position('ap1', 25.0, 0.0, 0.0)

    ap0 = self.server.register_ap('RF0', 'Pass0000', ap_id='ap0', channel=6)
    ap1 = self.server.register_ap('RF1', 'Pass1111', ap_id='ap1', channel=11)
    st = self.server.register_station('sta_rf', ap_id='ap0')
    st.state = 'completed'
    st.rssi_dbm = -41
    st.rf_sampled = True
    st.rf_sampled_ap_id = 'ap0'

    rssi0 = self.server.scan_signal_dbm('sta_rf', ap0)
    rssi1 = self.server.scan_signal_dbm('sta_rf', ap1)
    self.assertEqual(rssi0, -41)
    self.assertLess(rssi1, rssi0 - 10)

  def test_ap_switch_and_revert_l3_isolation(self):
    ap0 = self.server.register_ap('WIFI_1ST_AP', 'Pass1111', ap_id='ap0')
    ap1 = self.server.register_ap('WIFI_2ND_AP', 'Pass2222', ap_id='ap1')
    self.assertEqual(ap0.ipv4_subnet, '10.0.1.0/24')
    self.assertEqual(ap1.ipv4_subnet, '10.0.2.0/24')

    exec_cmds = []
    mock_container = SimpleNamespace(
        id='cid_switch',
        exec_run=lambda cmd, **kwargs: (
            exec_cmds.append(str(cmd)),
            SimpleNamespace(exit_code=0, output=b''),
        )[1],
    )
    mock_node = SimpleNamespace(
        container=mock_container, tap_interface=None, is_tap_station=False
    )
    mac, _, _ = self.mgr.register_station('sta_sw', idx=1, is_ap=False)
    self.mgr._station_nodes['sta_sw'] = mock_node

    # 1. Connect to AP0
    res0 = self.mgr.connect_station_to_ap('sta_sw', 'WIFI_1ST_AP', 'Pass1111')
    self.assertTrue(res0['ok'])
    self.assertEqual(res0['station']['ipv4_addr'], '10.0.1.11')
    self.assertEqual(res0['station']['ipv6_addr'], 'fd11:22::ff:fe00:20b')

    # 2. Switch directly to AP1 (must flush stale AP0 v4+v6 before switch).
    exec_cmds.clear()
    res1 = self.mgr.connect_station_to_ap('sta_sw', 'WIFI_2ND_AP', 'Pass2222')
    self.assertTrue(res1['ok'])
    self.assertEqual(res1['station']['ipv4_addr'], '10.0.2.11')
    self.assertEqual(res1['station']['ipv6_addr'], 'fd11:22:0:2:0:ff:fe00:20b')
    joined_cmds = '\n'.join(exec_cmds)
    self.assertIn('dhcpcd -k -4 wlan0', joined_cmds)
    self.assertIn('rm -f /var/lib/dhcpcd/*wlan0*', joined_cmds)
    self.assertIn('ip -6 route del "$1" dev wlan0', joined_cmds)
    self.assertIn('fd11:22::/64', joined_cmds)
    self.assertIn('ip -6 addr flush dev wlan0 scope global', joined_cmds)
    self.assertIn('ip -6 addr replace "$1" dev wlan0 nodad', joined_cmds)
    self.assertIn('fd11:22:0:2:0:ff:fe00:20b/64', joined_cmds)

    # Check AP1's RA server emits from fe80::ff:fe00:102 and PIO prefix
    # bytes in the wire packet carry AP1's fd11:22:0:2::/64 prefix.
    ra1 = self.mgr._dhcp_servers['ap1']
    self.assertEqual(ra1.server_ip, '10.0.2.1')
    ra_srv1 = self.mgr._ra_servers['ap1']
    self.assertEqual(ra_srv1.prefix, 'fd11:22:0:2::')
    self.assertEqual(ra_srv1.prefix_len, 64)
    ra_pkt1 = ra_srv1.build_ra_packet()
    self.assertEqual(
        socket.inet_ntop(socket.AF_INET6, ra_pkt1[14 + 8 : 14 + 24]),
        'fe80::ff:fe00:102',
    )
    pio = ra_pkt1[70:102]
    self.assertEqual(pio[0], 3)
    self.assertEqual(pio[1], 4)
    self.assertEqual(pio[2], 64)
    self.assertEqual(
        pio[16:32], socket.inet_pton(socket.AF_INET6, 'fd11:22:0:2::')
    )

    # 3. Revert to AP0 (must flush AP1 v4+v6 before revert).
    exec_cmds.clear()
    res_rev = self.mgr.connect_station_to_ap(
        'sta_sw', 'WIFI_1ST_AP', 'Pass1111'
    )
    self.assertTrue(res_rev['ok'])
    self.assertEqual(res_rev['station']['ipv4_addr'], '10.0.1.11')
    self.assertEqual(res_rev['station']['ipv6_addr'], 'fd11:22::ff:fe00:20b')
    rev_cmds = '\n'.join(exec_cmds)
    self.assertIn('ip -6 route del "$1" dev wlan0', rev_cmds)
    self.assertIn('fd11:22:0:2::/64', rev_cmds)
    self.assertIn('ip -6 addr flush dev wlan0 scope global', rev_cmds)

    # 4. Failed AP switch must still flush prior AP0 L3 state (M12).
    exec_cmds.clear()
    res_bad = self.mgr.connect_station_to_ap(
        'sta_sw', 'WIFI_2ND_AP', 'WrongPass'
    )
    self.assertFalse(res_bad['ok'])
    self.assertEqual(mock_node.wifi_ipv4, '')
    self.assertEqual(mock_node.wifi_ipv6, '')
    self.assertEqual(self.mgr._station_ips['sta_sw'], ('', ''))
    bad_cmds = '\n'.join(exec_cmds)
    self.assertIn('dhcpcd -k -4 wlan0', bad_cmds)
    self.assertIn('ip -6 route del "$1" dev wlan0', bad_cmds)
    self.assertIn('fd11:22::/64', bad_cmds)
    self.assertIn('ip -6 addr flush dev wlan0 scope global', bad_cmds)

    # 5. Disconnect flushes dhcpcd, global IPv6, and clears node IPs.
    exec_cmds.clear()
    self.mgr.disconnect_station('sta_sw')
    self.assertEqual(mock_node.wifi_ipv4, '')
    self.assertEqual(mock_node.wifi_ipv6, '')
    disc_cmds = '\n'.join(exec_cmds)
    self.assertIn('dhcpcd -k -4 wlan0', disc_cmds)
    self.assertIn('ip -6 addr flush dev wlan0 scope global', disc_cmds)

  def test_idx_ge_10_ipv4_isolation_and_no_premature_ra_frames(self):
    """Covers bare register_ap RA quiescence and idx>=10 IPv4 non-leak."""
    self.server.register_ap('AP_ZERO', 'PassZero0', ap_id='ap0')
    self.server.register_ap(
        'AP_ONE', 'PassOne11', ap_id='ap1', ipv4_subnet='10.0.2.0/24'
    )
    self.server.register_ap(
        'AP_TINY', 'PassTiny2', ap_id='ap2', ipv4_subnet='10.0.3.0/29'
    )
    self.assertIn('ap0', self.mgr._dhcp_servers)
    self.assertIn('ap1', self.mgr._dhcp_servers)
    self.assertIn('ap1', self.mgr._ra_servers)
    self.assertIsNotNone(self.server.get_station('dhcp_server:ap1'))
    self.assertFalse(self.mgr.ra_server._running)
    self.assertFalse(self.mgr._ra_servers['ap1']._running)

    time.sleep(0.35)
    self.assertEqual(self.server.get_frame_counters()['relayed_data_frames'], 0)

    node12 = SimpleNamespace(
        container=None, tap_interface=None, is_tap_station=False
    )
    mac12, _, _ = self.mgr.register_station('sta_i12', idx=12, is_ap=False)
    self.mgr._station_nodes['sta_i12'] = node12

    r0 = self.mgr.connect_station_to_ap('sta_i12', 'AP_ZERO', 'PassZero0')
    self.assertTrue(r0['ok'])
    self.assertEqual(r0['station']['ipv4_addr'], '10.0.1.22')

    r1 = self.mgr.connect_station_to_ap('sta_i12', 'AP_ONE', 'PassOne11')
    self.assertTrue(r1['ok'])
    self.assertEqual(r1['station']['ipv4_addr'], '10.0.2.22')
    self.assertEqual(self.server.get_station('sta_i12').ipv4_addr, '10.0.2.22')
    self.assertEqual(self.mgr._station_ips['sta_i12'][0], '10.0.2.22')
    self.assertEqual(self.mgr._ap_leases[('ap1', mac12)][0], '10.0.2.22')
    self.assertEqual(node12.wifi_ipv4, '10.0.2.22')

    # Subnet /29 cannot fit host_offset 22: must clear to '' (never 10.0.2.22).
    r2 = self.mgr.connect_station_to_ap('sta_i12', 'AP_TINY', 'PassTiny2')
    self.assertTrue(r2['ok'])
    self.assertEqual(r2['station']['ipv4_addr'], '')
    self.assertEqual(self.server.get_station('sta_i12').ipv4_addr, '')
    self.assertEqual(self.mgr._station_ips['sta_i12'][0], '')
    self.assertEqual(self.mgr._ap_leases[('ap2', mac12)][0], '')
    self.assertEqual(node12.wifi_ipv4, '')

    # Collision check: if 10.0.2.22 is held by another MAC, try_reserve_lease
    # refuses duplicate reservation cleanly.
    dhcp1 = self.mgr._dhcp_servers['ap1']
    self.assertIsNone(
        dhcp1.try_reserve_lease('02:00:00:00:02:ff', '10.0.2.22', ap_id='ap1')
    )
    self.assertEqual(
        dhcp1.try_reserve_lease(mac12, '10.0.2.22', ap_id='ap1'), '10.0.2.22'
    )


class TestMultiApDbusAndCtrlIface(unittest.TestCase):
  """Tests CurrentBSS resolution, auto_connect sync, locking, and ctrl_iface."""

  def setUp(self):
    super().setUp()
    self.tmp_dir = tempfile.mkdtemp(prefix='multi_ap_dbus_')
    self.addCleanup(shutil.rmtree, self.tmp_dir, ignore_errors=True)
    self.server = VirtualWiFiServer(host='127.0.0.1')
    self.server.start()
    self.addCleanup(self.server.stop)
    self.mgr = DockerVirtualWiFiManager(
        server=self.server, runtime_dir=self.tmp_dir
    )
    self.addCleanup(self.mgr.stop_all)
    self.wpa = WpaSupplicantDbusService(self.mgr)
    self.wpa.start()
    self.addCleanup(self.wpa.stop)

  def test_current_bss_selects_second_ap_and_auto_connect_sync(self):
    ap0 = self.server.register_ap('WIFI_1ST_AP', 'Pass1111', ap_id='ap0')
    ap1 = self.server.register_ap('WIFI_2ND_AP', 'Pass2222', ap_id='ap1')
    self.mgr.register_station('sta0', idx=0, is_ap=False)
    res = self.mgr.connect_station_to_ap('sta0', 'WIFI_1ST_AP', 'Pass1111')
    self.assertTrue(res['ok'])

    # Sync from pre-associated server state when attaching bus (auto_connect).
    signals = []
    fake_conn = _make_recording_conn(
        lambda dest, path, iface, name, params: signals.append(
            (name, params.unpack())
        )
    )
    with self.wpa._lock:
      self.wpa._conns['sta0'] = fake_conn
      self.wpa._conn_station[id(fake_conn)] = 'sta0'
      self.wpa._refresh_bsss_for_station(fake_conn, 'sta0')
      self.wpa._sync_station_from_server_locked(
          fake_conn, 'sta0', psk_hint='Pass1111'
      )

    st = self.wpa._get_or_create_station_dict('sta0')
    self.assertEqual(st.state, 'completed')
    self.assertEqual(st.current_network, f'{WPA_IFACE_PATH}/Networks/0')
    self.assertEqual(st.current_bss, f'{WPA_IFACE_PATH}/BSSs/0')
    net_props = st.networks[st.current_network]['properties']
    self.assertEqual(net_props['ssid'].unpack(), '"WIFI_1ST_AP"')

    # Now add network for WIFI_2ND_AP and select it via D-Bus.
    net1_path = f'{WPA_IFACE_PATH}/Networks/1'
    with self.wpa._lock:
      self.wpa._create_network_entry_locked(
          fake_conn, st, ssid='WIFI_2ND_AP', psk='Pass2222', enabled=True
      )
    self.wpa._dispatch_select_network(fake_conn, 'sta0', st, net1_path)
    self.assertEqual(st.state, 'completed')
    self.assertEqual(st.current_bss, f'{WPA_IFACE_PATH}/BSSs/1')
    self.assertEqual(st.bsss[st.current_bss]['bssid'], ap1.bssid)
    self.assertEqual(st.bsss[f'{WPA_IFACE_PATH}/BSSs/0']['bssid'], ap0.bssid)

    # Verify 'associated' PropertiesChanged carried BSSs/1 before completion.
    assoc_signals = [
        p[1] if len(p) > 1 else p[0]
        for name, p in signals
        if name == 'PropertiesChanged'
        and isinstance(p[-1] if len(p) == 1 else p[1], dict)
        and (p[-1] if len(p) == 1 else p[1]).get('State') == 'associated'
    ]
    self.assertTrue(assoc_signals)
    self.assertEqual(
        assoc_signals[-1]['CurrentBSS'], f'{WPA_IFACE_PATH}/BSSs/1'
    )

  def test_ctrl_iface_all_13_commands_and_reply_resolution(self):
    self.server.register_ap('AP_ONE', 'PassOne123', ap_id='ap0')
    self.server.register_ap('AP Two With Space', 'PassTwo123', ap_id='ap1')
    self.mgr.register_station('sta_ctrl', idx=2, is_ap=False)

    wpa_dir = self.mgr.get_container_wpa_ctrl_dir('sta_ctrl')
    srv_sock_path = self.wpa.attach_ctrl_iface(
        'sta_ctrl', wpa_dir, ifname='wlan0'
    )
    self.assertTrue(os.path.exists(srv_sock_path))

    client_sock_path = os.path.join(wpa_dir, f'wc_{os.getpid()}')
    client_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    client_sock.settimeout(3.0)
    client_sock.bind(client_sock_path)
    self.addCleanup(client_sock.close)

    def send_cmd(cmd: str) -> str:
      client_sock.sendto(cmd.encode('utf-8'), srv_sock_path)
      return client_sock.recvfrom(4096)[0].decode('utf-8')

    # Verify container-namespace basename resolution.
    self.assertEqual(
        resolve_ctrl_reply_path(
            f'/var/run/wpa_supplicant/{os.path.basename(client_sock_path)}',
            wpa_dir,
            'wlan0',
        ),
        client_sock_path,
    )
    self.assertIsNone(resolve_ctrl_reply_path('\x00abstract', wpa_dir, 'wlan0'))
    self.assertIsNone(
        resolve_ctrl_reply_path(
            '/var/run/wpa_supplicant/wlan0', wpa_dir, 'wlan0'
        )
    )

    self.assertEqual(send_cmd('PING'), 'PONG\n')
    self.assertEqual(send_cmd('BOGUS_CMD'), 'UNKNOWN COMMAND\n')
    self.assertEqual(send_cmd('SCAN'), 'OK\n')
    scan_res = send_cmd('SCAN_RESULTS')
    lines = scan_res.strip().splitlines()
    self.assertIn('bssid / frequency', lines[0])
    self.assertTrue(any(l.endswith('\tAP_ONE') for l in lines[1:]))
    self.assertTrue(any(l.endswith('\tAP Two With Space') for l in lines[1:]))

    net_id = send_cmd('ADD_NETWORK').strip()
    self.assertEqual(net_id, '0')
    self.assertEqual(
        send_cmd(f'SET_NETWORK {net_id} ssid "AP Two With Space"'), 'OK\n'
    )
    self.assertEqual(send_cmd(f'SET_NETWORK {net_id} psk "PassTwo123"'), 'OK\n')
    self.assertEqual(send_cmd(f'SET_NETWORK {net_id} proto RSN WPA'), 'OK\n')
    self.assertEqual(
        send_cmd(f'SET_NETWORK {net_id} pairwise CCMP TKIP'), 'OK\n'
    )
    self.assertEqual(send_cmd(f'ENABLE_NETWORK {net_id}'), 'OK\n')
    self.assertEqual(send_cmd(f'SELECT_NETWORK {net_id}'), 'OK\n')
    # Back-to-back REASSOCIATE coalesces safely without breaking handshake.
    self.assertEqual(send_cmd('REASSOCIATE'), 'OK\n')

    deadline = time.monotonic() + 5.0
    status = ''
    while time.monotonic() < deadline:
      status = send_cmd('STATUS')
      if 'wpa_state=COMPLETED' in status:
        break
      time.sleep(0.05)
    self.assertIn('wpa_state=COMPLETED', status)
    self.assertIn('ssid=AP Two With Space', status)
    self.assertIn('bssid=02:00:00:00:01:02', status)

    listed = send_cmd('LIST_NETWORKS')
    self.assertIn('network id', listed)
    self.assertIn('[CURRENT]', listed)

    self.assertEqual(send_cmd('SAVE_CONFIG'), 'OK\n')
    self.assertEqual(send_cmd('DISCONNECT'), 'OK\n')
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_ctrl', timeout_s=3.0))
    self.assertIn('wpa_state=DISCONNECTED', send_cmd('STATUS'))

    self.assertEqual(send_cmd(f'REMOVE_NETWORK {net_id}'), 'OK\n')

  def test_status_non_blocking_while_connect_blocked_and_op_seq_cancel(self):
    self.server.register_ap('SlowAP', 'SlowPass123', ap_id='ap0')
    self.mgr.register_station('sta_lock', idx=3, is_ap=False)
    wpa_dir = self.mgr.get_container_wpa_ctrl_dir('sta_lock')
    self.wpa.attach_ctrl_iface('sta_lock', wpa_dir, ifname='wlan0')

    emitted_states = []

    def _capture_state(dest, path, iface, name, params):
      del dest, path, iface
      if name == 'PropertiesChanged':
        unpacked = params.unpack()
        props = unpacked[-1] if len(unpacked) == 1 else unpacked[1]
        if isinstance(props, dict) and 'State' in props:
          emitted_states.append(props['State'])

    cap_conn = _make_recording_conn(_capture_state)
    with self.wpa._lock:
      self.wpa._conns['sta_lock'] = cap_conn
      self.wpa._conn_station[id(cap_conn)] = 'sta_lock'

    entered = threading.Event()
    release = threading.Event()

    def slow_connect(*args, **kwargs):
      entered.set()
      release.wait(timeout=3.0)
      cb = kwargs.get('on_state_change')
      if cb:
        cb('completed')
      return {
          'ok': True,
          'ap': {'bssid': '02:00:00:00:01:01', 'ssid': 'SlowAP'},
      }

    net_id = self.wpa._handle_ctrl_command('sta_lock', 'ADD_NETWORK').strip()
    self.wpa._handle_ctrl_command(
        'sta_lock', f'SET_NETWORK {net_id} ssid "SlowAP"'
    )
    self.wpa._handle_ctrl_command(
        'sta_lock', f'SET_NETWORK {net_id} psk "SlowPass123"'
    )

    with mock.patch.object(
        self.mgr, 'connect_station_to_ap', side_effect=slow_connect
    ):
      self.assertEqual(
          self.wpa._handle_ctrl_command('sta_lock', f'SELECT_NETWORK {net_id}'),
          'OK\n',
      )
      self.assertTrue(entered.wait(timeout=2.0))
      # STATUS acquires only L_dbus and returns while worker holds L_op.
      t0 = time.monotonic()
      status = self.wpa._handle_ctrl_command('sta_lock', 'STATUS')
      self.assertLess(time.monotonic() - t0, 0.2)
      self.assertIn('wpa_state=ASSOCIATING', status)

      # Issue DISCONNECT while connect is in flight -> op_seq increments and
      # suppresses late 'completed' signal even if slow_connect fires.
      self.assertEqual(
          self.wpa._handle_ctrl_command('sta_lock', 'DISCONNECT'), 'OK\n'
      )
      after_disc_idx = len(emitted_states)
      release.set()
      self.assertTrue(self.wpa.wait_for_pending_ops('sta_lock', timeout_s=3.0))

    st = self.wpa._get_or_create_station_dict('sta_lock')
    self.assertEqual(st.state, 'disconnected')
    self.assertEqual(st.current_bss, '/')
    self.assertNotIn('completed', emitted_states[after_disc_idx:])

  @unittest.skipUnless(
      shutil.which('dbus-daemon') is not None, 'dbus-daemon unavailable'
  )
  def test_real_dbus_daemon_auto_connect_sync_and_shared_ssid_bssid(self):
    """Real dbus-daemon test killing M6 (attach sync) and M5 (bssid pin)."""
    ap0 = self.server.register_ap(
        'SharedSSID', 'PassShared1', ap_id='ap0', bssid='02:00:00:00:01:01'
    )
    ap1 = self.server.register_ap(
        'SharedSSID', 'PassShared1', ap_id='ap1', bssid='02:00:00:00:01:02'
    )
    self.mgr.register_station('sta_real_bus', idx=5, is_ap=False)
    res0 = self.mgr.connect_station_to_ap(
        'sta_real_bus', 'SharedSSID', 'PassShared1', ap_id='ap0'
    )
    self.assertTrue(res0['ok'])

    bus_dir = os.path.join(self.tmp_dir, 'real_dbus')
    os.makedirs(bus_dir, exist_ok=True)
    bus_sock = os.path.join(bus_dir, 'system_bus_socket')
    proc = subprocess.Popen([
        'dbus-daemon',
        '--session',
        f'--address=unix:path={bus_sock}',
        '--nofork',
        '--nopidfile',
    ])
    client_conn = None
    try:
      self.assertTrue(
          self.wpa.attach_container_bus('sta_real_bus', bus_sock, timeout_s=3.0)
      )
      client_conn = Gio.DBusConnection.new_for_address_sync(
          f'unix:path={bus_sock}',
          Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
          | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
          None,
          None,
      )
      # Wait briefly for mainloop to register objects, then query GetAll.
      props = {}
      deadline = time.monotonic() + 3.0
      while time.monotonic() < deadline:
        try:
          res = client_conn.call_sync(
              'fi.w1.wpa_supplicant1',
              WPA_IFACE_PATH,
              'org.freedesktop.DBus.Properties',
              'GetAll',
              GLib.Variant('(s)', ('fi.w1.wpa_supplicant1.Interface',)),
              GLib.VariantType('(a{sv})'),
              Gio.DBusCallFlags.NONE,
              2000,
              None,
          )
          props = res.unpack()[0]
          if props.get('State') == 'completed':
            break
        except GLib.Error:
          time.sleep(0.05)
      self.assertEqual(props.get('State'), 'completed')
      self.assertNotEqual(props.get('CurrentNetwork'), '/')
      cur_bss = props.get('CurrentBSS')
      self.assertNotEqual(cur_bss, '/')
      bss_bssid = client_conn.call_sync(
          'fi.w1.wpa_supplicant1',
          cur_bss,
          'org.freedesktop.DBus.Properties',
          'Get',
          GLib.Variant('(ss)', ('fi.w1.wpa_supplicant1.BSS', 'BSSID')),
          GLib.VariantType('(v)'),
          Gio.DBusCallFlags.NONE,
          2000,
          None,
      ).unpack()[0]
      self.assertEqual(
          bytes(bss_bssid), bytes.fromhex(ap0.bssid.replace(':', ''))
      )

      # AddNetwork pinning ap1's BSSID on the shared SSID, then SelectNetwork.
      net_res = client_conn.call_sync(
          'fi.w1.wpa_supplicant1',
          WPA_IFACE_PATH,
          'fi.w1.wpa_supplicant1.Interface',
          'AddNetwork',
          GLib.Variant(
              '(a{sv})',
              (
                  {
                      'ssid': GLib.Variant('s', 'SharedSSID'),
                      'psk': GLib.Variant('s', 'PassShared1'),
                      'bssid': GLib.Variant('s', ap1.bssid),
                  },
              ),
          ),
          GLib.VariantType('(o)'),
          Gio.DBusCallFlags.NONE,
          2000,
          None,
      )
      net_path = net_res.unpack()[0]
      client_conn.call_sync(
          'fi.w1.wpa_supplicant1',
          WPA_IFACE_PATH,
          'fi.w1.wpa_supplicant1.Interface',
          'SelectNetwork',
          GLib.Variant('(o)', (net_path,)),
          GLib.VariantType('()'),
          Gio.DBusCallFlags.NONE,
          2000,
          None,
      )
      self.assertTrue(
          self.wpa.wait_for_pending_ops('sta_real_bus', timeout_s=4.0)
      )
      props2 = client_conn.call_sync(
          'fi.w1.wpa_supplicant1',
          WPA_IFACE_PATH,
          'org.freedesktop.DBus.Properties',
          'GetAll',
          GLib.Variant('(s)', ('fi.w1.wpa_supplicant1.Interface',)),
          GLib.VariantType('(a{sv})'),
          Gio.DBusCallFlags.NONE,
          2000,
          None,
      ).unpack()[0]
      self.assertEqual(props2.get('State'), 'completed')
      cur_bss2 = props2.get('CurrentBSS')
      bss_bssid2 = client_conn.call_sync(
          'fi.w1.wpa_supplicant1',
          cur_bss2,
          'org.freedesktop.DBus.Properties',
          'Get',
          GLib.Variant('(ss)', ('fi.w1.wpa_supplicant1.BSS', 'BSSID')),
          GLib.VariantType('(v)'),
          Gio.DBusCallFlags.NONE,
          2000,
          None,
      ).unpack()[0]
      self.assertEqual(
          bytes(bss_bssid2), bytes.fromhex(ap1.bssid.replace(':', ''))
      )
      st = self.wpa._get_or_create_station_dict('sta_real_bus')
      self.assertEqual(st.bsss[st.current_bss]['bssid'], ap1.bssid)
    finally:
      if client_conn is not None:
        client_conn.close(None)
      self.wpa.detach_station('sta_real_bus')
      proc.terminate()
      proc.wait(timeout=3)

  def test_wpa_cli_shim_subprocess_and_mounts(self):
    """Exercises real generated wpa_cli shim subprocess and mount args."""
    self.server.register_ap('CLI_AP', 'CliPass123', ap_id='ap0')
    self.mgr.register_station('sta_cli', idx=6, is_ap=False)
    wpa_dir = self.mgr.get_container_wpa_ctrl_dir('sta_cli')
    self.wpa.attach_ctrl_iface('sta_cli', wpa_dir, ifname='wlan0')

    def run_cli(*args):
      return subprocess.run(
          [sys.executable, self.mgr.wpa_cli_path, '-p', wpa_dir, '-i', 'wlan0', *args],
          capture_output=True,
          text=True,
          timeout=5.0,
          check=False,
      )

    self.assertEqual(run_cli('ping').returncode, 0)
    self.assertEqual(run_cli('ping').stdout, 'PONG\n')
    scan_r = run_cli('scan_results')
    self.assertEqual(scan_r.returncode, 0)
    self.assertIn('CLI_AP', scan_r.stdout)
    nid = run_cli('add_network').stdout.strip()
    self.assertEqual(
        run_cli('set_network', nid, 'ssid', '"CLI_AP"').returncode, 0
    )
    self.assertEqual(
        run_cli('set_network', nid, 'psk', '"CliPass123"').returncode, 0
    )
    self.assertEqual(run_cli('select_network', nid).returncode, 0)
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_cli', timeout_s=3.0))
    st_r = run_cli('status')
    self.assertEqual(st_r.returncode, 0)
    self.assertIn('wpa_state=COMPLETED', st_r.stdout)
    self.assertEqual(run_cli('disconnect').returncode, 0)
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_cli', timeout_s=3.0))
    term_r = run_cli('terminate')
    self.assertNotEqual(term_r.returncode, 0)
    self.assertEqual(run_cli().returncode, 1)

    # Behavioral test killing M13_shim_binds_tmp: verify reply socket binds
    # inside ctrl_dir (-p) rather than /tmp.
    custom_dir = tempfile.mkdtemp(prefix='wc_dir_')
    self.addCleanup(shutil.rmtree, custom_dir, ignore_errors=True)
    srv_sock_p = os.path.join(custom_dir, 'wlan1')
    srv_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv_sock.settimeout(3.0)
    srv_sock.bind(srv_sock_p)
    self.addCleanup(srv_sock.close)
    seen_peers = []

    def _serve_once():
      data, peer_addr = srv_sock.recvfrom(4096)
      seen_peers.append((data, peer_addr))
      srv_sock.sendto(b'PONG\n', peer_addr)

    t = threading.Thread(target=_serve_once, daemon=True)
    t.start()
    peer_r = subprocess.run(
        [sys.executable, self.mgr.wpa_cli_path, '-p', custom_dir, '-i', 'wlan1', 'ping'],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    t.join(timeout=2.0)
    self.assertEqual(peer_r.returncode, 0)
    self.assertEqual(peer_r.stdout, 'PONG\n')
    self.assertEqual(len(seen_peers), 1)
    self.assertEqual(seen_peers[0][0], b'PING')
    self.assertTrue(
        os.path.realpath(seen_peers[0][1]).startswith(
            os.path.realpath(custom_dir) + os.sep
        )
    )

    # Verify WiFiCapability.get_docker_run_args mounts wpa_cli on stations.
    self.addCleanup(WiFiCapability.WIFI_STATIONS_LIST.clear)
    with (
        mock.patch.object(
            WiFiCapability, '_SHARED_VIRTUAL_SERVER', self.server
        ),
        mock.patch.object(WiFiCapability, '_SHARED_DOCKER_MANAGER', self.mgr),
        mock.patch.object(WiFiCapability, '_SHARED_WPA_DBUS', self.wpa),
    ):
      sta_cap = WiFiCapability(is_ap=False)
      sta_vols = sta_cap.get_docker_run_args(
          SimpleNamespace(type='CHIP', capabilities=[])
      )['volumes']
      self.assertIn(f'{self.mgr.wpa_cli_path}:/sbin/wpa_cli:ro', sta_vols)
      self.assertIn(f'{self.mgr.wpa_cli_path}:/usr/sbin/wpa_cli:ro', sta_vols)
      ap_cap = WiFiCapability(is_ap=True)
      ap_vols = ap_cap.get_docker_run_args(
          SimpleNamespace(type='wifi_ap', capabilities=[])
      )['volumes']
      self.assertFalse(any('/wpa_cli' in v for v in ap_vols))

  def test_deep_tmpdir_and_long_station_id_unix_path_max(self):
    """Enforces <107-byte AF_UNIX path fallback & /tmp/cw_* cleanup."""
    long_sid = 'sta_' + 'x' * 70
    self.mgr.register_station(long_sid, idx=7, is_ap=False)
    long_dir = self.mgr.get_container_wpa_ctrl_dir(long_sid)
    self.assertLess(
        len(os.path.join(long_dir, 'wc_99999999').encode('utf-8')), 107
    )
    self.wpa.attach_ctrl_iface(long_sid, long_dir, ifname='wlan0')
    ping_long = subprocess.run(
        [sys.executable, self.mgr.wpa_cli_path, '-p', long_dir, '-i', 'wlan0', 'ping'],
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    self.assertEqual(ping_long.returncode, 0)
    self.assertEqual(ping_long.stdout, 'PONG\n')

    deep_rt = tempfile.mkdtemp(prefix='drt_' + 'd' * 72, dir='/tmp')
    self.addCleanup(shutil.rmtree, deep_rt, ignore_errors=True)
    self.assertGreater(len(deep_rt.encode('utf-8')), 85)
    deep_srv = VirtualWiFiServer(host='127.0.0.1')
    deep_srv.start()
    self.addCleanup(deep_srv.stop)
    deep_mgr = DockerVirtualWiFiManager(server=deep_srv, runtime_dir=deep_rt)
    deep_wpa = WpaSupplicantDbusService(deep_mgr)
    deep_wpa.start()
    self.addCleanup(deep_wpa.stop)
    try:
      deep_mgr.register_station('sta_deep', idx=8, is_ap=False)
      deep_dir = deep_mgr.get_container_wpa_ctrl_dir('sta_deep')
      self.assertTrue(os.path.basename(deep_dir).startswith('cw_'))
      self.assertLess(
          len(os.path.join(deep_dir, 'wc_99999999').encode('utf-8')), 107
      )
      deep_wpa.attach_ctrl_iface('sta_deep', deep_dir, ifname='wlan0')
      ping_deep = subprocess.run(
          [sys.executable, deep_mgr.wpa_cli_path, '-p', deep_dir, '-i', 'wlan0', 'ping'],
          capture_output=True,
          text=True,
          timeout=5.0,
          check=False,
      )
      self.assertEqual(ping_deep.returncode, 0)
      self.assertEqual(ping_deep.stdout, 'PONG\n')
    finally:
      deep_mgr.stop_all()
    self.assertFalse(os.path.exists(deep_dir))


class TestMultiApIntegrationPlumbing(unittest.TestCase):
  """Tests WiFiAPNode, WiFiCapability, CirqueHome, lease.py, and restservice."""

  @classmethod
  def tearDownClass(cls):
    if _HAS_HOME_DEPS and rest_service is not None:
      rest_service.TaskRunner.stop()
    super().tearDownClass()

  def setUp(self):
    super().setUp()
    from cirque.common import container_runtime

    container_runtime.clear_runtime_cache()
    self.addCleanup(container_runtime.clear_runtime_cache)

  def tearDown(self):
    WiFiCapability.stop_virtual_server()
    WiFiCapability.WIFI_STATIONS_LIST.clear()
    super().tearDown()

  @unittest.skipUnless(_HAS_HOME_DEPS, 'docker/flask optional deps unavailable')
  def test_wifiapnode_single_ap_and_cirque_home_multi_ap(self):
    tmp_rt = tempfile.mkdtemp(prefix='multi_ap_rt_')
    self.addCleanup(shutil.rmtree, tmp_rt, ignore_errors=True)
    seq = [0]

    def _new_container(*args, **kwargs):
      del args, kwargs
      seq[0] += 1
      return SimpleNamespace(
          id=f'ap_cid_{seq[0]}',
          name=f'ap_cname_{seq[0]}',
          exec_run=lambda *a, **k: SimpleNamespace(exit_code=0, output=b''),
          stop=lambda timeout=0: None,
          remove=lambda force=True: None,
          logs=lambda tail='all': b'',
      )

    mock_docker = SimpleNamespace(
        images=SimpleNamespace(get=lambda name: True),
        containers=SimpleNamespace(run=_new_container, prune=lambda: None),
        networks=SimpleNamespace(prune=lambda: None),
        api=SimpleNamespace(
            inspect_container=lambda cid: {'State': {'Pid': 100}}
        ),
    )

    with (
        mock.patch.dict(
            os.environ, {'CIRQUE_VIRTUAL_WIFI_RUNTIME_DIR': tmp_rt}
        ),
        mock.patch('docker.from_env', return_value=mock_docker),
        mock.patch(
            'cirque.home.home.HomeLan',
            return_value=SimpleNamespace(name='mock_lan', close=lambda: None),
        ),
        mock.patch(
            'cirque.capabilities.wificapability.prepare_container_dbus_socket',
            lambda **k: None,
        ),
        mock.patch(
            'cirque.virtual_wifi.wpa_dbus_daemon.'
            'WpaSupplicantDbusService.attach_container_bus',
            return_value=True,
        ),
    ):
      home = CirqueHome(home_id='multi_ap_home')
      self.addCleanup(home.destroy_home)
      cfg = {
          'sta': {
              'type': 'CHIPEndDevice',
              'capability': ['WiFi'],
              'wifi_auto_connect': False,
          },
          'ap0': {
              'type': 'wifi_ap',
              'ap_id': 'ap0',
              'ssid': 'AP_ZERO',
              'psk': 'PassZero123',
              'channel': 6,
          },
          'ap1': {
              'type': 'APWifi',
              'ap_id': 'ap1',
              'ssid': 'AP_ONE',
              'psk': 'PassOne123',
              'channel': 11,
              'ipv4_subnet': '10.0.20.0/24',
              'ipv6_prefix': 'fd11:22:0:20::/64',
          },
      }
      home.create_home(cfg)
      aps = WiFiCapability._SHARED_VIRTUAL_SERVER.list_aps()
      self.assertEqual([a.ap_id for a in aps], ['ap0', 'ap1'])
      self.assertEqual(aps[1].ipv4_subnet, '10.0.20.0/24')
      self.assertEqual(aps[1].ipv6_prefix, 'fd11:22:0:20::/64')

      # Verify station has wpa_supplicant mount while APs do not.
      sta_node = next(
          n for n in home.devices.values() if n.type == 'CHIPEndDevice'
      )
      sta_wifi = next(c for c in sta_node.capabilities if c.name == 'WiFi')
      sta_vols = sta_wifi.get_docker_run_args(sta_node)['volumes']
      self.assertTrue(any(v.endswith(':/run/wpa_supplicant') for v in sta_vols))

      self.assertTrue(any(v.endswith(':/sbin/wpa_cli:ro') for v in sta_vols))

      ap_node = next(n for n in home.devices.values() if n.type == 'wifi_ap')
      ap_vols = ap_node.wifi_capability.get_docker_run_args(ap_node)['volumes']
      self.assertFalse(any(v.endswith(':/run/wpa_supplicant') for v in ap_vols))
      self.assertFalse(any('/wpa_cli' in v for v in ap_vols))

  def test_lease_subnet_and_rest_endpoints(self):
    fake_test = SimpleNamespace(
        logger=None,
        execute_device_cmd=lambda dev, cmd: {
            'output': '3: wlan0:\n    inet 10.0.2.15/24 scope global wlan0\n'
        },
    )
    self.assertEqual(
        wait_for_device_wlan0_ipv4(
            fake_test,
            'd1',
            timeout_s=0.05,
            interval_s=0.01,
            subnet='10.0.2.0/24',
        ),
        '10.0.2.15',
    )
    self.assertIsNone(
        wait_for_device_wlan0_ipv4(
            fake_test,
            'd1',
            timeout_s=0.02,
            interval_s=0.01,
            subnet='10.0.1.0/24',
        )
    )
    self.assertEqual(
        wait_for_device_wlan0_ipv4(
            fake_test,
            'd1',
            timeout_s=0.05,
            interval_s=0.01,
            expected_prefix='10.0.2.',
        ),
        '10.0.2.15',
    )
    if not _HAS_HOME_DEPS:
      return

    tmp_rt = tempfile.mkdtemp(prefix='multi_ap_rest_rt_')
    self.addCleanup(shutil.rmtree, tmp_rt, ignore_errors=True)
    with mock.patch.dict(
        os.environ, {'CIRQUE_VIRTUAL_WIFI_RUNTIME_DIR': tmp_rt}
    ):
      srv = WiFiCapability.get_or_start_virtual_server()
      srv.register_ap('REST_AP1', 'RestPass123', ap_id='ap_rest1')
      client = rest_service.app.test_client()
      r_reg = client.post(
          '/virtual_wifi_register',
          json={
              'station_id': 'rest_sta',
              'mac_addr': '02:00:00:00:02:55',
              'ipv4_addr': '10.0.1.55',
              'ipv6_addr': 'fd11:22::55',
          },
      )
      self.assertEqual(r_reg.status_code, 200)
      self.assertTrue(r_reg.get_json()['ok'])

      r_info = client.get('/virtual_wifi_info')
      self.assertEqual(r_info.status_code, 200)
      info = r_info.get_json()
      self.assertEqual(info['aps'][0]['ipv4_subnet'], '10.0.1.0/24')

  def test_server_and_lease_multi_ap_edge_branches(self):
    # eui64 & resolve_ap_network_config edge branches
    with self.assertRaises(ValueError):
      eui64_ipv6_address('fd11:22::/64', '02:00:00')
    v4_s, v4_g, v6_p, v6_g = resolve_ap_network_config(
        ipv4_gateway='10.0.8.1',
        ipv6_gateway='fd11:22:0:8::1',
    )
    self.assertEqual((v4_s, v4_g), ('10.0.8.0/24', '10.0.8.1'))
    self.assertEqual((v6_p, v6_g), ('fd11:22:0:8::/64', 'fd11:22:0:8::1'))
    # Auto-slot skip & >254 wrap
    from cirque.virtual_wifi.server import _auto_v4_subnet_for_slot

    self.assertEqual(str(_auto_v4_subnet_for_slot(255)), '10.1.1.0/24')
    v4_s2, _, v6_p2, _ = resolve_ap_network_config(
        used_v4_subnets={'10.0.1.0/24'},
        used_v6_prefixes={'fd11:22::/64', 'fd11:22:0:2::/64'},
    )
    self.assertEqual(v4_s2, '10.0.2.0/24')
    self.assertEqual(v6_p2, 'fd11:22:0:3::/64')

    st_gw = VirtualWiFiApState(
        ap_id='ap_gw',
        ssid='GW',
        psk='P',
        ipv4_gateway='10.0.9.1',
        ipv6_gateway='fd11:22:0:9::1',
    )
    self.assertEqual(st_gw.ipv4_addr, '10.0.9.1')
    self.assertEqual(st_gw.ipv6_addr, 'fd11:22:0:9::1')

    # lease.py invalid subnet / invalid ip ValueError branch
    bad_test = SimpleNamespace(
        logger=None,
        execute_device_cmd=lambda dev, cmd: {
            'output': '3: wlan0:\n    inet 999.999.999.999/24 wlan0\n'
        },
    )
    self.assertIsNone(
        wait_for_device_wlan0_ipv4(
            bad_test,
            'd1',
            timeout_s=0.01,
            interval_s=0.005,
            subnet='10.0.1.0/24',
        )
    )

    # Server AP callbacks, update, unregister exception, reassociate_station
    srv = VirtualWiFiServer(host='127.0.0.1')
    self.addCleanup(srv.stop)
    reg_cbs = []
    unreg_cbs = []
    srv.add_ap_registered_callback(reg_cbs.append)
    srv.add_ap_unregistered_callback(unreg_cbs.append)
    srv.add_ap_unregistered_callback(lambda ap_id: 1 / 0)
    ap0 = srv.register_ap('S0', 'Pass0000')
    ap1 = srv.register_ap('S1', 'Pass1111', ap_id='ap1')
    # Update existing ap1 with explicit bssid & subnet override
    srv.register_ap(
        'S1_new',
        'Pass1111',
        ap_id='ap1',
        bssid='02:00:00:00:01:99',
        ipv4_subnet='10.0.99.0/24',
        ipv6_prefix='fd11:22:0:99::/64',
    )
    self.assertEqual(ap1.bssid, '02:00:00:00:01:99')
    self.assertEqual(ap1.ipv4_subnet, '10.0.99.0/24')
    self.assertEqual(len(reg_cbs), 3)
    srv.unregister_ap('ap1')
    self.assertEqual(unreg_cbs, ['ap1'])
    srv.remove_ap_registered_callback(reg_cbs.append)
    srv.remove_ap_unregistered_callback(unreg_cbs.append)
    srv.register_ap('S_tmp', 'PassTmp1', ap_id='ap_tmp')
    srv.unregister_ap('ap_tmp')
    self.assertEqual(len(reg_cbs), 3)
    self.assertEqual(unreg_cbs, ['ap1'])

    # reassociate_station & station update with ap_id + is_non_learning
    with self.assertRaises(ValueError):
      srv.reassociate_station('no_such_sta')
    srv.register_station('sta_r', ap_id='ap0')
    srv.register_station('sta_r', ap_id='ap0', is_non_learning=True)
    srv.register_station('sta_r2')
    srv.reassociate_station('sta_r2', ap_id='ap0')
    self.assertEqual(srv.get_station('sta_r2').state, 'completed')

    # _rpc_register_station with auto_connect & ssid/ap_id, and unassoc drop
    srv.register_ap('S2', 'Pass2222', ap_id='ap2')
    resp = srv._rpc_register_station(
        {'station_id': 'sta_rpc2', 'auto_connect': True, 'ssid': 'S2'}
    )
    self.assertTrue(resp['ok'])
    unassoc = srv.register_station('sta_unassoc')
    unassoc.state = 'completed'
    peer0_sa, peer0_sb = socket.socketpair()
    peer1_sa, peer1_sb = socket.socketpair()
    self.addCleanup(peer0_sa.close)
    self.addCleanup(peer0_sb.close)
    self.addCleanup(peer1_sa.close)
    self.addCleanup(peer1_sb.close)
    p0 = srv.register_station('sta_p0', ap_id='ap0')
    p0.state = 'completed'
    p1 = srv.register_station('sta_p1', ap_id='ap2')
    p1.state = 'completed'
    srv._data_clients['sta_p0'] = peer0_sa
    srv._data_clients['sta_p1'] = peer1_sa
    # len(srv._aps) > 1 and associated_ap_id == '' -> silently drops frame
    srv._relay_l2_frame(
        'sta_unassoc', b'\xff' * 12 + b'\x08\x00' + b'\x00' * 20
    )
    self.assertIsNone(_recv_frame(peer0_sb, timeout=0.05))
    self.assertIsNone(_recv_frame(peer1_sb, timeout=0.05))

  def test_ctrl_iface_and_dbus_edge_paths(self):
    tmp_rt = tempfile.mkdtemp(prefix='multi_ap_edge_dbus_')
    self.addCleanup(shutil.rmtree, tmp_rt, ignore_errors=True)
    srv = VirtualWiFiServer(host='127.0.0.1')
    srv.start()
    self.addCleanup(srv.stop)
    srv.register_ap('EdgeSSID', 'EdgePass123', ap_id='ap0')
    mgr = DockerVirtualWiFiManager(server=srv, runtime_dir=tmp_rt)
    self.addCleanup(mgr.stop_all)
    wpa = WpaSupplicantDbusService(mgr)
    wpa.start()
    self.addCleanup(wpa.stop)

    # resolve_ctrl_reply_path edges
    self.assertIsNone(resolve_ctrl_reply_path('', tmp_rt, 'wlan0'))
    self.assertIsNone(resolve_ctrl_reply_path('..', tmp_rt, 'wlan0'))
    self.assertIsNone(
        resolve_ctrl_reply_path('/nonexistent/wpa_ctrl_1', tmp_rt, 'wlan0')
    )
    ext_file = os.path.join(tmp_rt, 'external_peer')
    with open(ext_file, 'w', encoding='utf-8') as f:
      f.write('')
    # A path outside host_wpa_dir is never a reply target, even if it exists.
    self.assertIsNone(
        resolve_ctrl_reply_path(ext_file, os.path.join(tmp_rt, 'sub'), 'wlan0')
    )

    # WpaCtrlIfaceServer error handling (handler raising -> FAIL\n)
    from cirque.virtual_wifi.wpa_ctrl_socket import WpaCtrlIfaceServer

    bad_ctrl = WpaCtrlIfaceServer(lambda sid, cmd: 1 / 0)
    self.addCleanup(bad_ctrl.stop)
    s_path = bad_ctrl.attach('s_bad', os.path.join(tmp_rt, 'bad_wpa'), 'wlan0')
    cli_path = os.path.join(tmp_rt, 'bad_wpa', 'wpa_ctrl_test')
    cli = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    cli.settimeout(2.0)
    cli.bind(cli_path)
    self.addCleanup(cli.close)
    cli.sendto(b'PING', s_path)
    self.assertEqual(cli.recvfrom(1024)[0], b'FAIL\n')
    # Unnamed peer triggers reply_addr is None path without crashing the server.
    cli2 = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    self.addCleanup(cli2.close)
    cli2.sendto(b'PING', s_path)
    time.sleep(0.05)
    cli.sendto(b'PING', s_path)
    self.assertEqual(cli.recvfrom(1024)[0], b'FAIL\n')

    # attach_container_bus timeout & ctrl_iface edge commands
    self.assertFalse(
        wpa.attach_container_bus(
            'sta_missing', os.path.join(tmp_rt, 'missing.sock'), timeout_s=0.05
        )
    )
    mgr.register_station('sta_edge', idx=4, is_ap=False)
    wpa_dir = mgr.get_container_wpa_ctrl_dir('sta_edge')
    wpa.attach_ctrl_iface('sta_edge', wpa_dir, ifname='wlan0')

    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', ''), 'UNKNOWN COMMAND\n'
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'SET_NETWORK 0'), 'FAIL\n'
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'SET_NETWORK 99 ssid "X"'),
        'FAIL\n',
    )
    nid = wpa._handle_ctrl_command('sta_edge', 'ADD_NETWORK').strip()
    self.assertEqual(
        wpa._handle_ctrl_command(
            'sta_edge', f'SET_NETWORK {nid} ssid {"EdgeSSID".encode().hex()}'
        ),
        'OK\n',
    )
    self.assertEqual(
        wpa._handle_ctrl_command(
            'sta_edge', f'SET_NETWORK {nid} psk "EdgePass123"'
        ),
        'OK\n',
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', f'SET_NETWORK {nid} bssid any'),
        'OK\n',
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', f'SET_NETWORK {nid} disabled 1'),
        'OK\n',
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', f'SET_NETWORK {nid} scan_ssid 1'),
        'OK\n',
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', f'SET_NETWORK {nid} bogus 1'),
        'FAIL\n',
    )
    self.assertIn(
        '[DISABLED]', wpa._handle_ctrl_command('sta_edge', 'LIST_NETWORKS')
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'REASSOCIATE'), 'OK\n'
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'ENABLE_NETWORK all'), 'OK\n'
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'ENABLE_NETWORK 99'), 'FAIL\n'
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'SELECT_NETWORK any'), 'OK\n'
    )
    self.assertTrue(wpa.wait_for_pending_ops('sta_edge', timeout_s=3.0))
    self.assertIn(
        'wpa_state=COMPLETED',
        wpa._handle_ctrl_command('sta_edge', 'STATUS-NO_EVENTS'),
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'REMOVE_NETWORK all'), 'OK\n'
    )
    self.assertTrue(wpa.wait_for_pending_ops('sta_edge', timeout_s=3.0))
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'REMOVE_NETWORK 99'), 'FAIL\n'
    )
    self.assertEqual(
        wpa._handle_ctrl_command('sta_edge', 'SELECT_NETWORK 99'), 'FAIL\n'
    )

    # _on_manager_station_state & RemoveNetwork/RemoveAllNetworks via D-Bus
    fake_conn = mock.MagicMock()
    with wpa._lock:
      wpa._conns['sta_edge'] = fake_conn
      wpa._conn_station[id(fake_conn)] = 'sta_edge'
      wpa._reg_ids_by_conn[id(fake_conn)] = [1]
      wpa._owner_ids_by_conn[id(fake_conn)] = [2]
    # Cover ctrl SCAN/ADD_NETWORK with attached fake_conn and signal helpers.
    self.assertEqual(wpa._handle_ctrl_command('sta_edge', 'SCAN'), 'OK\n')
    n_conn = wpa._handle_ctrl_command('sta_edge', 'ADD_NETWORK').strip()
    wpa._handle_ctrl_command(
        'sta_edge', f'SET_NETWORK {n_conn} ssid "EdgeSSID"'
    )
    before_emits = fake_conn.emit_signal.call_count
    wpa._emit_iface_props_changed(None, {})
    wpa._emit_obj_props_changed(None, '/p', 'i', {})
    self.assertEqual(fake_conn.emit_signal.call_count, before_emits)
    wpa._emit_obj_props_changed(fake_conn, '/p', 'i', {})
    self.assertEqual(fake_conn.emit_signal.call_count, before_emits + 2)
    self.assertIsNone(wpa._extract_scan_filter_ssids(None))
    mgr.connect_station_to_ap('sta_edge', 'EdgeSSID', 'EdgePass123')
    st_e = wpa._get_or_create_station_dict('sta_edge')
    self.assertEqual(st_e.state, 'completed')
    with wpa._lock:
      st_e.bss_paths = []
      self.assertNotEqual(wpa._find_bss_path(st_e, target_ssid='EdgeSSID'), '/')
      wpa._sync_station_from_server_locked(fake_conn, 'sta_edge')
    srv.disconnect_station('sta_edge')
    with wpa._lock:
      pending = wpa._sync_station_from_server_locked(fake_conn, 'sta_edge')
    self.assertTrue(pending)
    mgr.connect_station_to_ap('sta_edge', 'EdgeSSID', 'EdgePass123')
    inv = SimpleNamespace(return_value=lambda v: None)
    wpa._handle_method_call(
        fake_conn,
        ':1.1',
        WPA_IFACE_PATH,
        'fi.w1.wpa_supplicant1.Interface',
        'RemoveAllNetworks',
        GLib.Variant('()', ()),
        inv,
    )
    self.assertTrue(wpa.wait_for_pending_ops('sta_edge', timeout_s=3.0))
    self.assertEqual(st_e.state, 'disconnected')
    with mock.patch.object(Gio, 'bus_unown_name'):
      wpa.detach_station('sta_edge')

  def test_additional_coverage_branches(self):
    """Covers edge error/timeout branches in lease, server, and ctrl_iface."""
    from cirque.virtual_wifi.lease import wait_for_device_wlan0_ipv6
    from cirque.virtual_wifi.wpa_ctrl_socket import (
        WpaCtrlIfaceServer,
        resolve_ctrl_reply_path,
    )

    log_mock = mock.MagicMock()
    empty_test = SimpleNamespace(
        logger=log_mock,
        execute_device_cmd=lambda dev, cmd: {'output': '3: wlan0\n'},
    )
    self.assertEqual(
        wait_for_device_wlan0_ipv6(
            empty_test, 'd1', timeout=0.01, interval_s=0.005
        ),
        [],
    )
    self.assertTrue(log_mock.info.called)

    # WpaCtrlIfaceServer idempotent start & recvfrom/stat OSError guards.
    ctrl_srv = WpaCtrlIfaceServer(lambda sid, cmd: 'PONG\n')
    ctrl_srv.start()
    ctrl_srv.start()
    self.addCleanup(ctrl_srv.stop)
    with tempfile.TemporaryDirectory() as td:
      with mock.patch('os.path.exists', return_value=True), mock.patch(
          'os.stat', side_effect=OSError('bad stat')
      ):
        self.assertIsNone(resolve_ctrl_reply_path('/c/wpa_ctrl_1', td, 'wlan0'))
      bad_ep = SimpleNamespace(
          station_id='s0',
          host_wpa_dir=td,
          ifname='wlan0',
          sock_path=os.path.join(td, 'wlan0'),
          sock=mock.MagicMock(),
      )
      bad_ep.sock.recvfrom.side_effect = OSError('closed')
      ctrl_srv._handle_readable_endpoint(bad_ep)
      bad_ep.sock.sendto.assert_not_called()
      bad_ep.sock.recvfrom.side_effect = None
      bad_ep.sock.recvfrom.return_value = (b'PING', os.path.join(td, 'cli'))
      # A real client socket inside host_wpa_dir is a valid reply target.
      with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as cli_sock:
        cli_sock.bind(os.path.join(td, 'cli'))
        bad_ep.sock.sendto.side_effect = OSError('send err')
        ctrl_srv._handle_readable_endpoint(bad_ep)
        bad_ep.sock.sendto.assert_called_once()

    # Server _rpc_register_station auto_connect with explicit ap_id.
    srv = VirtualWiFiServer(host='127.0.0.1')
    self.addCleanup(srv.stop)
    srv.register_ap('AP_EXPLICIT', 'PassExp1', ap_id='ap_exp')
    resp = srv._rpc_register_station(
        {'station_id': 'sta_exp', 'auto_connect': True, 'ap_id': 'ap_exp'}
    )
    self.assertTrue(resp['ok'])

  def test_reviewer_repair_invariants(self):
    """Covers D-Bus early reply, bssid pinning, UTF-8 SSID, and symlink cmd."""
    from gi.repository import Gio, GLib
    from cirque.virtual_wifi.wpa_dbus_daemon import (
        WPA_IFACE_PATH,
        WpaSupplicantDbusService,
    )

    srv = VirtualWiFiServer(host='127.0.0.1')
    self.addCleanup(srv.stop)
    ap0 = srv.register_ap(
        'SharedSSID',
        'PassA111',
        ap_id='ap0',
        bssid='02:00:00:00:01:01',
    )
    ap1 = srv.register_ap(
        'Café-WiFi',
        'PassB222',
        ap_id='ap1',
        bssid='02:00:00:00:01:02',
    )
    ap2 = srv.register_ap(
        'SharedSSID',
        'PassC333',
        ap_id='ap2',
        bssid='02:00:00:00:01:03',
    )
    with tempfile.TemporaryDirectory() as tmp:
      mgr = DockerVirtualWiFiManager(server=srv, runtime_dir=tmp)
      self.addCleanup(mgr.stop_all)
      wpa = WpaSupplicantDbusService(mgr)
      wpa.start()
      self.addCleanup(wpa.stop)

      # 1. _rpc_connect selects by case-insensitive bssid even on shared SSID.
      mgr.register_station('sta_bssid', idx=0, is_ap=False)
      r_bssid = srv._rpc_connect(
          {'station_id': 'sta_bssid', 'bssid': ap2.bssid.upper()}
      )
      self.assertTrue(r_bssid['ok'])
      self.assertEqual(r_bssid['ap']['ap_id'], 'ap2')

      # 2. _get_bss_property returns UTF-8 bytes for non-ASCII SSIDs.
      fake_conn = SimpleNamespace(
          register_object=lambda *a, **kw: 1,
          emit_signal=lambda *a, **kw: None,
          close=lambda *a, **kw: None,
      )
      with wpa._lock:
        wpa._conns['sta_bssid'] = fake_conn
        wpa._conn_station[id(fake_conn)] = 'sta_bssid'
      st_b = wpa._get_or_create_station_dict('sta_bssid')
      with wpa._lock:
        wpa._refresh_bsss_for_station(fake_conn, 'sta_bssid')
      cafe_bss = next(
          p for p, info in st_b.bsss.items() if info.get('ssid') == ap1.ssid
      )
      ssid_var = wpa._handle_get_property(
          fake_conn,
          ':1.1',
          cafe_bss,
          'fi.w1.wpa_supplicant1.BSS',
          'SSID',
      )
      self.assertEqual(ssid_var.unpack(), list(ap1.ssid.encode('utf-8')))

      # 3. Real Gio.DBusMethodInvocation replies immediately before worker runs.
      gio_inv = mock.MagicMock(spec=Gio.DBusMethodInvocation)
      entered = threading.Event()
      release = threading.Event()
      seen_bssids = []

      def gated_connect(station_id, ssid, psk, **kwargs):
        seen_bssids.append(kwargs.get('bssid'))
        entered.set()
        release.wait(timeout=3.0)
        cb = kwargs.get('on_state_change')
        if cb:
          cb('completed')
        return {'ok': True, 'ap': {'bssid': ap2.bssid, 'ssid': ap2.ssid}}

      with wpa._lock:
        net_p = wpa._create_network_entry_locked(
            None,
            st_b,
            ssid='SharedSSID',
            psk='PassC333',
            bssid=ap2.bssid,
            enabled=True,
        )
      with mock.patch.object(
          mgr, 'connect_station_to_ap', side_effect=gated_connect
      ):
        wpa._dispatch_select_network(None, 'sta_bssid', st_b, net_p, gio_inv)
        # Reply must already be returned while connect_station_to_ap blocks.
        self.assertTrue(entered.wait(timeout=2.0))
        gio_inv.return_value.assert_called_once()
        self.assertEqual(st_b.state, 'associating')
        release.set()
        self.assertTrue(wpa.wait_for_pending_ops('sta_bssid', timeout_s=3.0))
      self.assertEqual(seen_bssids, [ap2.bssid])

      # Disconnect with real Gio.DBusMethodInvocation also replies immediately.
      disc_inv = mock.MagicMock(spec=Gio.DBusMethodInvocation)
      disc_enter = threading.Event()
      disc_rel = threading.Event()

      def gated_disc(*args, **kwargs):
        disc_enter.set()
        disc_rel.wait(timeout=3.0)
        return {'ok': True}

      with mock.patch.object(mgr, 'disconnect_station', side_effect=gated_disc):
        wpa._dispatch_disconnect(None, 'sta_bssid', st_b, disc_inv)
        self.assertTrue(disc_enter.wait(timeout=2.0))
        disc_inv.return_value.assert_called_once()
        disc_rel.set()
        self.assertTrue(wpa.wait_for_pending_ops('sta_bssid', timeout_s=3.0))

      # 4. Superseded op_seq suppresses error log when completed was skipped.
      with mock.patch.object(
          mgr, 'connect_station_to_ap', return_value={'ok': True}
      ), mock.patch('cirque.virtual_wifi.wpa_dbus_daemon.logger') as wpa_log:
        st_b.op_seq = 10
        ok = wpa._complete_network_selection(
            None, 'sta_bssid', st_b, net_p, expected_seq=9
        )
        self.assertFalse(ok)

        # Simulate cancellation arriving while connect_station_to_ap ran.
        def cancel_mid_connect(*args, **kwargs):
          st_b.op_seq = 99
          return {'ok': True}

        with mock.patch.object(
            mgr, 'connect_station_to_ap', side_effect=cancel_mid_connect
        ):
          st_b.op_seq = 10
          self.assertFalse(
              wpa._complete_network_selection(
                  None, 'sta_bssid', st_b, net_p, expected_seq=10
              )
          )
        wpa_log.error.assert_not_called()

      # 5. Verify rm -rf + ln -sfn /run/wpa_supplicant /var/run/wpa_supplicant.
      exec_cmds = []
      fake_node = SimpleNamespace(
          container=SimpleNamespace(
              id='cid_w',
              exec_run=lambda cmd, **kw: exec_cmds.append(cmd)
              or SimpleNamespace(exit_code=0, output=b''),
          ),
          tap_interface='',
          is_tap_station=False,
      )
      mac_sym, ip4_sym, ip6_sym = mgr.register_station(
          'sta_sym', idx=4, is_ap=False
      )
      mgr.setup_container_interface(
          'sta_sym', fake_node, mac_sym, ip4_sym, ip6_sym, auto_connect=False
      )
      joined = '\n'.join(str(c) for c in exec_cmds)
      self.assertIn('rm -rf /var/run/wpa_supplicant', joined)
      self.assertIn(
          'ln -sfn /run/wpa_supplicant /var/run/wpa_supplicant', joined
      )

  def test_flush_station_l3_state_does_not_self_kill_real_shell(self):
    """Real sh -c execution of _flush_station_l3_state must not self-kill."""
    captured = []
    fake_container = SimpleNamespace(
        exec_run=lambda cmd, **kw: captured.append(cmd)
        or SimpleNamespace(exit_code=0, output=b'')
    )
    DockerVirtualWiFiManager._flush_station_l3_state(
        fake_container, is_tap=False, old_ipv6_prefix='fd11:22::/64'
    )
    self.assertEqual(len(captured), 1)
    flush_cmd = captured[0]
    self.assertIsInstance(flush_cmd, list)
    self.assertEqual(flush_cmd[:2], ['sh', '-c'])
    inner_script = flush_cmd[2]
    self.assertIn('pkill -9 -x dhcpcd 2>/dev/null || true', inner_script)
    self.assertNotIn("pkill -9 -f 'dhcpcd.*wlan0'", inner_script)
    self.assertIn('ip -6 route del "$1" dev wlan0', inner_script)
    self.assertEqual(flush_cmd[3:], ['_', 'fd11:22::/64'])

    with tempfile.TemporaryDirectory() as stub_dir:
      for tool_name in ('dhcpcd', 'rm', 'ip'):
        stub_path = os.path.join(stub_dir, tool_name)
        with open(stub_path, 'w') as f:
          f.write('#!/bin/sh\nexit 0\n')
        os.chmod(stub_path, 0o755)
      env = dict(os.environ)
      env['PATH'] = f"{stub_dir}:{env.get('PATH', '')}"
      proc = subprocess.run(
          ['sh', '-c', f'{inner_script}; echo FLUSH_COMPLETED', *flush_cmd[3:]],
          env=env,
          capture_output=True,
          text=True,
          timeout=10,
      )
    self.assertEqual(proc.returncode, 0, msg=f'stderr={proc.stderr!r}')
    self.assertIn('FLUSH_COMPLETED', proc.stdout)

  def test_connect_station_to_ap_flushes_l3_only_on_ap_switch(self):
    """_flush_station_l3_state runs on cross-AP roam, not initial or same-AP."""
    srv = VirtualWiFiServer(host='127.0.0.1')
    srv.start()
    self.addCleanup(srv.stop)
    srv.register_ap('GUARD_AP_1', 'Pass1111', ap_id='ap_g1')
    srv.register_ap('GUARD_AP_2', 'Pass2222', ap_id='ap_g2')
    with tempfile.TemporaryDirectory() as td:
      mgr = DockerVirtualWiFiManager(server=srv, runtime_dir=td)
      self.addCleanup(mgr.stop_all)
      exec_cmds = []
      fake_node = SimpleNamespace(
          container=SimpleNamespace(
              id='cid_guard',
              exec_run=lambda cmd, **kw: exec_cmds.append(str(cmd))
              or SimpleNamespace(exit_code=0, output=b''),
          ),
          tap_interface='',
          is_tap_station=False,
      )
      mgr.register_station('sta_guard', idx=5, is_ap=False)
      mgr._station_nodes['sta_guard'] = fake_node

      # 1. Initial association (prev_ap_id == ''): no L3 flush.
      res1 = mgr.connect_station_to_ap('sta_guard', 'GUARD_AP_1', 'Pass1111')
      self.assertTrue(res1['ok'])
      self.assertNotIn('dhcpcd -k -4 wlan0', '\n'.join(exec_cmds))

      # 2. Same-AP re-association (prev_ap_id == target_ap_id): no L3 flush.
      exec_cmds.clear()
      res2 = mgr.connect_station_to_ap('sta_guard', 'GUARD_AP_1', 'Pass1111')
      self.assertTrue(res2['ok'])
      self.assertNotIn('dhcpcd -k -4 wlan0', '\n'.join(exec_cmds))

      # 3. Cross-AP switch (prev_ap_id != target_ap_id): L3 flush executes.
      exec_cmds.clear()
      res3 = mgr.connect_station_to_ap('sta_guard', 'GUARD_AP_2', 'Pass2222')
      self.assertTrue(res3['ok'])
      joined = '\n'.join(exec_cmds)
      self.assertIn('dhcpcd -k -4 wlan0', joined)
      self.assertIn('pkill -9 -x dhcpcd 2>/dev/null || true', joined)


class TestMultiApL3FlushRegression(unittest.TestCase):
  """Zero-mock regression tests for Disconnect/SelectNetwork/Remove L3 flush."""

  def setUp(self):
    self.tmp_dir = tempfile.mkdtemp(prefix='cirque_l3_flush_')
    self.addCleanup(shutil.rmtree, self.tmp_dir, True)
    self.stub_dir = os.path.join(self.tmp_dir, 'stubs')
    os.makedirs(self.stub_dir, exist_ok=True)
    self.shell_log = os.path.join(self.tmp_dir, 'shell_cmds.log')
    for tool_name in ('dhcpcd', 'rm', 'ip', 'pkill', 'sysctl'):
      stub_path = os.path.join(self.stub_dir, tool_name)
      with open(stub_path, 'w') as f:
        f.write(
            '#!/bin/sh\n'
            f'printf "%s %s\\n" "{tool_name}" "$*" >> "{self.shell_log}"\n'
            'exit 0\n'
        )
      os.chmod(stub_path, 0o755)
    self.shell_env = dict(os.environ)
    self.shell_env['PATH'] = f"{self.stub_dir}:{self.shell_env.get('PATH', '')}"

    self.server = VirtualWiFiServer(host='127.0.0.1')
    self.server.start()
    self.addCleanup(self.server.stop)
    self.ap1 = self.server.register_ap(
        'AP_ONE',
        'PassOne11',
        ap_id='ap1',
        bssid='02:00:00:00:01:01',
        ipv4_subnet='10.0.1.0/24',
        ipv6_prefix='fd11:22::/64',
    )
    self.ap2 = self.server.register_ap(
        'AP_TWO',
        'PassTwo22',
        ap_id='ap2',
        bssid='02:00:00:00:02:02',
        ipv4_subnet='10.0.2.0/24',
        ipv6_prefix='fd11:22:0:2::/64',
    )
    self.mgr = DockerVirtualWiFiManager(
        server=self.server, runtime_dir=os.path.join(self.tmp_dir, 'rt')
    )
    self.addCleanup(self.mgr.stop_all)
    self.wpa = WpaSupplicantDbusService(docker_manager=self.mgr)
    self.addCleanup(self.wpa.stop)

    self.exec_cmds = []
    self.node = self._make_shell_node('sta_l3')
    self.mgr.register_station('sta_l3', idx=4, is_ap=False)
    self.mgr._station_nodes['sta_l3'] = self.node

  def _make_shell_node(self, sid: str):
    def _exec_run(cmd, **kw):
      cmd_str = str(cmd)
      self.exec_cmds.append(cmd_str)
      if not kw.get('detach') and isinstance(cmd, list) and cmd[:2] == ['sh', '-c']:
        proc = subprocess.run(
            cmd,
            env=self.shell_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return SimpleNamespace(
            exit_code=proc.returncode, output=proc.stdout.encode('utf-8')
        )
      if (
          not kw.get('detach')
          and cmd_str.startswith('sh -c "')
          and cmd_str.endswith('"')
      ):
        inner = cmd_str[len('sh -c "') : -1]
        proc = subprocess.run(
            ['sh', '-c', inner],
            env=self.shell_env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return SimpleNamespace(
            exit_code=proc.returncode, output=proc.stdout.encode('utf-8')
        )
      return SimpleNamespace(exit_code=0, output=b'')

    return SimpleNamespace(
        container=SimpleNamespace(id=f'cid_{sid}', exec_run=_exec_run),
        tap_interface='',
        is_tap_station=False,
        wifi_ipv4='',
        wifi_ipv6='',
    )

  def _read_shell_log(self) -> str:
    if not os.path.exists(self.shell_log):
      return ''
    with open(self.shell_log, 'r') as f:
      return f.read()

  def _clear_logs(self) -> None:
    self.exec_cmds.clear()
    if os.path.exists(self.shell_log):
      os.unlink(self.shell_log)

  def _add_networks(self):
    n1 = self.wpa._handle_ctrl_command('sta_l3', 'ADD_NETWORK').strip()
    self.wpa._handle_ctrl_command('sta_l3', f'SET_NETWORK {n1} ssid "AP_ONE"')
    self.wpa._handle_ctrl_command(
        'sta_l3', f'SET_NETWORK {n1} psk "PassOne11"'
    )
    n2 = self.wpa._handle_ctrl_command('sta_l3', 'ADD_NETWORK').strip()
    self.wpa._handle_ctrl_command('sta_l3', f'SET_NETWORK {n2} ssid "AP_TWO"')
    self.wpa._handle_ctrl_command(
        'sta_l3', f'SET_NETWORK {n2} psk "PassTwo22"'
    )
    return (
        f'{WPA_IFACE_PATH}/Networks/{n1}',
        f'{WPA_IFACE_PATH}/Networks/{n2}',
    )

  def test_disconnect_then_select_network_preemption_flushes_l3(self):
    """Disconnect -> SelectNetwork(ap2) preemption flushes ap1 v4/v6 state."""
    net1, net2 = self._add_networks()
    st = self.wpa._get_or_create_station_dict('sta_l3')
    self.wpa._dispatch_select_network(None, 'sta_l3', st, net1)
    self.assertEqual(st.state, 'completed')
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))

    self._clear_logs()
    # Preempt async disconnect immediately with async SelectNetwork(net2).
    self.wpa._dispatch_disconnect(
        None, 'sta_l3', st, force_async=True
    )
    self.wpa._dispatch_select_network(
        None, 'sta_l3', st, net2, force_async=True
    )
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_l3', timeout_s=5.0))

    self.assertEqual(st.state, 'completed')
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))
    self.assertEqual(
        self.mgr._station_last_l3.get('sta_l3'),
        ('ap2', 'fd11:22:0:2::/64'),
    )
    shell_out = self._read_shell_log()
    self.assertIn('dhcpcd -k -4 wlan0', shell_out)
    self.assertIn('ip -6 route del fd11:22::/64 dev wlan0', shell_out)
    self.assertIn('ip -6 addr flush dev wlan0 scope global', shell_out)
    self.assertIn('ip -6 route replace fd11:22:0:2::/64 dev wlan0', shell_out)

  def test_standalone_disconnect_flushes_ipv6_prefix_route(self):
    """Standalone DISCONNECT passes ap1 IPv6 prefix to L3 flush."""
    net1, _ = self._add_networks()
    st = self.wpa._get_or_create_station_dict('sta_l3')
    self.wpa._dispatch_select_network(None, 'sta_l3', st, net1)
    self.assertEqual(st.state, 'completed')

    self._clear_logs()
    self.assertEqual(
        self.wpa._handle_ctrl_command('sta_l3', 'DISCONNECT'), 'OK\n'
    )
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_l3', timeout_s=5.0))

    self.assertEqual(st.state, 'disconnected')
    self.assertEqual(st.current_bss, '/')
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))
    self.assertNotIn('sta_l3', self.mgr._station_last_l3)
    shell_out = self._read_shell_log()
    self.assertIn('dhcpcd -k -4 wlan0', shell_out)
    self.assertIn('ip -6 route del fd11:22::/64 dev wlan0', shell_out)

  def test_same_ap_reconnect_flushes_only_after_disconnect(self):
    """Direct same-AP skips flush; post-Disconnect same-AP flushes."""
    net1, _ = self._add_networks()
    st = self.wpa._get_or_create_station_dict('sta_l3')
    self.wpa._dispatch_select_network(None, 'sta_l3', st, net1)

    # 1. Direct same-AP SelectNetwork without prior Disconnect: zero flush.
    self._clear_logs()
    self.wpa._dispatch_select_network(None, 'sta_l3', st, net1)
    self.assertEqual(st.state, 'completed')
    self.assertNotIn('dhcpcd -k -4 wlan0', self._read_shell_log())

    # 2. Disconnect -> same-AP SelectNetwork preemption: must flush stale L3.
    self._clear_logs()
    self.wpa._dispatch_disconnect(None, 'sta_l3', st, force_async=True)
    self.wpa._dispatch_select_network(
        None, 'sta_l3', st, net1, force_async=True
    )
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_l3', timeout_s=5.0))
    self.assertEqual(st.state, 'completed')
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))
    shell_out = self._read_shell_log()
    self.assertIn('dhcpcd -k -4 wlan0', shell_out)
    self.assertIn('ip -6 route del fd11:22::/64 dev wlan0', shell_out)

  def test_disconnect_then_remove_network_and_remove_all_flushes_l3(self):
    """RemoveNetwork / RemoveAllNetworks while disconnected flushes L3."""
    net1, _ = self._add_networks()
    n1 = net1.rsplit('/', 1)[-1]
    st = self.wpa._get_or_create_station_dict('sta_l3')
    self.wpa._dispatch_select_network(None, 'sta_l3', st, net1)

    # Disconnect sets state='disconnected' and pending_l3_flush=True, then
    # REMOVE_NETWORK bumps op_seq and still schedules cleanup.
    self._clear_logs()
    self.mgr.begin_station_disconnect('sta_l3')
    with self.wpa._lock:
      st.state = 'disconnected'
      st.current_bss = '/'
    self.assertTrue(self.mgr.has_pending_l3_flush('sta_l3'))
    self.assertEqual(
        self.wpa._handle_ctrl_command('sta_l3', f'REMOVE_NETWORK {n1}'), 'OK\n'
    )
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_l3', timeout_s=5.0))
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))
    self.assertIn(
        'ip -6 route del fd11:22::/64 dev wlan0', self._read_shell_log()
    )

    # Repeat for D-Bus RemoveAllNetworks when state=='disconnected'.
    net1_b, _ = self._add_networks()
    self.wpa._dispatch_select_network(None, 'sta_l3', st, net1_b)
    self._clear_logs()
    self.mgr.begin_station_disconnect('sta_l3')
    with self.wpa._lock:
      st.state = 'disconnected'
      st.current_bss = '/'
    inv = SimpleNamespace(return_value=lambda v: None)
    emitted = []
    def _record_signal(*a):
      if len(a) > 4:
        unpacked = a[4].unpack()
        if unpacked:
          emitted.append(unpacked[1] if len(unpacked) > 1 else unpacked[0])
    fake_conn = _make_recording_conn(_record_signal)
    with self.wpa._lock:
      self.wpa._conn_station[id(fake_conn)] = 'sta_l3'
    self.wpa._handle_method_call(
        fake_conn,
        ':1.2',
        WPA_IFACE_PATH,
        'fi.w1.wpa_supplicant1.Interface',
        'RemoveAllNetworks',
        GLib.Variant('()', ()),
        inv,
    )
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_l3', timeout_s=5.0))
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))
    self.assertIn(
        'ip -6 route del fd11:22::/64 dev wlan0', self._read_shell_log()
    )

  def test_pre_handshake_and_handshake_abort_flush_when_pending_l3(self):
    """Pre-handshake and handshake aborts flush when pending L3 is set."""
    res = self.mgr.connect_station_to_ap('sta_l3', 'AP_ONE', 'PassOne11')
    self.assertTrue(res['ok'])
    self._clear_logs()
    self.mgr.begin_station_disconnect('sta_l3')
    self.assertTrue(self.mgr.has_pending_l3_flush('sta_l3'))

    # 1. Pre-handshake connect_rejected (unknown SSID) still flushes ap1 L3.
    bad_ssid = self.mgr.connect_station_to_ap(
        'sta_l3', 'NO_SUCH_SSID', 'Pass1234'
    )
    self.assertFalse(bad_ssid['ok'])
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))
    self.assertIn(
        'ip -6 route del fd11:22::/64 dev wlan0', self._read_shell_log()
    )

    # 2. Handshake abort (wrong PSK) after Disconnect still flushes ap1 L3.
    res2 = self.mgr.connect_station_to_ap('sta_l3', 'AP_ONE', 'PassOne11')
    self.assertTrue(res2['ok'])
    self._clear_logs()
    self.mgr.begin_station_disconnect('sta_l3')
    bad_psk = self.mgr.connect_station_to_ap('sta_l3', 'AP_TWO', 'WrongPass')
    self.assertFalse(bad_psk['ok'])
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))
    self.assertIn(
        'ip -6 route del fd11:22::/64 dev wlan0', self._read_shell_log()
    )

  def test_select_network_resets_current_bss_and_cleanup_on_unregister(self):
    """SelectNetwork resets CurrentBSS to '/'; unregister cleans L3 state."""
    net1, net2 = self._add_networks()
    st = self.wpa._get_or_create_station_dict('sta_l3')
    self.wpa._dispatch_select_network(None, 'sta_l3', st, net1)
    self.assertNotEqual(st.current_bss, '/')

    emitted = []
    def _record_signal(*a):
      if len(a) > 4:
        unpacked = a[4].unpack()
        if unpacked:
          emitted.append(unpacked[1] if len(unpacked) > 1 else unpacked[0])
    fake_conn = _make_recording_conn(_record_signal)
    self.wpa._dispatch_select_network(
        fake_conn, 'sta_l3', st, net2, force_async=True
    )
    self.assertEqual(emitted[0].get('State'), 'associating')
    self.assertEqual(emitted[0].get('CurrentBSS'), '/')
    self.assertTrue(self.wpa.wait_for_pending_ops('sta_l3', timeout_s=5.0))

    self.mgr.begin_station_disconnect('sta_l3')
    self.assertTrue(self.mgr.has_pending_l3_flush('sta_l3'))
    self.mgr.unregister_station('sta_l3')
    self.assertFalse(self.mgr.has_pending_l3_flush('sta_l3'))
    self.assertNotIn('sta_l3', self.mgr._station_last_l3)


if __name__ == '__main__':
  unittest.main()
