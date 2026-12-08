# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Hermetic unit tests covering edge branches in VirtualWiFiServer.

Targets uncovered branches in cirque/virtual_wifi/server.py:
  - UDP port 5540 edge detection (_is_udp5540_frame)
  - AP registered callback exception handling
  - Disconnect station with station PCAP writer cleanup
  - EAPOL frame sending failure (broken socket) and PCAP logging
  - EAPOL handshake initiation with unknown AP
  - Process EAPOL frame edge cases (unknown station/auth, unknown AP,
    decode error, replay counter mismatch, missing PTK, invalid Msg4 MIC,
    unhandled frame)
  - Raw frame relaying EAPOL interception with PCAP writers enabled
  - Data frame relaying with PCAP writers (medium, src, peer writers)
  - RPC endpoints: auto_connect initiate, connect to unknown/known AP,
    initiate_eapol RPC, process_eapol RPC
  - Server start/stop with PCAP writers cleanup
"""

import hashlib
import json
import os
import shutil
import socket
import stat
import struct
import tempfile
import time
import unittest
from unittest.mock import patch

from cirque.virtual_wifi.docker_wifi_bridge import DockerVirtualWiFiManager

from cirque.virtual_wifi.eapol import (
    EAPOL_VERSION_1,
    EapolKeyFrame,
    KEY_DESC_VERSION_HMAC_SHA1_AES,
    KEY_INFO_KEY_MIC,
    KEY_INFO_KEY_TYPE_PAIRWISE,
    KEY_INFO_SECURE,
    build_gtk_kde,
    decode_eapol_key_frame,
)
from cirque.virtual_wifi.server import (
    VirtualWiFiAuthState,
    VirtualWiFiServer,
    _is_udp5540_frame,
)
from cirque.virtual_wifi.wpa2_crypto import (
    compute_mic,
    derive_ptk,
    pbkdf2_sha1_pmk,
)
from cirque.virtual_wifi.wpa_ctrl_socket import (
    WpaCtrlIfaceServer,
    _CtrlEndpoint,
    resolve_ctrl_reply_path,
)


class TestVirtualWiFiServerEdges(unittest.TestCase):
  """Hermetic test cases targeting edge branches in VirtualWiFiServer."""

  def setUp(self):
    self.tmp_dir = tempfile.mkdtemp(prefix='vwifi_edge_test_')
    self.server = VirtualWiFiServer(pcap_dir=self.tmp_dir)

  def tearDown(self):
    self.server.stop()
    if os.path.exists(self.tmp_dir):
      shutil.rmtree(self.tmp_dir, ignore_errors=True)

  def test_is_udp5540_frame_edges(self):
    """Test _is_udp5540_frame with short frames, non-UDP protocols, and IPv6."""
    # Frame too short for Ethernet header
    self.assertFalse(_is_udp5540_frame(b'\x00' * 10))

    # IPv4 frame too short (< 34 bytes)
    eth_short_ip4 = b'\x00' * 12 + struct.pack('!H', 0x0800) + b'\x45\x00'
    self.assertFalse(_is_udp5540_frame(eth_short_ip4))

    # IPv4 frame with TCP (protocol 6) instead of UDP (17) -> L174
    ip_tcp = bytearray(34)
    ip_tcp[0] = 0x45
    ip_tcp[9] = 6  # TCP
    eth_tcp = b'\x00' * 12 + struct.pack('!H', 0x0800) + bytes(ip_tcp)
    self.assertFalse(_is_udp5540_frame(eth_tcp))

    # IPv6 frame too short (< 62 bytes) -> L179
    eth_short_ip6 = (
        b'\x00' * 12 + struct.pack('!H', 0x86DD) + bytes([0x60]) + b'\x00' * 40
    )
    self.assertFalse(_is_udp5540_frame(eth_short_ip6))

    # IPv6 with Next Header != UDP (e.g. TCP = 6)
    ip6_hdr = bytearray(40)
    ip6_hdr[0] = 0x60
    ip6_hdr[6] = 6  # Next Header TCP
    eth_ip6_tcp = (
        b'\x00' * 12 + struct.pack('!H', 0x86DD) + bytes(ip6_hdr) + b'\x00' * 10
    )
    self.assertFalse(_is_udp5540_frame(eth_ip6_tcp))

    # Valid IPv6 UDP frame to port 5540
    ip6_udp = bytearray(40)
    ip6_udp[0] = 0x60
    ip6_udp[6] = 17  # Next Header UDP
    udp_hdr = struct.pack('!HHHH', 12345, 5540, 8, 0)
    eth_ip6_udp5540 = (
        b'\x00' * 12 + struct.pack('!H', 0x86DD) + bytes(ip6_udp) + udp_hdr
    )
    self.assertTrue(_is_udp5540_frame(eth_ip6_udp5540))

  def test_ap_registered_callback_exception_handling(self):
    """Verify that exceptions raised in AP registered callbacks are caught."""

    def _exploding_callback(ap_state):
      raise RuntimeError('Simulated callback explosion')

    self.server.add_ap_registered_callback(_exploding_callback)
    # Registering AP triggers the callback -> L449-450
    ap = self.server.register_ap('TestSSID', 'TestPassword123')
    self.assertIsNotNone(ap)
    self.assertEqual(ap.ssid, 'TestSSID')

  def test_disconnect_station_with_pcap_writer(self):
    """Verify disconnect_station closes any open station PCAP writer."""
    self.server.register_station('sta1')
    writer = self.server._get_or_create_sta_pcap_writer('sta1')
    self.assertIsNotNone(writer)
    self.assertIn('sta1', self.server._pcap_sta_writers)

    # Unregistering sta1 should close and remove the pcap writer -> L517
    self.server.unregister_station('sta1')
    self.assertNotIn('sta1', self.server._pcap_sta_writers)

  def test_send_eapol_frame_with_closed_socket_and_pcap(self):
    """Verify _send_eapol_frame_to_station logs to PCAP and handles broken sock.
    """
    self.server.register_station('sta_sock')
    # Create a closed socket and place it in _data_clients
    s1, s2 = socket.socketpair()
    self.server._data_clients['sta_sock'] = s1
    s2.close()
    s1.close()  # socket is closed, sendall will raise OSError -> L596-597

    res = self.server._send_eapol_frame_to_station(
        'sta_sock', '02:00:00:00:01:00', '02:00:00:00:02:00', b'\x00' * 20
    )
    self.assertFalse(res)

  def test_initiate_eapol_handshake_unknown_ap(self):
    """Verify initiate_eapol_handshake rejects unknown AP without orphan STA."""
    res = self.server.initiate_eapol_handshake('sta_x', 'ap_nonexistent')
    self.assertIsNone(res)
    # Unknown AP must never mutate self._stations with an orphan station entry.
    self.assertIsNone(self.server.get_station('sta_x'))

    # Already-registered station is reset to disconnected on unknown AP.
    existing = self.server.register_station('sta_existing')
    existing.state = 'completed'
    res2 = self.server.initiate_eapol_handshake(
        'sta_existing', 'ap_nonexistent'
    )
    self.assertIsNone(res2)
    self.assertEqual(existing.state, 'disconnected')

  def test_process_eapol_frame_edge_cases(self):
    """Verify process_eapol_frame failure branches."""
    # 1. No station or auth state -> L662-663
    ok, resp = self.server.process_eapol_frame('unknown_sta', b'\x00' * 20)
    self.assertFalse(ok)
    self.assertIsNone(resp)

    # 2. Station exists, but AP disappeared from _aps -> L667
    self.server.register_station('sta_eapol')
    self.server._auth_states['sta_eapol'] = VirtualWiFiAuthState(
        ap_id='ap_ghost',
        station_mac='02:00:00:00:02:01',
        anonce=b'\x01' * 32,
    )
    ok, resp = self.server.process_eapol_frame('sta_eapol', b'\x00' * 20)
    self.assertFalse(ok)
    self.assertIsNone(resp)

    # 3. Target AP exists, but eapol_bytes cannot be decoded -> L673-675
    ap = self.server.register_ap('MyAP', 'Password123', ap_id='ap_real')
    self.server._auth_states['sta_eapol'].ap_id = ap.ap_id
    ok, resp = self.server.process_eapol_frame('sta_eapol', b'invalid_eapol')
    self.assertFalse(ok)
    self.assertIsNone(resp)

    # 4. Msg2 replay counter mismatch -> L681-683
    msg1 = self.server.initiate_eapol_handshake(
        'sta_eapol', ap.ap_id, send_data_client=False
    )
    self.assertIsNotNone(msg1)
    auth_state = self.server._auth_states['sta_eapol']
    # Build Msg2 with wrong replay_counter
    key_info_msg2 = (
        KEY_INFO_KEY_TYPE_PAIRWISE
        | KEY_INFO_KEY_MIC
        | KEY_DESC_VERSION_HMAC_SHA1_AES
    )
    bad_msg2 = EapolKeyFrame(
        version=EAPOL_VERSION_1,
        descriptor_type=2,
        key_info=key_info_msg2,
        key_length=16,
        replay_counter=auth_state.replay_counter + 999,
        nonce=b'\x02' * 32,
        iv=b'\x00' * 16,
        rsc=0,
        mic=b'\x00' * 16,
        key_data=b'',
    )
    ok, resp = self.server.process_eapol_frame(
        'sta_eapol', bad_msg2.encode(), send_data_client=False
    )
    self.assertFalse(ok)
    self.assertIsNone(resp)

    # 5. WAIT_MSG4 state: replay counter mismatch -> L748-750
    auth_state.state = 'WAIT_MSG4'
    auth_state.replay_counter = 5
    key_info_msg4 = (
        KEY_INFO_KEY_TYPE_PAIRWISE
        | KEY_INFO_KEY_MIC
        | KEY_INFO_SECURE
        | KEY_DESC_VERSION_HMAC_SHA1_AES
    )
    msg4_wrong_replay = EapolKeyFrame(
        version=EAPOL_VERSION_1,
        descriptor_type=2,
        key_info=key_info_msg4,
        key_length=16,
        replay_counter=2,  # mismatch with 5
        nonce=b'\x00' * 32,
        iv=b'\x00' * 16,
        rsc=0,
        mic=b'\x00' * 16,
        key_data=b'',
    )
    ok, resp = self.server.process_eapol_frame(
        'sta_eapol', msg4_wrong_replay.encode(), send_data_client=False
    )
    self.assertFalse(ok)
    self.assertIsNone(resp)

    # 6. WAIT_MSG4 state: auth_state.ptk is None -> L753
    msg4_matched_replay = EapolKeyFrame(
        version=EAPOL_VERSION_1,
        descriptor_type=2,
        key_info=key_info_msg4,
        key_length=16,
        replay_counter=5,
        nonce=b'\x00' * 32,
        iv=b'\x00' * 16,
        rsc=0,
        mic=b'\x00' * 16,
        key_data=b'',
    )
    auth_state.ptk = None
    ok, resp = self.server.process_eapol_frame(
        'sta_eapol', msg4_matched_replay.encode(), send_data_client=False
    )
    self.assertFalse(ok)
    self.assertIsNone(resp)

    # 7. WAIT_MSG4 state: Msg4 MIC verification failed -> L757-760
    sta = self.server.get_station('sta_eapol')
    pmk = pbkdf2_sha1_pmk(ap.psk, ap.ssid)
    ptk = derive_ptk(
        pmk,
        aa_mac=bytes.fromhex(ap.bssid.replace(':', '')),
        spa_mac=bytes.fromhex(sta.mac_addr.replace(':', '')),
        anonce=auth_state.anonce,
        snonce=b'\x03' * 32,
    )
    auth_state.ptk = ptk
    # Provide bad MIC
    msg4_bad_mic = EapolKeyFrame(
        version=EAPOL_VERSION_1,
        descriptor_type=2,
        key_info=key_info_msg4,
        key_length=16,
        replay_counter=5,
        nonce=b'\x00' * 32,
        iv=b'\x00' * 16,
        rsc=0,
        mic=b'\xff' * 16,
        key_data=b'',
    )
    ok, resp = self.server.process_eapol_frame(
        'sta_eapol', msg4_bad_mic.encode(), send_data_client=False
    )
    self.assertFalse(ok)
    self.assertIsNone(resp)
    self.assertEqual(sta.state, 'disconnected')
    self.assertNotIn('sta_eapol', self.server._auth_states)

    # 8. Unrecognized or out-of-order EAPOL frame -> L771-772
    self.server._auth_states['sta_eapol'] = auth_state
    odd_frame = EapolKeyFrame(
        version=EAPOL_VERSION_1,
        descriptor_type=2,
        key_info=0,  # neither Msg2 nor Msg4
        key_length=16,
        replay_counter=1,
        nonce=b'\x00' * 32,
        iv=b'\x00' * 16,
        rsc=0,
        mic=b'\x00' * 16,
        key_data=b'',
    )
    ok, resp = self.server.process_eapol_frame(
        'sta_eapol', odd_frame.encode(), send_data_client=False
    )
    self.assertFalse(ok)
    self.assertIsNone(resp)

  def test_relay_eapol_and_data_frames_pcap_coverage(self):
    """Verify _relay_frame handles EAPOL intercept and data frame PCAP writers.
    """
    self.server.register_ap('TestAP', 'Password123', ap_id='ap0')
    sta1 = self.server.register_station('sta1')
    sta2 = self.server.register_station('sta2')
    sta1.state = 'completed'
    sta2.state = 'completed'

    # Set up client sockets
    s1_a, s1_b = socket.socketpair()
    s2_a, s2_b = socket.socketpair()
    self.server._data_clients['sta1'] = s1_a
    self.server._data_clients['sta2'] = s2_a

    # Ensure PCAP writers exist -> L843, 845, 848
    self.server._get_or_create_sta_pcap_writer('sta1')
    self.server._get_or_create_sta_pcap_writer('sta2')

    # Send EAPOL frame through _relay_frame -> L840-850
    eapol_frame = (
        b'\xff\xff\xff\xff\xff\xff'
        + b'\x02\x00\x00\x00\x01\x00'
        + struct.pack('!H', 0x888E)
        + b'\x01\x03\x00\x00'
    )
    self.server._relay_l2_frame('sta1', eapol_frame)

    # Send IPv4 broadcast data frame -> L900, 903, 909
    ip_hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45,
        0,
        28,
        1,
        0,
        64,
        17,
        0,
        socket.inet_aton('10.0.1.2'),
        socket.inet_aton('255.255.255.255'),
    )
    udp_hdr = struct.pack('!HHHH', 5540, 5540, 8, 0)
    data_frame = (
        b'\xff\xff\xff\xff\xff\xff'
        + bytes.fromhex(sta1.mac_addr.replace(':', ''))
        + struct.pack('!H', 0x0800)
        + ip_hdr
        + udp_hdr
    )
    self.server._relay_l2_frame('sta1', data_frame)
    self.assertEqual(self.server._relayed_data_frames, 1)
    self.assertEqual(self.server._relayed_udp5540_frames, 1)

    s1_a.close()
    s1_b.close()
    s2_a.close()
    s2_b.close()

  def test_rpc_methods_coverage(self):
    """Verify _rpc_register_station, _rpc_connect, _rpc_initiate_eapol,
    and _rpc_process_eapol.
    """
    # 1. _rpc_register_station with auto_connect -> L1003-1004
    self.server.register_ap('APAuto', 'Password123', ap_id='ap_auto')
    reg_req = {
        'station_id': 'sta_auto',
        'auto_connect': True,
    }
    resp = self.server._rpc_register_station(reg_req)
    self.assertTrue(resp.get('ok'))
    sta = self.server.get_station('sta_auto')
    self.assertEqual(sta.state, 'authenticating')

    # 2. _rpc_connect by ap_id -> L1018, 1032
    # Successful connect
    conn_req = {'station_id': 'sta_conn', 'ap_id': 'ap_auto'}
    resp = self.server._rpc_connect(conn_req)
    self.assertTrue(resp.get('ok'))
    self.assertEqual(resp.get('status'), 'handshake_initiated')

    # Connect with unknown AP
    bad_conn = {'station_id': 'sta_conn2', 'ap_id': 'no_such_ap'}
    resp = self.server._rpc_connect(bad_conn)
    self.assertFalse(resp.get('ok'))
    self.assertEqual(resp.get('reason'), 'ap_not_found')

    # Connect when initiate_eapol_handshake returns None -> L1032
    with patch.object(
        self.server, 'initiate_eapol_handshake', return_value=None
    ):
      resp_init_fail = self.server._rpc_connect(conn_req)
      self.assertFalse(resp_init_fail.get('ok'))
      self.assertEqual(resp_init_fail.get('reason'), 'initiate_failed')

    # 3. _rpc_disconnect
    disc_req = {'station_id': 'sta_conn'}
    resp = self.server._rpc_disconnect(disc_req)
    self.assertTrue(resp.get('ok'))

    # 4. _rpc_initiate_eapol -> L1043-1048
    init_req = {'station_id': 'sta_rpc', 'ap_id': 'ap_auto'}
    resp = self.server._rpc_initiate_eapol(init_req)
    self.assertTrue(resp.get('ok'))
    self.assertIn('msg1_hex', resp)

    # Failed initiate_eapol (invalid AP)
    bad_init = {'station_id': 'sta_rpc', 'ap_id': 'ghost_ap'}
    resp = self.server._rpc_initiate_eapol(bad_init)
    self.assertFalse(resp.get('ok'))
    self.assertEqual(resp.get('reason'), 'initiate_failed')

    # 5. _rpc_process_eapol -> L1051-1055
    proc_req = {
        'station_id': 'sta_rpc',
        'eapol_hex': '01030000',
    }
    resp = self.server._rpc_process_eapol(proc_req)
    self.assertIn('ok', resp)
    self.assertIn('resp_hex', resp)

  def test_server_pcap_init_and_stop_cleanup(self):
    """Verify enable_pcap with pre-existing stations and stop cleanup."""
    srv = VirtualWiFiServer(pcap_dir=None)
    srv.register_station('sta_pre')
    pcap_test_dir = os.path.join(self.tmp_dir, 'dynamic_pcap')
    srv.enable_pcap(pcap_test_dir)  # L289, 293-312
    self.assertIn('sta_pre', srv._pcap_sta_writers)
    srv.stop()  # L376-383
    self.assertIsNone(srv._pcap_medium_writer)
    self.assertIsNone(srv._pcap_ap_writer)
    self.assertEqual(len(srv._pcap_sta_writers), 0)

  def test_checksum_helpers_and_frame_counters(self):
    """Verify fix_l4_checksum with TCP and frame counters reset."""
    # 1. IPv4 TCP frame checksum fix -> L106-112
    ip4_tcp = bytearray(40)
    ip4_tcp[0] = 0x45
    ip4_tcp[2:4] = struct.pack('!H', 40)
    ip4_tcp[9] = 6  # TCP
    ip4_tcp[12:16] = socket.inet_aton('10.0.1.2')
    ip4_tcp[16:20] = socket.inet_aton('10.0.1.3')
    # TCP header
    ip4_tcp[20:24] = struct.pack('!HH', 1234, 80)
    frame_ip4_tcp = (
        b'\x02\x00\x00\x00\x00\x02'
        + b'\x02\x00\x00\x00\x00\x01'
        + struct.pack('!H', 0x0800)
        + bytes(ip4_tcp)
    )
    fixed = self.server._relay_l2_frame('sta1', frame_ip4_tcp)

    # 2. IPv6 TCP frame checksum fix -> L125-145
    ip6_hdr = bytearray(40)
    ip6_hdr[0] = 0x60
    ip6_hdr[4:6] = struct.pack('!H', 20)  # payload len 20
    ip6_hdr[6] = 6  # TCP
    ip6_hdr[8:24] = socket.inet_pton(socket.AF_INET6, 'fd11:22::2')
    ip6_hdr[24:40] = socket.inet_pton(socket.AF_INET6, 'fd11:22::3')
    tcp_hdr = struct.pack('!HHIIHHHH', 1234, 80, 0, 0, 0x5000, 0, 0, 0)
    frame_ip6_tcp = (
        b'\x02\x00\x00\x00\x00\x02'
        + b'\x02\x00\x00\x00\x00\x01'
        + struct.pack('!H', 0x86DD)
        + bytes(ip6_hdr)
        + tcp_hdr
    )
    self.server._relay_l2_frame('sta1', frame_ip6_tcp)

    # 3. Frame counters and reset -> L535-564
    counters = self.server.get_frame_counters()
    self.assertIn('stations', counters)
    self.server.reset_frame_counters()
    counters_reset = self.server.get_frame_counters()
    self.assertEqual(counters_reset['relayed_data_frames'], 0)

  def test_server_station_and_ap_updates(self):
    """Verify register_ap update and register_station existing station update.
    """
    # 1. Update existing AP -> L423-429
    self.server.register_ap('UpdateAP', 'Pass1')
    ap_updated = self.server.register_ap(
        'UpdateAP', 'Pass2', frequency=5180, channel=36, signal=-50
    )
    self.assertEqual(ap_updated.psk, 'Pass2')
    self.assertEqual(ap_updated.channel, 36)

    # 2. Update existing station -> L478-488
    self.server.register_station('sta_up')
    sta_up = self.server.register_station(
        'sta_up',
        mac_addr='02:00:00:00:00:99',
        ipv4_addr='10.0.1.99',
        ipv6_addr='fd11:22::99',
        is_ap_bridge=True,
    )
    self.assertEqual(sta_up.mac_addr, '02:00:00:00:00:99')
    self.assertEqual(sta_up.state, 'completed')

    # 3. List stations -> L529-530
    stations = self.server.list_stations()
    self.assertGreater(len(stations), 0)

    # 4. authenticate_and_associate deprecated raises RuntimeError -> L783
    with self.assertRaises(RuntimeError):
      self.server.authenticate_and_associate('sta_up', 'UpdateAP', 'Pass2')

    # 5. _rpc_get_state with station and without station -> L1061-1062
    st_res = self.server._rpc_get_state({'station_id': 'sta_up'})
    self.assertTrue(st_res['ok'])
    st_none = self.server._rpc_get_state({'station_id': 'sta_ghost'})
    self.assertFalse(st_none['ok'])

  def test_json_and_data_client_handlers(self):
    """Verify _handle_json_client and _handle_data_client error handling."""
    # 1. _handle_json_client with malformed json -> L977-978
    s1, s2 = socket.socketpair()
    s2.sendall(b'invalid json string\n')
    self.server._handle_json_client(s1)
    s2.close()

    # 2. _handle_data_client handshake empty / short -> L941, 944
    d1, d2 = socket.socketpair()
    d2.close()
    self.server._handle_data_client(d1)

    # 3. _handle_data_client with valid hello then close -> L947-959
    d3, d4 = socket.socketpair()
    sid = b'sta_stream'
    d4.sendall(struct.pack('!H', len(sid)) + sid)
    # Send one zero-length frame then close -> L956
    d4.sendall(struct.pack('!H', 0))
    d4.close()
    self.server._running = True
    self.server._handle_data_client(d3)

  def test_concurrent_station_sockets_no_eapol_eviction(self):
    """Verify concurrent sockets for a station both receive EAPOL frames."""
    a1, a2 = socket.socketpair()
    b1, b2 = socket.socketpair()
    self.addCleanup(a1.close)
    self.addCleanup(a2.close)
    self.addCleanup(b1.close)
    self.addCleanup(b2.close)
    self.server.register_station('sta_multi', mac_addr='02:00:00:00:02:77')
    self.server._station_sockets['sta_multi'] = [a1, b1]
    self.server._data_clients['sta_multi'] = b1

    ok = self.server._send_eapol_frame_to_station(
        'sta_multi',
        '02:00:00:00:01:01',
        '02:00:00:00:02:77',
        b'\x02\x03\x00\x04test',
    )
    self.assertTrue(ok)
    pkt_a = a2.recv(256)
    pkt_b = b2.recv(256)
    self.assertEqual(pkt_a, pkt_b)
    self.assertGreater(len(pkt_a), 14)

    self.server._cleanup_data_client('sta_multi', b1)
    self.assertIs(self.server._data_clients.get('sta_multi'), a1)
    self.server._cleanup_data_client('sta_multi', a1)
    self.assertNotIn('sta_multi', self.server._data_clients)

  def test_eapol_send_runs_outside_lock_and_handles_pcap_oserror_and_timeout(
      self,
  ):
    """Verifies EAPOL Msg1/Msg3 sends and PCAP writes happen outside _lock."""
    from cirque.virtual_wifi.wpa2_supplicant_sm import (
        Wpa2SupplicantStateMachine,
    )

    ap = self.server.register_ap('LockTestAP', 'LockPass1234', ap_id='ap_lk')
    sta = self.server.register_station(
        'sta_lk', mac_addr='02:00:00:00:02:88'
    )

    lock_states_pcap = []
    lock_states_sock = []

    class _InspectingWriter:
      filepath = ''

      def __init__(self, srv, fail_oserror=False):
        self._srv = srv
        self._fail = fail_oserror

      def write_frame(self, frame, ts=None):
        del frame, ts
        lock_states_pcap.append(self._srv._lock._is_owned())
        if self._fail:
          raise OSError('simulated disk full')

      def close(self):
        pass

    class _InspectingSock:
      def __init__(self, srv):
        self._srv = srv
        self.sent = []

      def sendall(self, data):
        lock_states_sock.append(self._srv._lock._is_owned())
        self.sent.append(data)

      def close(self):
        pass

    sock = _InspectingSock(self.server)
    self.server._data_clients['sta_lk'] = sock
    if self.server._pcap_medium_writer is not None:
      self.server._pcap_medium_writer.close()
    if self.server._pcap_ap_writer is not None:
      self.server._pcap_ap_writer.close()
    if 'sta_lk' in self.server._pcap_sta_writers:
      self.server._pcap_sta_writers['sta_lk'].close()
    self.server._pcap_medium_writer = _InspectingWriter(
        self.server, fail_oserror=True
    )
    self.server._pcap_ap_writer = _InspectingWriter(self.server)
    self.server._pcap_sta_writers['sta_lk'] = _InspectingWriter(self.server)

    msg1 = self.server.initiate_eapol_handshake(
        'sta_lk', ap.ap_id, send_data_client=True
    )
    self.assertIsNotNone(msg1)
    self.assertTrue(lock_states_pcap)
    self.assertTrue(lock_states_sock)
    self.assertFalse(any(lock_states_pcap))
    self.assertFalse(any(lock_states_sock))
    self.assertEqual(len(sock.sent), 1)

    # Drive Msg2 -> Msg3 and assert Msg3 send/PCAP also run outside _lock.
    supp_frames = []
    supp = Wpa2SupplicantStateMachine(
        sta.mac_addr, on_send_frame=supp_frames.append
    )
    supp.start_association(ap.ssid, ap.psk, ap.bssid)
    self.assertTrue(supp.handle_eapol_frame(msg1))
    msg2 = supp_frames.pop(0)

    lock_states_pcap.clear()
    lock_states_sock.clear()
    ok, msg3 = self.server.process_eapol_frame(
        'sta_lk', msg2, send_data_client=True
    )
    self.assertTrue(ok)
    self.assertIsNotNone(msg3)
    self.assertTrue(lock_states_pcap)
    self.assertTrue(lock_states_sock)
    self.assertFalse(any(lock_states_pcap))
    self.assertFalse(any(lock_states_sock))
    self.assertEqual(len(sock.sent), 2)

    # Verify bounded timeout skips stalled real socket instead of blocking.
    s_a, s_b = socket.socketpair()
    self.addCleanup(s_a.close)
    self.addCleanup(s_b.close)
    self.server._data_clients['sta_lk'] = s_a
    self.server._station_sockets['sta_lk'] = [s_a]
    with patch('cirque.virtual_wifi.server.select.select', return_value=([], [], [])):
      sent = self.server._send_eapol_frame_to_station(
          'sta_lk', ap.bssid, sta.mac_addr, msg1
      )
    self.assertFalse(sent)

  def test_reassociate_station_does_not_complete_on_handshake_failure(self):
    """Verifies reassociate_station never unlocks L2 on failed WPA2 handshake."""
    self.server.register_ap('ReassocAP', 'ReassocPass1', ap_id='ap_ra')
    sta = self.server.register_station(
        'sta_ra', mac_addr='02:00:00:00:02:91'
    )
    peer = self.server.register_station(
        'peer_ra', mac_addr='02:00:00:00:02:92', is_ap_bridge=True, ap_id='ap_ra'
    )
    p_a, p_b = socket.socketpair()
    self.addCleanup(p_a.close)
    self.addCleanup(p_b.close)
    self.server._data_clients['peer_ra'] = p_a

    # Fail Msg4 processing so handshake does not complete.
    orig_proc = self.server.process_eapol_frame
    call_idx = [0]

    def _fail_msg4(station_id, eapol_bytes, send_data_client=True):
      call_idx[0] += 1
      if call_idx[0] == 2:
        return False, None
      return orig_proc(station_id, eapol_bytes, send_data_client=send_data_client)

    with patch.object(self.server, 'process_eapol_frame', side_effect=_fail_msg4):
      res_sta = self.server.reassociate_station('sta_ra', ap_id='ap_ra')
    self.assertEqual(res_sta.state, 'disconnected')
    self.assertEqual(res_sta.disconnect_reason, 'reassociate_handshake_failed')
    self.assertNotIn('sta_ra', self.server._auth_states)

    # L2 switch must keep dropping frames from sta_ra.
    frame = (
        bytes.fromhex(peer.mac_addr.replace(':', ''))
        + bytes.fromhex(sta.mac_addr.replace(':', ''))
        + b'\x08\x00'
        + b'BLOCKED_DATA'
    )
    self.server._relay_l2_frame('sta_ra', frame)
    p_b.settimeout(0.05)
    with self.assertRaises(socket.timeout):
      p_b.recv(1024)

    # AP bridge reassociation still succeeds directly.
    self.server.disconnect_station('peer_ra')
    res_bridge = self.server.reassociate_station('peer_ra', ap_id='ap_ra')
    self.assertEqual(res_bridge.state, 'completed')

  def test_fix_ipv4_l4_checksum_rejects_malformed_ihl_lt_20(self):
    """Verifies malformed IPv4 packets with ihl < 20 are returned unmodified."""
    from cirque.virtual_wifi.server import fix_l4_checksum

    eth4 = bytes.fromhex('0200000002020200000002010800')
    for ver_ihl in (0x40, 0x41, 0x44):  # ihl = 0, 4, 16 bytes (< 20)
      ip_hdr = bytearray(28)
      ip_hdr[0] = ver_ihl
      ip_hdr[2:4] = struct.pack('!H', 28)
      ip_hdr[9] = 17  # UDP
      ip_hdr[12:16] = socket.inet_aton('10.0.1.2')
      ip_hdr[16:20] = socket.inet_aton('10.0.1.3')
      ip_hdr[20:28] = struct.pack('!HHHH', 5540, 5540, 8, 0)
      raw = eth4 + bytes(ip_hdr)
      self.assertEqual(fix_l4_checksum(raw), raw)

  def test_monotonic_ap_bssid_and_station_mac_no_collisions(self):
    """Verifies monotonic counters prevent ID/BSSID/MAC reuse after unregister."""
    ap0 = self.server.register_ap('MonAP0', 'Pass0000')
    ap1 = self.server.register_ap('MonAP1', 'Pass1111')
    self.assertEqual(ap0.ap_id, 'ap0')
    self.assertEqual(ap1.ap_id, 'ap1')
    self.assertNotEqual(ap0.bssid, ap1.bssid)
    self.server.unregister_ap(ap0.ap_id)

    ap2 = self.server.register_ap('MonAP2', 'Pass2222')
    self.assertEqual(ap2.ap_id, 'ap2')
    self.assertNotEqual(ap2.bssid, ap0.bssid)
    self.assertNotEqual(ap2.bssid, ap1.bssid)

    s1 = self.server.register_station('mon_s1')
    s2 = self.server.register_station('mon_s2')
    self.assertNotEqual(s1.mac_addr, s2.mac_addr)
    self.server.unregister_station('mon_s1')
    s3 = self.server.register_station('mon_s3')
    self.assertNotEqual(s3.mac_addr, s1.mac_addr)
    self.assertNotEqual(s3.mac_addr, s2.mac_addr)

    # Updating station MAC removes stale MAC from _mac_to_station and
    # _bss_mac_to_station.
    old_mac_b = bytes.fromhex(s3.mac_addr.replace(':', ''))
    self.assertEqual(self.server._mac_to_station.get(old_mac_b), 'mon_s3')
    self.server.register_station('mon_s3', mac_addr='02:00:00:00:09:99')
    new_mac_b = bytes.fromhex('020000000999')
    self.assertNotIn(old_mac_b, self.server._mac_to_station)
    self.assertEqual(self.server._mac_to_station.get(new_mac_b), 'mon_s3')

    # Switching an existing station to non-learning clears its MAC entries.
    self.server.register_station('mon_s3', is_non_learning=True)
    self.assertNotIn(new_mac_b, self.server._mac_to_station)

  def test_stop_closes_all_station_sockets_and_relay_pcap_oserror_resilient(
      self,
  ):
    """Verifies stop() closes all _station_sockets and relay survives PCAP I/O error."""
    class _BrokenWriter:
      filepath = ''

      def write_frame(self, frame, ts=None):
        del frame, ts
        raise OSError('disk error')

      def close(self):
        pass

    self.server.register_ap('ErrAP', 'ErrPass123', ap_id='ap_err')
    st1 = self.server.register_station('st_err1', ap_id='ap_err')
    st2 = self.server.register_station('st_err2', ap_id='ap_err')
    st1.state = 'completed'
    st2.state = 'completed'

    a1, a2 = socket.socketpair()
    b1, b2 = socket.socketpair()
    c1, c2 = socket.socketpair()
    self.addCleanup(a2.close)
    self.addCleanup(b2.close)
    self.addCleanup(c2.close)
    self.server._station_sockets['st_err1'] = [a1, b1]
    self.server._data_clients['st_err1'] = b1
    self.server._data_clients['st_err2'] = c1
    if self.server._pcap_medium_writer is not None:
      self.server._pcap_medium_writer.close()
    if self.server._pcap_ap_writer is not None:
      self.server._pcap_ap_writer.close()
    for sid in ('st_err1', 'st_err2'):
      if sid in self.server._pcap_sta_writers:
        self.server._pcap_sta_writers[sid].close()
    self.server._pcap_medium_writer = _BrokenWriter()
    self.server._pcap_ap_writer = _BrokenWriter()
    self.server._pcap_sta_writers['st_err1'] = _BrokenWriter()
    self.server._pcap_sta_writers['st_err2'] = _BrokenWriter()

    # EAPOL and data frames must not raise when PCAP writers raise OSError.
    eapol_frame = b'\xff' * 6 + b'\x02\x00\x00\x00\x02\x01\x88\x8e\x01\x03\x00\x00'
    self.server._relay_l2_frame('st_err1', eapol_frame)
    data_frame = b'\xff' * 6 + b'\x02\x00\x00\x00\x02\x01\x08\x00' + b'DATA' * 8
    self.server._relay_l2_frame('st_err1', data_frame)
    c2.settimeout(1.0)
    self.assertTrue(c2.recv(256))

    # stop() must close BOTH a1 (only in _station_sockets) and b1/c1.
    self.server.stop()
    self.assertEqual(self.server._station_sockets, {})
    self.assertEqual(a1.fileno(), -1)
    self.assertEqual(b1.fileno(), -1)
    self.assertEqual(c1.fileno(), -1)

  def test_rpc_line_length_cap_closes_oversize_client(self):
    """Verifies _process_json_stream caps line size at MAX_RPC_LINE_BYTES."""
    orig_cap = self.server.MAX_RPC_LINE_BYTES
    self.server.MAX_RPC_LINE_BYTES = 128
    try:
      # 1. Oversize line without newline closes connection with no response.
      s_srv, s_cli = socket.socketpair()
      self.addCleanup(s_cli.close)
      s_cli.sendall(b'{' + b'A' * 200)
      s_cli.shutdown(socket.SHUT_WR)
      self.server._handle_json_client(s_srv)
      s_cli.settimeout(1.0)
      self.assertEqual(s_cli.recv(1024), b'')

      # 2. Normal request within cap succeeds.
      s_srv2, s_cli2 = socket.socketpair()
      self.addCleanup(s_cli2.close)
      s_cli2.sendall(b'{"cmd": "list_aps"}\n')
      s_cli2.shutdown(socket.SHUT_WR)
      self.server._handle_json_client(s_srv2)
      s_cli2.settimeout(1.0)
      resp = json.loads(s_cli2.recv(4096).decode('utf-8'))
      self.assertTrue(resp['ok'])
    finally:
      self.server.MAX_RPC_LINE_BYTES = orig_cap


class _SpoofedPeerSocket:
  """Ctrl socket stand-in whose datagrams claim an arbitrary sender path.

  A container picks its own `sun_path`, so `recvfrom()` on the host can report
  any string. Replies still go out through a real AF_UNIX datagram socket.
  """

  def __init__(self, claimed_peer: str, sender: socket.socket):
    self._claimed_peer = claimed_peer
    self._sender = sender

  def recvfrom(self, bufsize: int):
    del bufsize
    return b'PING', self._claimed_peer

  def sendto(self, data: bytes, addr: str) -> int:
    return self._sender.sendto(data, addr)


class TestCtrlIfaceReplyPathContainment(unittest.TestCase):
  """ctrl_iface replies must only reach sockets inside host_wpa_dir."""

  def setUp(self):
    super().setUp()
    self.root = os.path.realpath(tempfile.mkdtemp(prefix='vwifi_ctrl_'))
    self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
    self.host_wpa_dir = os.path.join(self.root, 'wpa')
    os.mkdir(self.host_wpa_dir)
    outside_dir = os.path.join(self.root, 'outside')
    os.mkdir(outside_dir)
    # A host datagram socket that is not part of the container's ctrl dir,
    # standing in for something like /dev/log.
    self.victim_path = os.path.join(outside_dir, 'victim.sock')
    self.victim = self._bound_dgram(self.victim_path)

  def _bound_dgram(self, path: str) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    self.addCleanup(sock.close)
    sock.bind(path)
    sock.settimeout(0.3)
    return sock

  def _serve_one_spoofed_request(self, claimed_peer: str) -> None:
    server = WpaCtrlIfaceServer(lambda station_id, cmd: 'PONG\n')
    sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    self.addCleanup(sender.close)
    endpoint = _CtrlEndpoint(
        station_id='sta_spoof',
        host_wpa_dir=self.host_wpa_dir,
        ifname='wlan0',
        sock_path=os.path.join(self.host_wpa_dir, 'wlan0'),
        sock=_SpoofedPeerSocket(claimed_peer, sender),
    )
    server._handle_readable_endpoint(endpoint)

  def test_outside_host_socket_is_not_a_reply_target(self):
    self.assertIsNone(
        resolve_ctrl_reply_path(self.victim_path, self.host_wpa_dir, 'wlan0')
    )

  def test_server_does_not_send_reply_to_outside_host_socket(self):
    self._serve_one_spoofed_request(self.victim_path)
    try:
      leaked = self.victim.recv(64)
    except socket.timeout:
      leaked = None
    self.assertIsNone(leaked, 'ctrl_iface reply reached a host socket')

  def test_dotdot_traversal_out_of_host_dir_is_rejected(self):
    peer = os.path.join(self.host_wpa_dir, '..', 'outside', 'victim.sock')
    self.assertIsNone(
        resolve_ctrl_reply_path(peer, self.host_wpa_dir, 'wlan0')
    )

  def test_symlink_in_host_dir_to_outside_socket_is_rejected(self):
    # The ctrl dir is bind-mounted read-write into the container, so the
    # container can plant symlinks there.
    link = os.path.join(self.host_wpa_dir, 'wpa_ctrl_1-1')
    os.symlink(self.victim_path, link)
    self.assertIsNone(
        resolve_ctrl_reply_path(link, self.host_wpa_dir, 'wlan0')
    )
    self.assertIsNone(
        resolve_ctrl_reply_path(
            '/var/run/wpa_supplicant/wpa_ctrl_1-1', self.host_wpa_dir, 'wlan0'
        )
    )
    self._serve_one_spoofed_request(link)
    with self.assertRaises(socket.timeout):
      self.victim.recv(64)

  def test_symlink_to_own_ctrl_socket_is_rejected(self):
    self._bound_dgram(os.path.join(self.host_wpa_dir, 'wlan0'))
    link = os.path.join(self.host_wpa_dir, 'wpa_ctrl_3-1')
    os.symlink(os.path.join(self.host_wpa_dir, 'wlan0'), link)
    self.assertIsNone(
        resolve_ctrl_reply_path(link, self.host_wpa_dir, 'wlan0')
    )

  def test_non_socket_in_host_dir_is_rejected(self):
    regular = os.path.join(self.host_wpa_dir, 'wpa_ctrl_2-1')
    with open(regular, 'w', encoding='utf-8') as f:
      f.write('')
    self.assertIsNone(
        resolve_ctrl_reply_path(regular, self.host_wpa_dir, 'wlan0')
    )

  def test_sockets_inside_host_dir_still_receive_replies(self):
    client_path = os.path.join(self.host_wpa_dir, 'wpa_ctrl_7-1')
    client = self._bound_dgram(client_path)
    self.assertTrue(stat.S_ISSOCK(os.stat(client_path).st_mode))
    self.assertEqual(
        resolve_ctrl_reply_path(client_path, self.host_wpa_dir, 'wlan0'),
        client_path,
    )
    self.assertEqual(
        resolve_ctrl_reply_path(
            '/var/run/wpa_supplicant/wpa_ctrl_7-1', self.host_wpa_dir, 'wlan0'
        ),
        client_path,
    )
    self._serve_one_spoofed_request('/var/run/wpa_supplicant/wpa_ctrl_7-1')
    self.assertEqual(client.recv(64), b'PONG\n')


class TestContainerWpaCtrlDirTmpFallback(unittest.TestCase):
  """The /tmp fallback for long runtime paths must not be predictable."""

  def setUp(self):
    super().setUp()
    # Long enough that both in-runtime candidates exceed the AF_UNIX limit
    # and get_container_wpa_ctrl_dir() falls back to /tmp.
    self.runtime_dir = tempfile.mkdtemp(prefix='drt_' + 'd' * 72, dir='/tmp')
    self.addCleanup(shutil.rmtree, self.runtime_dir, ignore_errors=True)
    self.server = VirtualWiFiServer(host='127.0.0.1')
    self.server.start()
    self.addCleanup(self.server.stop)
    self.mgr = DockerVirtualWiFiManager(
        server=self.server, runtime_dir=self.runtime_dir
    )
    self.addCleanup(self.mgr.stop_all)

  def test_precreated_tmp_dir_is_not_reused(self):
    station_id = 'sta_squat'
    # The pre-fix fallback name was derived only from public inputs.
    key = f'{self.runtime_dir}:{station_id}'.encode('utf-8')
    squatted = os.path.join(
        '/tmp', 'cw_' + hashlib.sha1(key).hexdigest()[:10]
    )
    os.makedirs(squatted, exist_ok=True)
    self.addCleanup(shutil.rmtree, squatted, ignore_errors=True)
    marker = os.path.join(squatted, 'planted_by_other_user')
    with open(marker, 'w', encoding='utf-8') as f:
      f.write('')

    wpa_dir = self.mgr.get_container_wpa_ctrl_dir(station_id)

    self.assertNotEqual(
        os.path.realpath(wpa_dir), os.path.realpath(squatted)
    )
    self.assertTrue(os.path.exists(marker), 'squatted dir was taken over')
    self.assertEqual(os.path.dirname(wpa_dir), '/tmp')
    self.assertTrue(os.path.basename(wpa_dir).startswith('cw_'))
    self.assertEqual(os.lstat(wpa_dir).st_uid, os.getuid())
    self.assertTrue(stat.S_ISDIR(os.lstat(wpa_dir).st_mode))
    self.assertLess(
        len(os.path.join(wpa_dir, 'wc_99999999').encode('utf-8')), 107
    )

  def test_tmp_dir_is_stable_per_station_and_removed_on_stop(self):
    first = self.mgr.get_container_wpa_ctrl_dir('sta_a')
    self.assertEqual(self.mgr.get_container_wpa_ctrl_dir('sta_a'), first)
    other = self.mgr.get_container_wpa_ctrl_dir('sta_b')
    self.assertNotEqual(other, first)
    # If the cached dir disappears, a fresh private dir replaces it rather
    # than recreating the old (now claimable) name.
    shutil.rmtree(other)
    replacement = self.mgr.get_container_wpa_ctrl_dir('sta_b')
    self.assertNotEqual(replacement, other)
    self.assertTrue(os.path.isdir(replacement))
    self.mgr.stop_all()
    self.assertFalse(os.path.exists(first))
    self.assertFalse(os.path.exists(replacement))


if __name__ == '__main__':
  unittest.main()
