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
"""Tests for Matter commissioning and Thread decoding in the flow visualizer.

Log lines are verbatim excerpts of the AndroidBleThreadMobileDeviceTest CI
run (CHIPEndDevice and Android logcat). The 802.15.4 frames were captured by
ThreadRadioSniffer from two OpenThread simulation nodes (network key
00112233445566778899aabbccddeeff, a test-only key).
"""

import calendar
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest

from cirque.capabilities.pcapcapability import (
    DLT_IEEE802_15_4_WITHFCS,
    PcapWriter,
)
from cirque.pcap import flow_visualizer as fv
from cirque.pcap import thread_keys

DEVICE_LOG = 'CHIPEndDevice-1791928996-12fa6692.log'
LOGCAT_LOG = 'android_emulator-1791928996-e3795874-logcat.log'

EM_SIGMA1_RX = (
    '[1791928975.270] [164:164] [EM] >>> [E:5440r S:0 M:241328646] (U) Msg'
    ' RX from 0:2211CF9734962C6F [0000] to 0000000000000000 --- Type'
    ' 0000:30 (SecureChannel:CASE_Sigma1) (B:203)'
)
EM_SIGMA2_TX = (
    '[1791928975.282] [164:164] [EM] <<< [E:5440r S:0 M:180170359 '
    '(Ack:241328646)] (U) Msg TX from 0000000000000000 to '
    '0:2211CF9734962C6F [0000] [UDP:[fd11:33::1]:5542] --- Type 0000:31 '
    '(SecureChannel:CASE_Sigma2) (B:524)'
)
EM_SIGMA3_RX = (
    '[1791928975.339] [164:164] [EM] >>> [E:5440r S:0 M:241328648 '
    '(Ack:180170359)] (U) Msg RX from 0:2211CF9734962C6F [0000] to '
    '0000000000000000 --- Type 0000:32 (SecureChannel:CASE_Sigma3) (B:364)'
)
DMG_ARMFAILSAFE = (
    '[1791928973.761] [164:164] [DMG] Received command for Endpoint=0 '
    'Cluster=0x0000_0030 Command=0x0000_0000'
)
LOGCAT_SIGMA1_TX = (
    '10-13 22:02:55.071  4732  4732 I EM      : <<< [E:5440i S:0 '
    'M:241328646] (U) Msg TX from 2211CF9734962C6F to 0:0000000000000000 '
    '[0000] [UDP:10.0.1.20:5540] --- Type 0000:30 '
    '(SecureChannel:CASE_Sigma1) (B:203)'
)
LOGCAT_CTL_SEND_NOC = (
    "10-13 22:02:53.706  4732  4895 I CTL     : Performing next"
    " commissioning step 'SendNOC'"
)
LOGCAT_CTL_CLEANUP = (
    "10-13 22:02:55.178  4732  4837 I CTL     : Performing next"
    " commissioning step 'Cleanup'"
)

DATASET_TLVS = (
    '35060004001fffe0030f4f70656e5468726561642d393363610410490e0f1c75476e68'
    '7f88c4bee6c5bb4c0c0402a0f7f80e080000000000010000000300000f010212340208'
    '1111111122222222051000112233445566778899aabbccddeeff0708fddead00beef00'
    '00'
)
# MLE Advertisement (MAC unsecured, extended source address).
FRAME_MLE_ADVERTISEMENT = bytes.fromhex(
    '41d8de3412ffff703d7f13cf1772ba7f3b01f04d4c4d4ca93300150300000000000000'
    '010c11a1a9bab9a44bfb24d04c943a848d8a041e2134fe9d8bee8acba515beb8f6e9'
)
# MLE Child ID Request from the joining node (extended addresses).
FRAME_MLE_CHILD_ID_REQUEST = bytes.fromhex(
    '61dcc43412703d7f13cf1772ba30c104be1e9b90f27f33f04d4c4d4c89330015010000'
    '000000000001f5b4973278aa0639557b9e7df7b46ff05ebbae291bb30e74aea78ae9cf'
    'fa06d6c9dff6eb0a3a809260c01ae2cc8dd792d6c535b37103ca92a6'
)
# MAC-secured data frame 0xb001 -> 0xb000 carrying UDP 5540 with a Sigma1
# message header (counter 241328646, exchange 5440).
FRAME_UDP_5540 = bytes.fromhex(
    '6998c6341200b001b00d0100000001047198ecc98fbb39a5a10538f604be8d729ff3a7'
    '0d73c596dd3188a476b99a2eefa17836d021f93f60b6283c6de6c188b7736187c0832c'
    '2ce54594e50f8db99da0fe2ac1e82dfd1e818cb731ecd860d4dcab58f813e7507c7ef8'
    'db'
)
# MAC-secured ICMPv6 echo request.
FRAME_PING = bytes.fromhex(
    '6998c8341200b001b00d0300000001ce4eef88ce7ae96bf053e5bb3fdf616790c3ef63'
    '98a713cb68efe4aaf32de202fa104f74d8718afb8e'
)
THREAD_FRAMES = (
    FRAME_MLE_ADVERTISEMENT,
    FRAME_MLE_CHILD_ID_REQUEST,
    FRAME_UDP_5540,
    FRAME_PING,
)


def _event(event_id, ts, layer='WIFI', stage='NETWORK_CONFIG', **details):
  return fv.FlowEvent(
      event_id=event_id,
      timestamp=ts,
      layer=layer,
      sublayer='UDP',
      stage=stage,
      src='a',
      dst='b',
      title=event_id,
      summary='',
      details=details,
  )


class FlowVisualizerTestBase(unittest.TestCase):

  def setUp(self):
    self.temp_dir = tempfile.mkdtemp(prefix='cirque_flow_test_')

  def tearDown(self):
    shutil.rmtree(self.temp_dir, ignore_errors=True)

  def log_events(self, lines, name=DEVICE_LOG):
    path = os.path.join(self.temp_dir, name)
    with open(path, 'w', encoding='utf-8') as f:
      f.write('\n'.join(lines) + '\n')
    return fv.dissect_log_file(path)


class ChipLogParsingTest(FlowVisualizerTestBase):

  def test_em_lines_with_ack_and_udp_address_are_parsed(self):
    events = self.log_events([EM_SIGMA1_RX, EM_SIGMA2_TX, EM_SIGMA3_RX])
    self.assertEqual(
        [ev.title for ev in events],
        [
            'SecureChannel:CASE_Sigma1 (RX)',
            'SecureChannel:CASE_Sigma2 (TX)',
            'SecureChannel:CASE_Sigma3 (RX)',
        ],
    )
    sigma1, sigma2, sigma3 = events
    self.assertEqual(sigma2.details['ack_counter'], '241328646')
    self.assertEqual(sigma2.details['peer_addr'], 'fd11:33::1')
    self.assertEqual(sigma2.details['peer_port'], 5542)
    self.assertEqual(sigma2.dst, 'fd11:33::1')
    # RX lines print no address; the exchange's TX line supplies it.
    self.assertEqual((sigma1.src, sigma1.dst), ('fd11:33::1', 'CHIPEndDevice'))
    self.assertTrue(sigma3.details['peer_addr_from_exchange'])
    self.assertEqual(
        sigma1.details['matter_msg_key'],
        fv.matter_message_key(241328646, 5440, 0x0000, 0x30),
    )

  def test_android_logcat_lines_are_parsed_with_utc_year(self):
    events = self.log_events(
        [LOGCAT_SIGMA1_TX, LOGCAT_CTL_SEND_NOC], name=LOGCAT_LOG
    )
    self.assertEqual(len(events), 2)
    sigma1, add_noc = events
    self.assertEqual(sigma1.title, 'SecureChannel:CASE_Sigma1 (TX)')
    self.assertEqual(
        sigma1.timestamp,
        calendar.timegm((2026, 10, 13, 22, 2, 55, 0, 0, 0)) + 0.071,
    )
    self.assertEqual(
        (sigma1.src, sigma1.dst), ('android_emulator (logcat)', '10.0.1.20')
    )
    self.assertEqual(add_noc.title, 'OperationalCredentials:AddNOC (TX)')
    self.assertEqual(add_noc.details['commissioning_step'], 'SendNOC')

  def test_logcat_year_rolls_back_across_new_year(self):
    ts = fv._logcat_timestamp(
        ('12', '31', '23', '59', '59', '500'),
        calendar.timegm((2027, 1, 1, 0, 0, 5, 0, 0, 0)),
    )
    self.assertEqual(ts, calendar.timegm((2026, 12, 31, 23, 59, 59)) + 0.5)

  def test_evidence_tags_for_device_and_intent(self):
    logs = [
        # CTL Intent
        "10-13 22:02:53.706  4732  4895 I CTL     : Performing next commissioning step 'SendNOC'",
        # DMG Device log
        "[1791928975.339] [164:164] [DMG] Received command for Endpoint=0 Cluster=0x0000_003E Command=0x0000_0006"
    ]
    events = self.log_events(logs)
    self.assertEqual(len(events), 2)
    intent, device = events
    self.assertEqual(intent.details['evidence'], 'controller_intent')
    self.assertEqual(device.details['evidence'], 'device_log')

    # The wire, host_hci and relay tags are added by the Matter flow plugin;
    # their legend and arrow styles are covered by SequenceDiagramTest.

  def test_commissioning_commands_are_named(self):
    events = self.log_events([DMG_ARMFAILSAFE])
    self.assertEqual(
        [ev.title for ev in events], ['GeneralCommissioning:ArmFailSafe (RX)']
    )
    self.assertEqual((events[0].src, events[0].dst), ('Controller',
                                                      'CHIPEndDevice'))
    self.assertEqual(events[0].details['cluster_id'], '0x0030')
    # Steps that send no command produce no event.
    self.assertEqual(self.log_events([LOGCAT_CTL_CLEANUP], LOGCAT_LOG), [])

  def test_received_keyword_lines_point_at_the_node(self):
    events = self.log_events(
        ['[1791928975.271] [164:164] [SC] Received Sigma1 msg']
    )
    self.assertEqual((events[0].src, events[0].dst), ('Controller',
                                                      'CHIPEndDevice'))

  def test_full_logcat_is_skipped_when_excerpt_exists(self):
    for name in (LOGCAT_LOG, LOGCAT_LOG.replace('-logcat', '-logcat-full')):
      with open(os.path.join(self.temp_dir, name), 'w') as f:
        f.write(LOGCAT_SIGMA1_TX + '\n')
    self.assertEqual(
        [os.path.basename(p) for p in fv.list_log_files(self.temp_dir)],
        [LOGCAT_LOG],
    )
    self.assertEqual(len(fv.dissect_log_directory(self.temp_dir)), 1)


class MergeTest(unittest.TestCase):

  def test_capture_copies_are_deduplicated_and_messages_joined(self):
    key = fv.matter_message_key(241328646, 5440, 0, 0x30)
    events = fv.merge_and_sort_flow_events(
        [
            _event('medium', 1.000, pcap_file='wifi_medium.pcap',
                   packet_index=3, dedup_key='MATTER:' + key,
                   matter_msg_key=key),
            _event('station', 1.002, pcap_file='wifi_wifi2.pcap',
                   packet_index=9, dedup_key='MATTER:' + key,
                   matter_msg_key=key),
            _event('retransmit', 1.400, pcap_file='wifi_medium.pcap',
                   packet_index=40, dedup_key='MATTER:' + key,
                   matter_msg_key=key),
            _event('device_log', 1.010, log_file=DEVICE_LOG,
                   matter_msg_key=key),
        ],
        [],
    )
    self.assertEqual(
        [ev.event_id for ev in events], ['medium', 'device_log', 'retransmit']
    )
    self.assertEqual(events[0].details['duplicates'], ['wifi_wifi2.pcap#9'])
    self.assertEqual(
        events[1].details['joined_events'], ['medium', 'retransmit']
    )


class SequenceDiagramTest(FlowVisualizerTestBase):

  def test_default_view_opens_on_first_pase_or_case_event(self):
    events = [_event(f'wifi{i}', i) for i in range(100)]
    events.append(_event('pase', 100, layer='MATTER', stage='PASE_HANDSHAKE'))
    self.assertEqual(fv.default_sequence_focus_index(events), 100)
    as_dicts = [ev.to_dict() for ev in events]
    self.assertEqual(fv.default_sequence_focus_index(as_dicts), 100)
    # Emulates renderSequenceDiagram(): 60 frames around INITIAL_INDEX.
    focus = fv.default_sequence_focus_index(as_dicts)
    start = max(0, min(focus - 25, len(as_dicts) - 60))
    window = as_dicts[start : start + 60]
    self.assertIn('MATTER', {ev['layer'] for ev in window})
    self.assertEqual(fv.default_sequence_focus_index(events[:5]), 0)

  def test_lane_aliases_for_border_router_relay(self):
    logs = self.log_events([EM_SIGMA1_RX, EM_SIGMA2_TX])
    logs += self.log_events([LOGCAT_SIGMA1_TX], name=LOGCAT_LOG)
    capture = _event(
        'sigma1_pcap',
        1791928975.26,
        pcap_file='wifi_medium.pcap',
        src_ip='10.0.1.21',
        dst_ip='10.0.1.20',
        matter_msg_key=fv.matter_message_key(241328646, 5440, 0, 0x30),
    )
    aliases = fv.infer_lane_aliases(logs + [capture])
    self.assertEqual(aliases['10.0.1.21'], fv.LANE_CONTROLLER)
    self.assertEqual(aliases['2211cf9734962c6f'], fv.LANE_CONTROLLER)
    self.assertEqual(aliases['10.0.1.20'], fv.LANE_BORDER_ROUTER)
    self.assertEqual(aliases['fd11:33::1'], fv.LANE_BORDER_ROUTER)

    out = os.path.join(self.temp_dir, 'studio.html')
    fv.generate_flow_html(
        fv.merge_and_sort_flow_events(logs + [capture], []), out
    )
    with open(out, encoding='utf-8') as f:
      page = f.read()
    self.assertIn('"fd11:33::1": 2', page)
    self.assertIn('"10.0.1.20": 2', page)
    self.assertIn('const INITIAL_INDEX = 0;', page)
    self.assertIn('id="stage-jump-select"', page)

  def test_wifi_macs_map_to_station_lanes_and_ap_lane(self):
    logs = self.log_events([EM_SIGMA1_RX, EM_SIGMA2_TX])
    logs += self.log_events([LOGCAT_SIGMA1_TX], name=LOGCAT_LOG)
    capture = _event(
        'sigma1_pcap',
        1791928975.26,
        pcap_file='wifi_medium.pcap',
        src_ip='10.0.1.21',
        dst_ip='10.0.1.20',
        src_mac='02:00:00:00:02:0C',
        dst_mac='02:00:00:00:02:0B',
        matter_msg_key=fv.matter_message_key(241328646, 5440, 0, 0x30),
    )
    eapol = _event(
        'eapol_1',
        1791928970.0,
        pcap_file='wifi_medium.pcap',
        src_mac='02:00:00:00:01:01',
        dst_mac='02:00:00:00:02:0C',
    )
    eapol.sublayer = 'EAPOL'
    # A second station that only associates (no IP traffic) and its EAPOL
    # reply; the AP is the MAC that runs EAPOL with both stations.
    eapol_2 = _event(
        'eapol_2',
        1791928971.0,
        pcap_file='wifi_medium.pcap',
        src_mac='02:00:00:00:02:0D',
        dst_mac='02:00:00:00:01:01',
    )
    eapol_2.sublayer = 'EAPOL'
    aliases = fv.infer_lane_aliases(logs + [capture, eapol, eapol_2])
    # The station MAC follows the IP it carried; only the AP gets the AP lane.
    self.assertEqual(aliases['02:00:00:00:02:0c'], fv.LANE_CONTROLLER)
    self.assertEqual(aliases['02:00:00:00:01:01'], fv.LANE_WIFI_AP)
    self.assertEqual(aliases['02:00:00:00:02:0d'], fv.LANE_ACCESSORY)
    self.assertEqual(
        aliases[fv._lane_alias_key(fv.DHCP_SERVER_ENDPOINT)], fv.LANE_WIFI_AP
    )

  def test_connect_network_stage_follows_the_added_network(self):
    def cmd(event_id, ts, command):
      ev = _event(event_id, ts, layer='MATTER', stage='CLUSTER_CONTROL',
                  matter_command=command)
      return ev

    wifi = [
        cmd('add_wifi', 10.0, 'AddOrUpdateWiFiNetwork'),
        cmd('connect_wifi', 11.0, 'ConnectNetwork'),
    ]
    thread = [
        cmd('add_thread', 20.0, 'AddOrUpdateThreadNetwork'),
        cmd('connect_thread', 21.0, 'ConnectNetwork'),
    ]
    merged = fv.merge_and_sort_flow_events(list(reversed(wifi + thread)), [])
    stages = {ev.event_id: ev.stage for ev in merged}
    self.assertEqual(stages['connect_wifi'], 'WIFI_PROVISIONED')
    self.assertEqual(stages['connect_thread'], 'THREAD_PROVISIONED')

  def test_connect_network_commissioning_step_overrides_prior_add_network(self):
    def cmd(event_id, ts, command, step=None, stage='CLUSTER_CONTROL'):
      extra = {'matter_command': command}
      if step is not None:
        extra['commissioning_step'] = step
      return _event(event_id, ts, layer='MATTER', stage=stage, **extra)

    events = [
        cmd('add_thread', 10.0, 'AddOrUpdateThreadNetwork'),
        cmd(
            'ctl_wifi',
            11.0,
            'ConnectNetwork',
            step='WiFiNetworkEnable',
            stage='WIFI_PROVISIONED',
        ),
        cmd('dmg_wifi', 11.1, 'ConnectNetwork'),
        cmd('add_wifi', 20.0, 'AddOrUpdateWiFiNetwork'),
        cmd(
            'ctl_thread',
            21.0,
            'ConnectNetwork',
            step='ThreadNetworkEnable',
            stage='THREAD_PROVISIONED',
        ),
        cmd('dmg_thread', 21.1, 'ConnectNetwork'),
    ]
    merged = fv.merge_and_sort_flow_events(events, [])
    stages = {ev.event_id: ev.stage for ev in merged}
    self.assertEqual(stages['ctl_wifi'], 'WIFI_PROVISIONED')
    self.assertEqual(stages['dmg_wifi'], 'WIFI_PROVISIONED')
    self.assertEqual(stages['ctl_thread'], 'THREAD_PROVISIONED')
    self.assertEqual(stages['dmg_thread'], 'THREAD_PROVISIONED')

  def test_matter_command_stage_honors_commissioning_step(self):
    self.assertEqual(
        fv.matter_command_stage(
            'ConnectNetwork', commissioning_step='WiFiNetworkEnable'
        ),
        'WIFI_PROVISIONED',
    )
    self.assertEqual(
        fv.matter_command_stage(
            'ConnectNetwork', commissioning_step='ThreadNetworkEnable'
        ),
        'THREAD_PROVISIONED',
    )
    self.assertEqual(
        fv.matter_command_stage(
            'ConnectNetwork', current_stage='WIFI_PROVISIONED'
        ),
        'WIFI_PROVISIONED',
    )
    self.assertEqual(
        fv.matter_command_stage('ArmFailSafe'),
        'FAILSAFE_ARMED',
    )
    self.assertEqual(
        fv.matter_command_stage('OnOff'),
        'CLUSTER_CONTROL',
    )

  def test_evidence_tiers_have_legend_and_arrow_styles(self):
    out = os.path.join(self.temp_dir, 'studio.html')
    fv.generate_flow_html([_event('hci', 1.0, pcap_file='bt_hci_hci0.pcap')],
                          out)
    with open(out, encoding='utf-8') as f:
      page = f.read()
    for label in ('Over-the-Air (Wire)', 'Host HCI (Host-Controller)',
                  'Device Log', 'Relay/Proxy', 'Controller Intent'):
      self.assertIn(f'font-medium">{label}</span>', page)
    self.assertIn("ev.details.evidence === 'host_hci'", page)
    self.assertIn('else if (isHostHci) dash = \' stroke-dasharray="6 3"\';',
                  page)
    # The dash pattern is emitted on both self-loop paths and lane arrows.
    self.assertEqual(page.count('${dash}'), 2)

  def test_decrypted_wire_filter_pill_and_badge_rendered(self):
    out = os.path.join(self.temp_dir, 'studio_decr.html')
    ev = _event(
        'm_decr',
        1.5,
        layer='MATTER',
        decrypted=True,
        evidence='wire',
    )
    fv.generate_flow_html([ev], out)
    with open(out, encoding='utf-8') as f:
      page = f.read()
    self.assertIn('id="filter-btn-DECRYPTED_WIRE"', page)
    self.assertIn('Decrypted Wire (1)', page)
    self.assertIn('DECRYPTED', page)
    self.assertIn("activeFilter === 'DECRYPTED_WIRE'", page)

  def test_event_strings_are_escaped_before_inner_html(self):
    out = os.path.join(self.temp_dir, 'studio_xss.html')
    payload = '<img src=x onerror=alert(1)>'
    fv.generate_flow_html([_event(payload, 1.0)], out)
    with open(out, encoding='utf-8') as f:
      page = f.read()
    # The embedded event data never contains a live tag.
    self.assertNotIn(payload, page)
    # Frame list and inspector panes escape every event-derived field.
    for raw in ('>${ev.layer}<', '>${ev.title}<', '>${ev.src} ',
                ' ${ev.dst}<', '>${ev.sublayer}<'):
      self.assertNotIn(raw, page)
    for field in ('ev.layer', 'ev.title', 'ev.src', 'ev.dst', 'ev.sublayer'):
      self.assertIn('escapeXml(String(' + field + '))', page)
    self.assertIn('${escapeXml(String(layer))}', page)
    self.assertIn('${escapeXml(String(k))}', page)
    self.assertIn('${escapeXml(String(v))}', page)

  def test_btp_events_deduplicated_across_medium_and_hci(self):
    msg = {
        'session_id': 1234,
        'message_counter': 5678,
        'direction': 'i2r',
        'nonce_node_id': 0,
        'session': type('Session', (), {'session_type': 'PASE'})(),
    }
    proto = {
        'protocol_id': 0x0000,
        'protocol_name': 'SecureChannel',
        'exchange_id': 1,
        'opcode': 0x20,
    }
    desc = {'name': 'TestCommand', 'protocol': 'IM'}
    decoded = {
        'msg': msg,
        'proto': proto,
        'desc': desc,
        'decrypted': True,
        'plaintext': b'xyz',
    }
    ev_wire = fv._matter_btp_event(
        'bt_medium.pcap', [1, 2], 1.0, True, b'raw', decoded, 'wire'
    )
    ev_hci = fv._matter_btp_event(
        'bt_hci_hci0.pcap', [10], 1.001, True, b'raw', decoded, 'host_hci'
    )
    self.assertEqual(
        ev_wire.details.get('dedup_key'), ev_hci.details.get('dedup_key')
    )
    seen_keys = set()
    deduped = []
    for ev in [ev_wire, ev_hci]:
      k = ev.details.get('dedup_key')
      if k and k in seen_keys:
        continue
      if k:
        seen_keys.add(k)
      deduped.append(ev)
    self.assertEqual(len(deduped), 1)
    self.assertEqual(deduped[0].details['evidence'], 'wire')

  def test_sequence_diagram_windowing_adaptive_logic(self):
    out = os.path.join(self.temp_dir, 'studio_window.html')
    fv.generate_flow_html([_event('e1', 1.0)], out)
    with open(out, encoding='utf-8') as f:
      page = f.read()
    self.assertIn('!isAll || filtered.length <= 500', page)
    self.assertIn('const windowSize = 150;', page)


class ThreadCaptureTest(FlowVisualizerTestBase):

  def write_capture(self, with_key):
    writer = PcapWriter(
        os.path.join(self.temp_dir, 'thread_0.pcap'),
        dlt=DLT_IEEE802_15_4_WITHFCS,
    )
    for idx, frame in enumerate(THREAD_FRAMES):
      writer.write_frame(frame, ts=100.0 + idx)
    writer.close()
    if with_key:
      thread_keys.write_thread_key_files(
          self.temp_dir, dataset_tlvs_hex=DATASET_TLVS
      )
    return fv.dissect_pcap_directory(self.temp_dir)

  def test_frames_without_key_stay_encrypted(self):
    events = self.write_capture(with_key=False)
    self.assertTrue(all(ev.details['wpan_fcs_ok'] for ev in events))
    self.assertEqual(
        [ev.title for ev in events],
        [
            'Thread MLE Secured',
            'Thread MLE Secured',
            '802.15.4 Data seq 198 (encrypted)',
            '802.15.4 Data seq 200 (encrypted)',
        ],
    )

  @unittest.skipIf(fv.AESCCM is None, 'cryptography is not installed')
  def test_key_file_decrypts_mle_and_mac_frames(self):
    events = self.write_capture(with_key=True)
    self.assertEqual(
        [(ev.layer, ev.sublayer, ev.title) for ev in events[:2]],
        [
            ('THREAD', 'MLE', 'Thread MLE Advertisement'),
            ('THREAD', 'MLE', 'Thread MLE Child ID Request'),
        ],
    )
    udp, ping = events[2:]
    self.assertTrue(udp.details['wpan_decrypted'])
    self.assertEqual(udp.details['dst_port'], 5540)
    self.assertEqual(udp.dst, 'fdde:ad00:beef:0:e83c:772e:52af:98b6')
    # Matter header: flags 0x04, session 0, counter 241328646, exchange 5440.
    self.assertTrue(
        udp.details['udp_payload_hex'].startswith('040000000662620e')
    )
    self.assertEqual(
        ping.title,
        'Thread ICMPv6 fdde:ad00:beef:0:fbdc:b96f:8046:483f ->'
        ' fdde:ad00:beef:0:e83c:772e:52af:98b6',
    )


  @unittest.skipIf(fv.AESCCM is None, 'cryptography is not installed')
  def test_fallback_simulation_key_decrypts_pre_commissioning_frames(self):
    self.write_capture(with_key=False)
    thread_keys.write_thread_key_files(
        self.temp_dir,
        network_key='ffeeddccbbaa99887766554433221100',
        dataset_tlvs_hex=(
            '000300000f020811111111222222220510ffeeddccbbaa99887766554433221100'
            '0708fddead00beef000001021234'
        ),
    )
    events = fv.dissect_pcap_directory(self.temp_dir)
    self.assertEqual(
        [(ev.layer, ev.sublayer, ev.title) for ev in events[:2]],
        [
            ('THREAD', 'MLE', 'Thread MLE Advertisement'),
            ('THREAD', 'MLE', 'Thread MLE Child ID Request'),
        ],
    )
    self.assertTrue(events[2].details['wpan_decrypted'])

  def test_mle_decoder_handles_truncated_headers_and_tlvs_safely(self):
    ctx = fv.ThreadDecodeContext(
        network_key=bytes.fromhex('00112233445566778899aabbccddeeff')
    )
    # 1-byte unencrypted MLE (0xff with no command byte) must not raise.
    self.assertIsNone(fv._decode_mle(b'\xff', {}, ctx))
    # 2-byte unencrypted MLE decodes cleanly.
    self.assertEqual(
        fv._decode_mle(b'\xff\x10', {}, ctx), {'command': 'Discovery Request'}
    )
    # Truncated IPv6 address bytes must not raise IndexError.
    short_ip_lowpan = {'src_ip6_bytes': b'\xfe\x80', 'dst_ip6_bytes': b'\xff'}
    secured_hdr = b'\x00\x15' + b'\x00' * 14
    self.assertEqual(
        fv._decode_mle(secured_hdr, short_ip_lowpan, ctx),
        {'command': 'Secured'},
    )
    # Decrypted MLE payload with truncated Source Address TLV and truncated
    # extended-length TLV must break cleanly without struct.error.
    if fv.AESCCM is not None:
      src_ip = bytes.fromhex('fe80000000000000723d7f13cf1772ba')
      dst_ip = bytes.fromhex('ff020000000000000000000000000001')
      sender = bytes([src_ip[8] ^ 0x02]) + src_ip[9:16]
      aux = struct.pack('<BI', 0x15, 1) + struct.pack('>IB', 0, 1)
      mle_key, _ = ctx.keys(0)
      nonce = sender + struct.pack('>IB', 1, 5)
      aad = src_ip + dst_ip + aux
      lowpan = {'src_ip6_bytes': src_ip, 'dst_ip6_bytes': dst_ip}
      for bad_plain in (
          b'\x04\x00\x02',  # Source Address TLV missing 2-byte RLOC16
          b'\x04\x00\x02\xab',  # Source Address TLV with only 1 byte
          b'\x04\x01\xff\x00',  # Extended TLV missing 2nd length byte
          b'\x04\x01\xff\x00\x20\xaa',  # Extended TLV exceeds buffer
      ):
        ct_and_mic = fv.AESCCM(mle_key, tag_length=4).encrypt(
            nonce, bad_plain, aad
        )
        udp = b'\x00' + aux + ct_and_mic
        res = fv._decode_mle(udp, lowpan, ctx)
        self.assertIsNotNone(res)
        self.assertEqual(res['command'], 'Advertisement')
        self.assertNotIn('rloc16', res)

  def test_dissect_pcap_directory_skips_oversized_incl_len_without_oom(self):
    bad_pcap = os.path.join(self.temp_dir, 'wifi_corrupt.pcap')
    with open(bad_pcap, 'wb') as f:
      f.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
      f.write(struct.pack('<IIII', 1700000000, 0, 0xFFFFFFFF, 0xFFFFFFFF))
    self.assertEqual(fv.dissect_pcap_directory(self.temp_dir), [])

  def test_eth_pcap_ipv6_udp_dissected(self):
    eth_hdr = bytes.fromhex('3333000000fb0242fd00000186dd')
    ipv6_hdr = (
        struct.pack('>IHBB', 0x60000000, 12, 17, 64)
        + bytes.fromhex('fd000000fab100060000000000000002')
        + bytes.fromhex('fd000000fab100060000000000000003')
    )
    udp_hdr = struct.pack('>HHHH', 5540, 5540, 12, 0) + b'CHIP'
    eth_pcap = os.path.join(self.temp_dir, 'eth_CHIPEndDevice_12345678.pcap')
    with open(eth_pcap, 'wb') as f:
      f.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
      pkt = eth_hdr + ipv6_hdr + udp_hdr
      f.write(struct.pack('<IIII', 1700000000, 0, len(pkt), len(pkt)) + pkt)
    events = fv.dissect_pcap_directory(self.temp_dir)
    self.assertEqual(len(events), 1)
    self.assertEqual(events[0].layer, 'WIFI')
    self.assertEqual(events[0].sublayer, 'UDP')
    self.assertEqual(events[0].title, 'IPv6 UDP :5540->:5540')

  def test_eth_pcap_ipv4_dhcp_dissected(self):
    # BOOTREPLY (op=2), xid=0x12345678, yiaddr=192.168.1.2, option 53=Offer.
    bootp = (
        struct.pack('>BBBBI', 2, 1, 6, 0, 0x12345678)
        + bytes(8)
        + bytes([192, 168, 1, 2])
        + bytes(8 + 16 + 64 + 128)
        + struct.pack('>I', 0x63825363)
        + bytes([53, 1, 2, 255])
    )
    udp = struct.pack('>HHHH', 67, 68, 8 + len(bootp), 0) + bootp
    ipv4 = (
        struct.pack('>BBHHHBBH', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0)
        + bytes([192, 168, 1, 1])
        + bytes([192, 168, 1, 2])
    )
    pkt = bytes.fromhex('ffffffffffff0200000001010800') + ipv4 + udp
    eth_pcap = os.path.join(self.temp_dir, 'eth_DHCP_1234.pcap')
    with open(eth_pcap, 'wb') as f:
      f.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
      f.write(struct.pack('<IIII', 1700000000, 0, len(pkt), len(pkt)) + pkt)
    events = fv.dissect_pcap_directory(self.temp_dir)
    self.assertEqual(len(events), 1)
    self.assertEqual(events[0].layer, 'WIFI')
    self.assertEqual(events[0].sublayer, 'DHCP')
    self.assertEqual(events[0].title, 'DHCP Offer')
    self.assertEqual(
        (events[0].src, events[0].dst),
        ('02:00:00:00:01:01', 'FF:FF:FF:FF:FF:FF'),
    )
    self.assertTrue(events[0].details.get('decrypted'))
    self.assertEqual(events[0].details.get('evidence'), 'wire')


class ThreadKeysTest(FlowVisualizerTestBase):

  def test_dataset_fields_and_key_files(self):
    fields = thread_keys.parse_dataset_tlvs(DATASET_TLVS)
    self.assertEqual(fields['channel'], 15)
    self.assertEqual(fields['pan_id'], 0x1234)
    self.assertEqual(fields['ext_pan_id'], '1111111122222222')
    self.assertEqual(fields['network_key'], '00112233445566778899aabbccddeeff')
    key_path, uat_path = thread_keys.write_thread_key_files(
        self.temp_dir, network_key='ff' * 16, dataset_tlvs_hex=DATASET_TLVS
    )
    with open(key_path, encoding='utf-8') as f:
      text = f.read()
    self.assertIn('TEST-ONLY', text)
    for line in (
        'network_key=00112233445566778899aabbccddeeff',
        'pan_id=0x1234',
        'ext_pan_id=1111111122222222',
        'channel=15',
        'mesh_local_prefix=fdde:ad00:beef::/64',
        f'active_dataset_tlvs={DATASET_TLVS}',
    ):
      self.assertIn(line + '\n', text)
    self.assertIn(
        "-o 'uat:ieee802154_keys:\"00112233445566778899aabbccddeeff\",\"0\","
        "\"Thread hash\"'",
        text,
    )
    with open(uat_path, encoding='utf-8') as f:
      self.assertTrue(
          f.read().endswith(
              '"00112233445566778899aabbccddeeff","0","Thread hash"\n'
          )
      )
    loaded = thread_keys.load_thread_key_file(self.temp_dir)
    self.assertEqual(loaded['network_key'].hex(), fields['network_key'])
    self.assertEqual(loaded['mesh_local_prefix'].hex(), 'fddead00beef0000')

  def test_parse_ot_ctl_output(self):
    test_key = '00112233445566778899aabbccddeeff'
    raw = (
        f'{DATASET_TLVS}\r\nDone\r\n'
        f'Network Key: {test_key}\r\nDone\r\n'
    )
    parsed = thread_keys.parse_ot_ctl_output(raw)
    self.assertEqual(parsed['network_key'], '00112233445566778899aabbccddeeff')
    self.assertEqual(parsed['dataset_tlvs_hex'], DATASET_TLVS)

  def test_invalid_key_is_rejected(self):
    with self.assertRaises(ValueError):
      thread_keys.write_thread_key_files(self.temp_dir, network_key='abc')
    self.assertIsNone(thread_keys.load_thread_key_file(self.temp_dir))


# Class names that are JS/CSS hooks rather than styling utilities.
_HOOK_CLASSES = frozenset({
    'message-arrow-group',
    'participant-column',
    'participant-lifeline',
    'participant-lifeline-group',
    'seq-gutter',
    'stage-divider',
})
_UTILITY_TOKEN_RE = re.compile(r'^[a-z][a-z0-9:\-\[\]\(\)\./]*$')
_UTILITY_PREFIXES = (
    'bg-', 'border', 'flex', 'font-', 'gap-', 'grid', 'h-', 'hover:',
    'focus-visible:', 'inline-', 'p-', 'px-', 'py-', 'rounded', 'space-y-',
    'text-', 'transition', 'w-',
)


def _inline_style(page):
  return '\n'.join(re.findall(r'<style>(.*?)</style>', page, re.S))


def _defined_classes(css):
  """Returns the unescaped class names used in CSS selectors."""
  names = set()
  for raw in re.findall(r'\.((?:\\.|[A-Za-z0-9_-])+)', css):
    names.add(re.sub(r'\\(.)', r'\1', raw))
  return names


def _used_classes(page):
  """Returns class tokens from markup and from JS class-list literals."""
  used = set()
  for attr in re.findall(r'class="([^"]*)"', page):
    used.update(t for t in attr.split() if '$' not in t and '{' not in t)
  for literal in re.findall(r"'([^'\n]+)'", page):
    tokens = literal.split()
    if (tokens and all(_UTILITY_TOKEN_RE.match(t) for t in tokens)
        and any(t.startswith(_UTILITY_PREFIXES) for t in tokens)):
      used.update(tokens)
  return used


class ReportAssetsTest(FlowVisualizerTestBase):
  """The HTML report embeds captures and logs, so it loads no remote code."""

  def _render(self, events=None, **kwargs):
    out = os.path.join(self.temp_dir, 'studio_assets.html')
    fv.generate_flow_html(
        events or [_event('hci', 1.0, layer='BT')], out, **kwargs)
    with open(out, encoding='utf-8') as f:
      return f.read()

  def test_report_loads_no_external_scripts_or_stylesheets(self):
    page = self._render()
    external = re.findall(
        r'<(?:script|link)\b[^>]*\b(?:src|href)\s*=\s*["\']?'
        r'(?:https?:)?//[^"\'\s>]+',
        page,
        re.I,
    )
    self.assertEqual(external, [])
    self.assertNotIn('cdn.tailwindcss.com', page)

  def test_inline_stylesheet_defines_every_utility_class(self):
    decr = _event('m', 2.0, layer='MATTER', decrypted=True, evidence='wire')
    page = self._render([_event('hci', 1.0, layer='BT'), decr])
    defined = _defined_classes(_inline_style(page))
    missing = sorted(_used_classes(page) - defined - _HOOK_CLASSES)
    self.assertEqual(missing, [])

  def test_layer_badge_colors_are_defined_inline(self):
    page = self._render(layers={
        'APP': {'label': 'App', 'color': 'amber'},
        'ODD': {'label': 'Odd', 'color': 'notacolor'},
    })
    defined = _defined_classes(_inline_style(page))
    for color in ('amber', 'blue', 'emerald', 'slate'):
      self.assertIn(f'bg-{color}-500/20', defined)
      self.assertIn(f'text-{color}-600', defined)
    # Unknown palette names fall back to slate instead of an unstyled badge.
    self.assertIn('"ODD": "slate"', page)


class ImTlvAndIngestionTest(FlowVisualizerTestBase):
  """Tests wire IM TLV decode, DMG attachment, SDK traces, and bloat trimming."""

  def test_btp_im_read_and_status_report_error(self):
    # ReadRequest TLV: struct { 0: array [ list { 2: ep=0, 3: 0x28, 4: 0x01 } ] }
    read_tlv = bytes([
        0x15, 0x36, 0x00, 0x17, 0x24, 0x02, 0x00, 0x24, 0x03, 0x28,
        0x24, 0x04, 0x01, 0x18, 0x18, 0x18,
    ])
    msg = {
        'session_id': 12,
        'message_counter': 34,
        'direction': 'I2R',
        'nonce_node_id': 0,
        'session': type('Session', (), {'session_type': 'PASE'})(),
    }
    proto = {
        'protocol_id': 0x0001,
        'exchange_id': 7,
        'opcode': 0x02,
        'app_payload': read_tlv,
    }
    desc = {'name': 'ReadRequest', 'protocol': 'IM', 'opcode_name': 'ReadRequest'}
    ev = fv._matter_btp_event(
        'bt_medium.pcap', [1], 10.0, True, b'sdu',
        {'msg': msg, 'proto': proto, 'desc': desc, 'decrypted': True, 'plaintext': b'p' + read_tlv},
        'wire',
    )
    self.assertEqual(
        ev.details['decoded_summary'], 'Read ep=0 BasicInformation.VendorName'
    )
    self.assertEqual(ev.details['decoded_payload']['message_type'], 'ReadRequest')
    self.assertFalse(ev.details['is_error'])
    self.assertIn('Read ep=0 BasicInformation.VendorName', ev.title)
    self.assertIn('Read ep=0 BasicInformation.VendorName', ev.summary)

    # SecureChannel StatusReport with non-zero general code => is_error=True
    sr_payload = struct.pack('<HIH', 1, 0x0000, 0x0002)
    sr_proto = {
        'protocol_id': 0x0000,
        'exchange_id': 8,
        'opcode': 0x40,
        'app_payload': sr_payload,
    }
    sr_desc = {
        'name': 'SecureChannel:StatusReport',
        'protocol': 'SecureChannel',
        'opcode_name': 'StatusReport',
    }
    sr_ev = fv._matter_btp_event(
        'bt_medium.pcap', [2], 10.1, False, b'sdu2',
        {'msg': msg, 'proto': sr_proto, 'desc': sr_desc, 'decrypted': True, 'plaintext': sr_payload},
        'wire',
    )
    self.assertTrue(sr_ev.details['is_error'])
    self.assertEqual(sr_ev.details['status_report_general_code'], 1)
    self.assertIn('GENERAL_0x0001', sr_ev.title)

    # SecureChannel StatusReport with general_code=0 => is_error=False
    sr_ok = fv._matter_btp_event(
        'bt_medium.pcap', [3], 10.2, False, b'sdu3',
        {
            'msg': msg,
            'proto': {**sr_proto, 'app_payload': struct.pack('<HIH', 0, 0, 0)},
            'desc': sr_desc,
            'decrypted': True,
            'plaintext': struct.pack('<HIH', 0, 0, 0),
        },
        'wire',
    )
    self.assertFalse(sr_ok.details['is_error'])
    self.assertEqual(sr_ok.details['matter_status'], 'SUCCESS')

  def test_dmg_multiline_block_attaches_to_matching_em_event(self):
    lines = [
        '[1791928976.100] [164:164] [EM] >>> [E:9001r S:5 M:100] (S) Msg RX'
        ' from 0:1122334455667788 [0001] to 0000000000000001 --- Type 0001:08'
        ' (IM:InvokeRequest) (B:42)',
        '[1791928976.105] [164:164] [DMG] InvokeRequestMessage =',
        '[1791928976.105] [164:164] [DMG] {',
        '[1791928976.105] [164:164] [DMG]     InvokeRequests =',
        '[1791928976.105] [164:164] [DMG]     [',
        '[1791928976.105] [164:164] [DMG]         CommandDataIB =',
        '[1791928976.105] [164:164] [DMG]         {',
        '[1791928976.105] [164:164] [DMG]             Endpoint = 0x0,',
        '[1791928976.105] [164:164] [DMG]             Cluster = 0x30,',
        '[1791928976.105] [164:164] [DMG]             Command = 0x0,',
        '[1791928976.105] [164:164] [DMG]         },',
        '[1791928976.105] [164:164] [DMG]     ],',
        '[1791928976.105] [164:164] [DMG] }',
        '[1791928976.200] [164:164] [EM] <<< [E:9001r S:5 M:101] (S) Msg TX'
        ' from 0000000000000001 to 0:1122334455667788 [0001] --- Type 0001:09'
        ' (IM:InvokeResponse) (B:28)',
        '[1791928976.205] [164:164] [DMG] InvokeResponseMessage = {',
        '[1791928976.205] [164:164] [DMG]     status = 0x01 (FAILURE)',
        '[1791928976.205] [164:164] [DMG] }',
    ]
    events = self.log_events(lines)
    self.assertEqual(len(events), 2)
    req, resp = events
    self.assertIn('InvokeRequestMessage =', req.details['dmg_payload'])
    self.assertIn('GeneralCommissioning.ArmFailSafe', req.details['decoded_summary'])
    self.assertFalse(req.details.get('is_error', False))

    self.assertIn('InvokeResponseMessage =', resp.details['dmg_payload'])
    self.assertTrue(resp.details['is_error'])
    self.assertEqual(resp.details['matter_status'], 'FAILURE')

  def test_sdk_json_trace_correlates_and_emits_unmatched(self):
    # Write a device log with an [EM] event on exchange 5440, counter 241328646.
    with open(os.path.join(self.temp_dir, DEVICE_LOG), 'w', encoding='utf-8') as f:
      f.write(EM_SIGMA1_RX + '\n')
    # Write cirque_flow_trace.json (must be ignored by SDK trace ingester).
    with open(
        os.path.join(self.temp_dir, 'cirque_flow_trace.json'),
        'w',
        encoding='utf-8',
    ) as f:
      f.write(json.dumps({'event': 'MessageSend', 'packetHeader': {'messageCounter': 999}}) + '\n')
    # Write SDK JSONL trace with 1 matching record and 1 unmatched record.
    trace_lines = [
        json.dumps({
            'event': 'MessageReceived',
            'timestamp': 1791928975.271,
            'packetHeader': {'messageCounter': 241328646},
            'payloadHeader': {'exchangeId': 5440, 'protocolId': 0, 'protocolOpcode': 0x30},
            'payload': {'decoded': {'messageType': 'CASE_Sigma1', 'status': 0}},
        }),
        json.dumps({
            'event': 'MessageSend',
            'timestamp': 1791928976.0,
            'packetHeader': {'messageCounter': 7777, 'destinationNodeId': '0x1234'},
            'payloadHeader': {'exchangeId': 42, 'protocolId': 1, 'protocolOpcode': 0x09},
            'payload': {'decoded': {'messageType': 'InvokeResponse', 'status': 0x86}},
        }),
    ]
    with open(
        os.path.join(self.temp_dir, 'matter_trace.jsonl'), 'w', encoding='utf-8'
    ) as f:
      f.write('\n'.join(trace_lines) + '\n')

    events = fv.dissect_pcap_directory(self.temp_dir)
    em_events = [e for e in events if e.details.get('chip_tag') == 'EM']
    sdk_events = [e for e in events if e.details.get('evidence') == 'sdk_trace']
    self.assertEqual(len(em_events), 1)
    self.assertEqual(
        em_events[0].details['sdk_decoded_payload']['messageType'],
        'CASE_Sigma1',
    )
    self.assertEqual(len(sdk_events), 1)
    self.assertTrue(sdk_events[0].details['is_error'])
    self.assertEqual(sdk_events[0].details['matter_status'], 'UNSUPPORTED_ATTRIBUTE')

  def test_noise_collapsing_and_compact_to_dict(self):
    adv1 = fv.FlowEvent(
        event_id='adv1', timestamp=1.0, layer='BT', sublayer='LL',
        stage='ADV_DISCOVERY', src='AA:BB:CC:DD:EE:FF', dst='Scanner/Broadcast',
        title='BLE ADV_IND', summary='adv',
        details={'pdu_type': 'ADV_IND', 'ad_service_uuids': ['0xFFF6']},
        payload_hex='0010' + 'aa' * 80,
    )
    adv2 = fv.FlowEvent(
        event_id='adv2', timestamp=1.1, layer='BT', sublayer='LL',
        stage='ADV_DISCOVERY', src='AA:BB:CC:DD:EE:FF', dst='Scanner/Broadcast',
        title='BLE ADV_IND', summary='adv',
        details={'pdu_type': 'ADV_IND', 'ad_service_uuids': ['0xFFF6']},
        payload_hex='0010' + 'aa' * 80,
    )
    ll_empty1 = fv.FlowEvent(
        event_id='ll1', timestamp=2.0, layer='BT', sublayer='LL_DATA',
        stage='GATT_CONNECT', src='Advertiser', dst='Scanner/Broadcast',
        title='BLE LL Data PDU (Ch 5)', summary='poll',
        details={'access_address': '0x12345678'},
        payload_hex='0100',
    )
    ll_empty2 = fv.FlowEvent(
        event_id='ll2', timestamp=2.1, layer='BT', sublayer='LL_DATA',
        stage='GATT_CONNECT', src='Advertiser', dst='Scanner/Broadcast',
        title='BLE LL Data PDU (Ch 5)', summary='poll',
        details={'access_address': '0x12345678'},
        payload_hex='0100000000',  # length byte == 0 with 3-byte CRC
    )
    beacon1 = _event('b1', 3.0, layer='WIFI')
    beacon1.sublayer = 'Beacon'
    beacon1.title = 'Wi-Fi Beacon'
    beacon2 = _event('b2', 3.1, layer='WIFI')
    beacon2.sublayer = 'Beacon'
    beacon2.title = 'Wi-Fi Beacon'

    collapsed = fv.merge_and_sort_flow_events(
        [adv1, adv2, ll_empty1, ll_empty2, beacon1, beacon2],
        [],
        collapse_noise=True,
    )
    self.assertEqual(len(collapsed), 3)
    self.assertEqual(collapsed[0].title, 'BLE ADV_IND (x2)')
    self.assertEqual(collapsed[0].details['collapsed_count'], 2)
    self.assertEqual(collapsed[0].details['first_timestamp'], 1.0)
    self.assertEqual(collapsed[0].details['last_timestamp'], 1.1)
    self.assertEqual(collapsed[1].title, 'BLE LL Data PDU (Ch 5) (x2)')
    self.assertEqual(collapsed[2].title, 'Wi-Fi Beacon (x2)')

    # Disabling noise collapse keeps all 6 events.
    uncollapsed = fv.merge_and_sort_flow_events(
        [adv1, adv2, ll_empty1, ll_empty2, beacon1, beacon2],
        [],
        collapse_noise=False,
    )
    self.assertEqual(len(uncollapsed), 6)

    # Compact to_dict strips >64B non-Matter payload_hex and deduplicates UDP hex.
    compact_adv = collapsed[0].to_dict(compact=True, include_raw_hex=False)
    self.assertEqual(compact_adv['payload_hex'], '')
    full_adv = collapsed[0].to_dict()
    self.assertGreater(len(full_adv['payload_hex']), 128)

    matter_ev = fv.FlowEvent(
        event_id='m1', timestamp=4.0, layer='MATTER', sublayer='IM',
        stage='CLUSTER_CONTROL', src='a', dst='b', title='ReadRequest',
        summary='s',
        details={
            'decrypted': True,
            'udp_payload_hex': 'deadbeef',
            'decrypted_payload_hex': 'cafebabe',
            'decoded_payload': {'message_type': 'ReadRequest'},
        },
        payload_hex='11223344',
    )
    compact_m = matter_ev.to_dict(compact=True, include_raw_hex=False)
    self.assertEqual(compact_m['payload_hex'], '')
    self.assertNotIn('udp_payload_hex', compact_m['details'])
    self.assertEqual(compact_m['details']['decrypted_payload_hex'], 'cafebabe')

  def test_cli_flags_no_collapse_noise_and_include_raw_hex(self):
    # Write a small JSONL event trace with two repeated Wi-Fi beacons.
    jsonl_path = os.path.join(self.temp_dir, 'rec.jsonl')
    rec = [
        {
            'event_id': 'b1', 'timestamp': 1.0, 'layer': 'WIFI',
            'sublayer': 'Beacon', 'title': 'Wi-Fi Beacon',
            'payload_hex': 'ab' * 80,
        },
        {
            'event_id': 'b2', 'timestamp': 1.2, 'layer': 'WIFI',
            'sublayer': 'Beacon', 'title': 'Wi-Fi Beacon',
            'payload_hex': 'ab' * 80,
        },
    ]
    with open(jsonl_path, 'w', encoding='utf-8') as f:
      f.write('\n'.join(json.dumps(r) for r in rec) + '\n')

    out_html = os.path.join(self.temp_dir, 'out.html')
    out_json_compact = os.path.join(self.temp_dir, 'compact.json')
    fv.main([
        '--pcap-dir', self.temp_dir,
        '--events-jsonl', jsonl_path,
        '--output', out_html,
        '--json-output', out_json_compact,
    ])
    with open(out_json_compact, encoding='utf-8') as f:
      compact_data = json.load(f)
    self.assertEqual(len(compact_data), 1)
    self.assertEqual(compact_data[0]['title'], 'Wi-Fi Beacon (x2)')
    self.assertEqual(compact_data[0]['payload_hex'], '')

    out_json_full = os.path.join(self.temp_dir, 'full.json')
    fv.main([
        '--pcap-dir', self.temp_dir,
        '--events-jsonl', jsonl_path,
        '--output', out_html,
        '--json-output', out_json_full,
        '--no-collapse-noise',
        '--include-raw-hex',
    ])
    with open(out_json_full, encoding='utf-8') as f:
      full_data = json.load(f)
    self.assertEqual(len(full_data), 2)
    self.assertEqual(full_data[0]['payload_hex'], 'ab' * 80)

  def test_real_sdk_json_trace_schema_and_hardening(self):
    # Write a device log with an [EM] event on exchange 5440, counter 241328646.
    with open(os.path.join(self.temp_dir, DEVICE_LOG), 'w', encoding='utf-8') as f:
      f.write(EM_SIGMA1_RX + '\n')

    # Real Matter SDK json_tracing.cpp uses msgCounter, messageType, sessionId,
    # and monotonic time_ms; also test malformed headers, bool status, NaN, and
    # missing destinationNodeId (ternary precedence).
    trace_lines = [
        json.dumps({
            'event': 'MessageReceived',
            'time_ms': 12000,
            'packetHeader': {'msgCounter': 241328646, 'sessionId': 0},
            'payloadHeader': {'exchangeId': 5440, 'protocolId': 0, 'messageType': 0x30},
            'payload': {'decoded': {'messageType': 'CASE_Sigma1', 'status': True}},
        }),
        json.dumps({
            'event': 'MessageSend',
            'time_ms': 12500,
            'packetHeader': {'msgCounter': 8888, 'sessionId': 77},
            'payloadHeader': {'exchangeId': 99, 'protocolId': 1, 'messageType': 0x08},
            'payload': {'decoded': {'messageType': 'InvokeRequest', 'status': True}},
        }),
        json.dumps({
            'event': 'MessageSend',
            'time_ms': 13000,
            'packetHeader': None,
            'payloadHeader': ['not-a-dict'],
            'payload': {'decoded': {'messageType': 'MalformedHdr'}},
        }),
        # JSONL with non-standard NaN/Infinity constants must be sanitized.
        '{"event":"MessageReceived","timestamp":NaN,"packetHeader":{"msgCounter":8889,"sourceNodeId":"0xABCD"},"payloadHeader":{"exchangeId":100,"protocolId":1,"messageType":5},"payload":{"decoded":{"messageType":"ReportData","val":Infinity}}}',
    ]
    with open(
        os.path.join(self.temp_dir, 'sdk_trace.jsonl'), 'w', encoding='utf-8'
    ) as f:
      f.write('\n'.join(trace_lines) + '\n')

    events = fv.dissect_pcap_directory(self.temp_dir)
    em_events = [e for e in events if e.details.get('chip_tag') == 'EM']
    sdk_events = [e for e in events if e.details.get('evidence') == 'sdk_trace']

    # Real msgCounter + messageType matched EM event; bool status is NOT error;
    # sdk_decoded_payload is NOT duplicated into decoded_payload.
    self.assertEqual(len(em_events), 1)
    self.assertEqual(
        em_events[0].details['sdk_decoded_payload']['messageType'], 'CASE_Sigma1'
    )
    self.assertNotIn('decoded_payload', em_events[0].details)
    self.assertFalse(em_events[0].details.get('is_error', False))

    # Three unmatched records emitted cleanly without crash.
    self.assertEqual(len(sdk_events), 3)
    tx_ev = sdk_events[0]
    self.assertEqual(tx_ev.dst, 'Peer')
    self.assertEqual(tx_ev.details['session_id'], 77)
    self.assertEqual(tx_ev.details['matter_session_id'], 77)
    self.assertEqual(tx_ev.details['matter_opcode'], 0x08)
    self.assertFalse(tx_ev.details.get('is_error', False))
    self.assertNotIn('decoded_payload', tx_ev.details)
    # Monotonic time_ms=12500 anchored to EM capture epoch (>= 1e8, not 1970).
    self.assertGreater(tx_ev.timestamp, 1e8)
    self.assertAlmostEqual(sdk_events[1].timestamp - tx_ev.timestamp, 0.5, places=3)

    # NaN/Infinity sanitized so strict JSON serialization succeeds.
    for ev in sdk_events:
      json.dumps(ev.to_dict(), allow_nan=False)

  def test_symlinks_and_oversized_dmg_blocks_are_guarded(self):
    outside_dir = tempfile.mkdtemp(prefix='cirque_outside_')
    try:
      secret_log = os.path.join(outside_dir, 'secret.log')
      with open(secret_log, 'w', encoding='utf-8') as f:
        f.write(EM_SIGMA1_RX + '\n')
      secret_trace = os.path.join(outside_dir, 'secret_trace.jsonl')
      with open(secret_trace, 'w', encoding='utf-8') as f:
        f.write(json.dumps({
            'event': 'MessageSend',
            'timestamp': 1791928976.0,
            'packetHeader': {'msgCounter': 1},
            'payloadHeader': {'exchangeId': 1, 'protocolId': 1, 'messageType': 1},
        }) + '\n')

      os.symlink(secret_log, os.path.join(self.temp_dir, 'linked.log'))
      os.symlink(secret_trace, os.path.join(self.temp_dir, 'linked_trace.jsonl'))
      self.assertEqual(fv.dissect_log_directory(self.temp_dir), [])
      self.assertEqual(fv.dissect_json_trace_directory(self.temp_dir), [])
    finally:
      shutil.rmtree(outside_dir, ignore_errors=True)

    # Oversized DMG block is truncated cleanly with marker.
    big_lines = [
        '[1791928976.100] [164:164] [EM] >>> [E:9001r S:5 M:100] (S) Msg RX'
        ' from 0:1122334455667788 [0001] to 0000000000000001 --- Type 0001:05'
        ' (IM:ReportData) (B:42)',
        '[1791928976.105] [164:164] [DMG] ReportDataMessage = {',
    ]
    for i in range(60):
      big_lines.append(f'[1791928976.105] [164:164] [DMG]     line_{i} = "' + ('A' * 700) + '"')
    big_lines.append('[1791928976.105] [164:164] [DMG] }')
    events = self.log_events(big_lines)
    self.assertEqual(len(events), 1)
    payload = events[0].details['dmg_payload']
    self.assertIn('... [truncated]', payload)
    self.assertLessEqual(len(payload), fv._MAX_DMG_BLOCK_BYTES + 64)

  def test_dmg_id_suffix_attr_names_quoted_braces_status_precedence_and_attach(self):
    lines = [
        '[1791928976.100] [164:164] [EM] >>> [E:9001r S:5 M:100] (S) Msg RX'
        ' from 0:1122334455667788 [0001] to 0000000000000001 --- Type 0001:05'
        ' (IM:ReportData) (B:42)',
        '[1791928976.105] [164:164] [DMG] ReportDataMessage = {',
        '[1791928976.105] [164:164] [DMG]     EndpointId = 0x0,',
        '[1791928976.105] [164:164] [DMG]     ClusterId = 0x0028,',
        '[1791928976.105] [164:164] [DMG]     AttributeId = 0x0001,',
        '[1791928976.105] [164:164] [DMG]     Data = "TIMEOUT } still inside",',
        '[1791928976.105] [164:164] [DMG]     status = 0x00 (SUCCESS),',
        '[1791928976.105] [164:164] [DMG] }',
        # Second DMG block with no second matching EM event must NOT overwrite first.
        '[1791928976.110] [164:164] [DMG] ReportDataMessage = {',
        '[1791928976.110] [164:164] [DMG]     status = 0x01 (FAILURE),',
        '[1791928976.110] [164:164] [DMG] }',
    ]
    events = self.log_events(lines)
    self.assertEqual(len(events), 1)
    ev = events[0]
    self.assertIn('BasicInformation.VendorName', ev.details['decoded_summary'])
    self.assertIn('status = 0x00 (SUCCESS)', ev.details['dmg_payload'])
    self.assertFalse(ev.details.get('is_error', False))
    self.assertEqual(ev.details['matter_status'], 'SUCCESS')

  def test_noise_collapse_distinct_matter_adv_and_post_plugin_ordering(self):
    adv_a = fv.FlowEvent(
        event_id='adv_a', timestamp=1.0, layer='BT', sublayer='LL',
        stage='ADV_DISCOVERY', src='AA:BB:CC:DD:EE:FF', dst='Scanner/Broadcast',
        title='BLE ADV_IND', summary='adv',
        details={'pdu_type': 'ADV_IND', 'ad_service_uuids': ['0xFFF6']},
        payload_hex='0201060b16f6ff00010203',
    )
    adv_b = fv.FlowEvent(
        event_id='adv_b', timestamp=1.1, layer='BT', sublayer='LL',
        stage='ADV_DISCOVERY', src='AA:BB:CC:DD:EE:FF', dst='Scanner/Broadcast',
        title='BLE ADV_IND', summary='adv',
        details={'pdu_type': 'ADV_IND', 'ad_service_uuids': ['0xFFF6']},
        payload_hex='0201060b16f6ff00040506',
    )
    merged = fv.merge_and_sort_flow_events([adv_a, adv_b], [], collapse_noise=True)
    self.assertEqual(len(merged), 2)

  def test_btp_plaintext_preserved_status_report_continue_and_compact_strips_replay(self):
    msg = {
        'session_id': 12,
        'message_counter': 34,
        'direction': 'I2R',
        'nonce_node_id': 0,
        'session': type('Session', (), {'session_type': 'PASE'})(),
    }
    sr_continue = struct.pack('<HIH', 0x000A, 0x0000, 0x0001)
    proto = {
        'protocol_id': 0x0000,
        'exchange_id': 8,
        'opcode': 0x40,
        'app_payload': sr_continue,
    }
    desc = {
        'name': 'SecureChannel:StatusReport',
        'protocol': 'SecureChannel',
        'opcode_name': 'StatusReport',
    }
    ev = fv._matter_btp_event(
        'bt_medium.pcap', [1], 10.0, False, b'encrypted-sdu',
        {'msg': msg, 'proto': proto, 'desc': desc, 'decrypted': True, 'plaintext': sr_continue},
        'wire',
    )
    self.assertFalse(ev.details['is_error'])
    self.assertEqual(ev.details['matter_status'], 'CONTINUE')
    self.assertEqual(ev.details['decrypted_payload_hex'], sr_continue.hex())

    # to_dict(compact=True, include_raw_hex=True) keeps decrypted_payload_hex
    # and never discards a distinct payload_hex just because btp_sdu_hex exists.
    d_full = ev.to_dict(compact=True, include_raw_hex=True)
    self.assertEqual(d_full['details']['decrypted_payload_hex'], sr_continue.hex())

    manual_btp = fv.FlowEvent(
        event_id='btp_manual', timestamp=1.0, layer='MATTER', sublayer='IM',
        stage='CLUSTER_CONTROL', src='a', dst='b', title='T', summary='S',
        details={'btp_sdu_hex': 'aaaa'},
        payload_hex='bbbb',
        replay_mcp_call={'tool': 'legacy'},
    )
    self.assertEqual(
        manual_btp.to_dict(compact=True, include_raw_hex=True)['payload_hex'],
        'bbbb',
    )
    html_dict = fv._compact_event_for_html(manual_btp, include_raw_hex=False)
    self.assertNotIn('replay_mcp_call', html_dict)

  def test_decrypt_matter_udp_event_decodes_im_tlv(self):
    if fv.AESCCM is None:
      self.skipTest('cryptography not installed')
    from cirque.protocols.matter import session as ms

    key = bytes(range(16))
    init_node = 0x1122334455667788
    resp_node = 0x0000000000000001
    keyring = ms.MatterKeyring([
        ms.SessionKeys(
            session_type='CASE',
            role='responder',
            local_sid=7,
            peer_sid=9,
            local_node=resp_node,
            peer_node=init_node,
            i2r=key,
            r2i=bytes(range(16, 32)),
        )
    ])
    # ReadRequest TLV: struct { 0: array [ list { 2: ep=0, 3: 0x28, 4: 0x01 } ] }
    read_tlv = bytes([
        0x15, 0x36, 0x00, 0x17, 0x24, 0x02, 0x00, 0x24, 0x03, 0x28,
        0x24, 0x04, 0x01, 0x18, 0x18, 0x18,
    ])
    exch_hdr = struct.pack('<BBHH', 0x01, 0x02, 42, 0x0001)
    plaintext = exch_hdr + read_tlv
    msg_hdr = struct.pack('<BHBI', 0x00, 7, 0x00, 101)
    nonce = struct.pack('<BIQ', 0x00, 101, init_node)
    ciphertext = fv.AESCCM(key, tag_length=16).encrypt(nonce, plaintext, msg_hdr)
    udp_payload = msg_hdr + ciphertext

    ev = fv.FlowEvent(
        event_id='udp_im_1', timestamp=50.0, layer='WIFI', sublayer='UDP',
        stage='NETWORK_CONFIG', src='fd00::1', dst='fd00::2',
        title='IPv6 UDP :5541->:5540', summary='udp',
        details={'src_port': 5541, 'dst_port': 5540, 'udp_payload_hex': udp_payload.hex()},
        encapsulation=['Ethernet', 'IPv6', 'UDP'],
        payload_hex=udp_payload.hex(),
    )
    self.assertTrue(fv.decrypt_matter_udp_event(ev, keyring))
    self.assertEqual(ev.layer, 'MATTER')
    self.assertEqual(
        ev.details['decoded_summary'], 'Read ep=0 BasicInformation.VendorName'
    )
    self.assertEqual(ev.details['decoded_payload']['message_type'], 'ReadRequest')
    self.assertEqual(ev.details['decrypted_payload_hex'], plaintext.hex())


class CompactUiContractTest(FlowVisualizerTestBase):
  """Verifies compact, offline, virtualized, error-first flow HTML output."""

  def _sample_events(self):
    req = fv.FlowEvent(
        event_id='m_req',
        timestamp=10.0,
        layer='MATTER',
        sublayer='IM',
        stage='CLUSTER_CONTROL',
        src='Controller',
        dst='Device',
        title='IM:InvokeRequest',
        summary='ArmFailSafe',
        details={
            'decrypted': True,
            'evidence': 'wire',
            'session_id': 5,
            'exchange_id': '9001i',
            'decoded_summary': 'Invoke ep=0 GeneralCommissioning.ArmFailSafe',
            'decoded_payload': {
                'message_type': 'InvokeRequest',
                'commands': [{'endpoint': 0, 'cluster': 'GeneralCommissioning'}],
                'tlv': {'0': False},
            },
            'dmg_payload': 'InvokeRequestMessage = { Command = 0x0 }',
        },
        payload_hex='aa' * 120,
    )
    resp = fv.FlowEvent(
        event_id='m_resp',
        timestamp=10.1,
        layer='MATTER',
        sublayer='IM',
        stage='CLUSTER_CONTROL',
        src='Device',
        dst='Controller',
        title='IM:InvokeResponse [FAILURE]',
        summary='status failure',
        details={
            'decrypted': True,
            'evidence': 'wire',
            'session_id': 5,
            'exchange_id': '9001r',
            'is_error': True,
            'matter_status': 'FAILURE',
            'decoded_summary': 'InvokeResponse FAILURE',
            'decoded_payload': {'message_type': 'InvokeResponse', 'status': 'FAILURE'},
        },
        payload_hex='bb' * 120,
    )
    noise = fv.FlowEvent(
        event_id='w_raw',
        timestamp=10.2,
        layer='WIFI',
        sublayer='Data',
        stage='NETWORK_CONFIG',
        src='AP',
        dst='Device',
        title='Wi-Fi Frame',
        summary='',
        details={},
        payload_hex='cc' * 200,
    )
    return [req, resp, noise]

  def test_compact_ui_removes_bloat_and_on2_loops(self):
    out = os.path.join(self.temp_dir, 'compact.html')
    fv.generate_flow_html(self._sample_events(), out, include_raw_hex=False)
    with open(out, encoding='utf-8') as f:
      page = f.read()

    # Removed Studio / fake MCP replay bloat.
    for removed in (
        'Play Stream',
        'Pause Stream',
        'Replay Flow',
        'speed-select',
        'playFlow(',
        'togglePlay(',
        'replayFlow(',
        'setPlaybackSpeed(',
        'Execute Replay via MCP',
        'btn-execute-replay-step',
        'inspector-mcp-code',
        'copyMcpReplayCall(',
        'executeReplayStep(',
        'ALL_EVENTS.indexOf',
    ):
      self.assertNotIn(removed, page)

    # New compact, virtualized, error-first UI hooks.
    for required in (
        'id="boot-loading"',
        'Loading events...',
        'id="filter-btn-ERRORS"',
        'Errors (1)',
        'id="error-summary-banner"',
        'id="btn-jump-first-error"',
        'Jump to first error',
        'const EXCHANGE_INDEX =',
        'ev._idx = i;',
        'data-seq-idx=',
        'updateSequenceSelectionInPlace',
        'renderVirtualRows',
        "e.key === 'ArrowDown'",
        'pass --include-raw-hex',
        'Invoke ep=0 GeneralCommissioning.ArmFailSafe',
        'InvokeRequestMessage = { Command = 0x0 }',
        '"matter_status":"FAILURE"',
    ):
      self.assertIn(required, page)

    # Every utility/custom class used (including error banner classes) is defined.
    defined = _defined_classes(_inline_style(page))
    missing = sorted(_used_classes(page) - defined - _HOOK_CLASSES)
    self.assertEqual(missing, [])

  def test_compact_html_smaller_without_raw_hex(self):
    events = self._sample_events()
    compact_path = os.path.join(self.temp_dir, 'compact_no_hex.html')
    full_path = os.path.join(self.temp_dir, 'compact_with_hex.html')
    fv.generate_flow_html(events, compact_path, include_raw_hex=False)
    fv.generate_flow_html(events, full_path, include_raw_hex=True)
    self.assertLess(
        os.path.getsize(compact_path),
        os.path.getsize(full_path),
    )

  def test_embedded_javascript_syntax(self):
    out = os.path.join(self.temp_dir, 'syntax.html')
    fv.generate_flow_html(self._sample_events(), out, include_raw_hex=False)
    with open(out, encoding='utf-8') as f:
      page = f.read()
    scripts = re.findall(r'<script>(.*?)</script>', page, re.S)
    self.assertEqual(len(scripts), 1)
    node_bin = shutil.which('node')
    if not node_bin:
      self.skipTest('node binary not available for embedded JS syntax check')
    js_path = os.path.join(self.temp_dir, 'embedded.js')
    with open(js_path, 'w', encoding='utf-8') as f:
      f.write(scripts[0])
    proc = subprocess.run(
        [node_bin, '--check', js_path],
        capture_output=True,
        text=True,
        check=False,
    )
    self.assertEqual(proc.returncode, 0, proc.stderr)

  def test_none_details_none_timestamp_and_empty_events_safe(self):
    ev_none = fv.FlowEvent(
        event_id='e_none',
        timestamp=None,
        layer='BT',
        sublayer='HCI',
        stage='INIT',
        src='Host',
        dst='Controller',
        title='Null details event',
        summary='',
        details=None,
    )
    self.assertEqual(fv.infer_lane_aliases([ev_none]), {})
    out_none = os.path.join(self.temp_dir, 'none_details.html')
    fv.generate_flow_html([ev_none], out_none)
    self.assertTrue(os.path.isfile(out_none))

    out_empty = os.path.join(self.temp_dir, 'empty.html')
    fv.generate_flow_html([], out_empty)
    with open(out_empty, encoding='utf-8') as f:
      empty_page = f.read()
    self.assertIn('0.00s', empty_page)

  def test_ui_navigation_filter_and_dark_mode_invariants(self):
    out = os.path.join(self.temp_dir, 'ui_invariants.html')
    fv.generate_flow_html(self._sample_events(), out, include_raw_hex=False)
    with open(out, encoding='utf-8') as f:
      page = f.read()

    for expected in (
        'function ensureVisibleAndSelect(idx, opts)',
        'function lowerBoundIndices(arr, target)',
        'function normalizeIdToken(raw)',
        '.err-filter-pill-active',
        '.decr-filter-pill-active',
        'background: var(--secondary, #e0f2fe);',
        'background: var(--card, #ffffff);',
        'Object.prototype.hasOwnProperty.call(LAYER_COLORS, layer)',
        "unsafe == null ? '' : String(unsafe)",
        'data-default-marker=',
        'const maxPeers = 20;',
        'Array.isArray(decoded)',
        'if (!updateSequenceSelectionInPlace(prevIdx, idx)) {\n        renderSequenceDiagram(true);',
    ):
      self.assertIn(expected, page)

    # Every utility/custom class used is defined in the inline stylesheet.
    defined = _defined_classes(_inline_style(page))
    missing = sorted(_used_classes(page) - defined - _HOOK_CLASSES)
    self.assertEqual(missing, [])

  def test_crlf_line_numbers_hci_disconnect_crash_and_trace_line(self):
    # 1. CRLF / CRCRLF line numbers match 1-based LF lines.
    log_path = os.path.join(self.temp_dir, 'CHIPEndDevice-1796839896-aa.log')
    with open(log_path, 'wb') as f:
      f.write(
          b'line1\r\r\n'
          b'line2\r\r\n'
          b'[1796839888.120] [193:198] [BLE] Write request received: conn=0x1\r\n'
      )
    evs = fv.dissect_log_file(log_path, base_dir=self.temp_dir)
    self.assertEqual(len(evs), 1)
    self.assertEqual(evs[0].details['line_number'], 3)

    # 2. HCI_Disconnect (0x0406) and Disconnection Complete (0x05).
    disc_cmd = struct.pack('>I', 0) + bytes([0x01]) + struct.pack('<HBB', 0x0406, 3, 0)[:-1] + struct.pack('<HB', 0x0040, 0x13)
    ev_cmd = fv.dissect_hci_phdr_packet(10.0, disc_cmd, 'bt_hci_hci0.pcap', 5)
    self.assertEqual(ev_cmd.title, 'HCI Disconnect (reason=0x13)')
    self.assertEqual(ev_cmd.stage, 'GATT_CONNECT')
    self.assertEqual(ev_cmd.details['hci_handle'], 0x0040)
    self.assertEqual(ev_cmd.details['disconnect_reason'], '0x13')
    self.assertFalse(ev_cmd.details.get('is_error', False))

    disc_evt = struct.pack('>I', 1) + bytes([0x04, 0x05, 0x04]) + struct.pack('<BHB', 0x00, 0x0040, 0x16)
    ev_evt = fv.dissect_hci_phdr_packet(10.1, disc_evt, 'bt_hci_hci0.pcap', 6)
    self.assertEqual(ev_evt.title, 'HCI Disconnection Complete (reason=0x16)')
    self.assertEqual(ev_evt.details['hci_status'], '0x00')
    self.assertEqual(ev_evt.details['hci_handle'], 0x0040)
    self.assertEqual(ev_evt.details['disconnect_reason'], '0x16')
    self.assertFalse(ev_evt.details.get('is_error', False))

    # 3. Android Fatal signal + delayed F DEBUG tombstone backtrace attachment,
    #    plus CHIP Error (skipping 0x00000000 and benign KVS misses).
    lc_path = os.path.join(
        self.temp_dir, 'android_emulator-1796839896-bb-logcat.log'
    )
    with open(lc_path, 'w', encoding='utf-8', newline='\n') as f:
      f.write(
          '12-09 18:11:27.000  5454  5481 E CTL     : CHIP Error 0x00000000: NO_ERROR\n'
          '12-09 18:11:27.010  5454  5481 E DMG     : KeyValueStoreManagerImpl.cpp:53: CHIP Error 0x000000A0: Value not found in the persisted storage\n'
          '12-09 18:11:27.050  5454  5481 E DMG     : KeyValueStoreManagerImpl.cpp:80: CHIP Error 0x000000AC: Internal error\n'
          '12-09 18:11:27.100  5454  5481 E CTL     : Commissioning failed: CHIP Error 0x00000032: Timeout\n'
          '12-09 18:11:27.625  5454  5481 F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0 in tid 5481 (AsyncTask #1), pid 5454 (e.chip.chiptool)\n'
          '12-09 18:11:28.000  1000  1000 I Other   : unrelated line\n'
          '12-09 18:11:29.115  6455  6455 F DEBUG   : *** *** *** *** *** *** *** ***\n'
          '12-09 18:11:29.115  6455  6455 F DEBUG   : pid: 5454, tid: 5481, name: AsyncTask #1  >>> com.google.chip.chiptool <<<\n'
          '12-09 18:11:29.115  6455  6455 F DEBUG   : Cause: null pointer dereference\n'
          '12-09 18:11:29.115  6455  6455 F DEBUG   :       #00 pc 000000000081b7ba  base.apk (Foo::Bar()+10)\n'
      )
    lc_evs = fv.dissect_log_file(lc_path, base_dir=self.temp_dir)
    err_evs = [e for e in lc_evs if e.details.get('error_severity') == 'error']
    fatal_evs = [e for e in lc_evs if e.details.get('error_severity') == 'fatal']
    self.assertEqual(len(err_evs), 2)
    self.assertEqual(
        [e.details['error_code'] for e in err_evs],
        ['0x000000AC', '0x00000032'],
    )
    self.assertEqual(len(fatal_evs), 1)
    self.assertEqual(fatal_evs[0].details['error_code'], 'SIGSEGV')
    self.assertEqual(fatal_evs[0].details['process'], 'com.google.chip.chiptool')
    self.assertEqual(fatal_evs[0].details['crash_cause'], 'null pointer dereference')
    self.assertEqual(len(fatal_evs[0].details['backtrace']), 1)

    # 6. Parity between collapse_noise=True and collapse_noise=False + _collapse_noise_events.
    adv_evs = [
        fv.FlowEvent(
            event_id=f'adv_{i}',
            timestamp=10.0 + i * 0.1,
            layer='BT',
            sublayer='BLE',
            stage='ADV_DISCOVERY',
            src='Device',
            dst='Broadcast',
            title='LE Advertising Report',
            summary='ADV_IND',
            details={'pdu_type': 'ADV_IND', 'adv_addr': 'AA:BB:CC:DD:EE:FF'},
        )
        for i in range(4)
    ]
    direct = fv.merge_and_sort_flow_events(adv_evs, [], collapse_noise=True)
    deferred = fv._collapse_noise_events(
        fv.merge_and_sort_flow_events(adv_evs, [], collapse_noise=False)
    )
    self.assertEqual(
        [e.to_dict(compact=True) for e in direct],
        [e.to_dict(compact=True) for e in deferred],
    )

    # 4. 1-based trace_line on SDK JSONL trace events.
    trace_path = os.path.join(self.temp_dir, 'chip_trace.jsonl')
    with open(trace_path, 'w', encoding='utf-8', newline='\n') as f:
      f.write('\n')
      f.write(
          json.dumps({
              'event': 'MessageSend',
              'timestamp': 1700000001.0,
              'packetHeader': {'msgCounter': 10, 'sessionId': 1},
              'payloadHeader': {'exchangeId': 2, 'protocolId': 1, 'messageType': 2},
          })
          + '\n'
      )
    t_evs = fv.dissect_json_trace_directory(self.temp_dir)
    self.assertEqual(len(t_evs), 1)
    self.assertEqual(t_evs[0].details['trace_line'], 2)

    # 5. load_flow_plugin still returns 2-tuple; load_flow_plugin_phases reads FLOW_PHASES.
    plug_path = os.path.join(self.temp_dir, 'phases_plugin.py')
    with open(plug_path, 'w', encoding='utf-8') as f:
      f.write(
          'FLOW_DISSECTORS = {}\n'
          'FLOW_LAYERS = {"MATTER": {"label": "Matter", "color": "blue", "order": 10}}\n'
          'FLOW_PHASES = [{"id": "p1", "label": "Phase 1", "stages": ("S1",)}]\n'
      )
    dissectors, layers = fv.load_flow_plugin(plug_path)
    self.assertEqual(dissectors, {})
    self.assertIn('MATTER', layers)
    phases = fv.load_flow_plugin_phases(plug_path)
    self.assertEqual(len(phases), 1)
    self.assertEqual(phases[0]['id'], 'p1')

  def test_dl_btp_log_capture_and_tombstone_basename_shortening(self):
    lc_path = os.path.join(
        self.temp_dir, 'android_emulator-1796839896-cc-logcat.log'
    )
    long_apk = (
        '/data/app/~~vuJCQDYrdYAazbrmMGRvCg==/'
        'com.google.chip.chiptool-gU-XdVHTFuOFYqy3MSXKWA==/base.apk'
    )
    with open(lc_path, 'w', encoding='utf-8', newline='\n') as f:
      f.write(
          '12-09 18:11:27.480  5454  5454 I DL      : Received SubscribeCharacteristic\n'
          '12-09 18:11:27.483  5454  5454 I DL      : Received SendWriteRequest\n'
          '12-09 18:11:27.625  5454  5481 F libc    : Fatal signal 11 (SIGSEGV), code 1 (SEGV_MAPERR), fault addr 0x0 in tid 5481 (binder:5454_2), pid 5454 (e.chip.chiptool)\n'
          '12-09 18:11:29.115  6455  6455 F DEBUG   : *** *** *** *** *** *** *** ***\n'
          '12-09 18:11:29.115  6455  6455 F DEBUG   : pid: 5454, tid: 5481, name: binder:5454_2  >>> com.google.chip.chiptool <<<\n'
          '12-09 18:11:29.116  1000  1000 I Interleaved: non-DEBUG line mid-tombstone\n'
          f'12-09 18:11:29.117  6455  6455 F DEBUG   :       #00 pc 000000000081b7ba  {long_apk} (offset 0x179c000) (chip::Ble::BLEEndPoint::HandleHandshakeConfirmationReceived(chip::System::PacketBufferHandle&&)+120)\n'
      )
    evs = fv.dissect_log_file(lc_path, base_dir=self.temp_dir)
    dl_evs = [e for e in evs if e.details.get('chip_tag') == 'DL']
    self.assertEqual(len(dl_evs), 2)
    self.assertEqual(
        [(e.layer, e.sublayer, e.stage, e.title) for e in dl_evs],
        [
            ('BT', 'GATT', 'GATT_CONNECT', 'DL: Received SubscribeCharacteristic'),
            ('BT', 'GATT', 'GATT_CONNECT', 'DL: Received SendWriteRequest'),
        ],
    )
    fatal_evs = [e for e in evs if e.details.get('error_severity') == 'fatal']
    self.assertEqual(len(fatal_evs), 1)
    bt = fatal_evs[0].details['backtrace']
    self.assertEqual(len(bt), 1)
    self.assertTrue(bt[0].startswith('#00 base.apk (offset 0x179c000)'))
    self.assertIn('BLEEndPoint::HandleHandshakeConfirmationReceived', bt[0])
    self.assertNotIn('/data/app/', bt[0])

    # JSON-array traces strip caller-supplied _cirque_trace_line and omit trace_line.
    arr_trace = os.path.join(self.temp_dir, 'arr_trace.json')
    with open(arr_trace, 'w', encoding='utf-8') as f:
      json.dump([{
          'event': 'MessageSend', 'timestamp': 1700000001.0, '_cirque_trace_line': 999,
          'packetHeader': {'msgCounter': 1, 'sessionId': 1},
          'payloadHeader': {'exchangeId': 1, 'protocolId': 1, 'messageType': 2},
      }], f)
    arr_evs = fv.dissect_json_trace_directory(self.temp_dir)
    self.assertEqual(len(arr_evs), 1)
    self.assertNotIn('trace_line', arr_evs[0].details)


if __name__ == '__main__':
  unittest.main()
