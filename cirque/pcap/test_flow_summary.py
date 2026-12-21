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
"""Unit tests for cirque.pcap.flow_summary and CLI summary integration."""

import json
import os
import shutil
import tempfile
import unittest

from cirque.pcap import flow_summary as fs
from cirque.pcap import flow_visualizer as fv


def _make_event(
    event_id,
    ts,
    layer='BT',
    sublayer='GATT',
    stage='GATT_CONNECT',
    src='Controller',
    dst='Device',
    title='Test Event',
    summary='Test summary',
    details=None,
):
  return fv.FlowEvent(
      event_id=event_id,
      timestamp=ts,
      layer=layer,
      sublayer=sublayer,
      stage=stage,
      src=src,
      dst=dst,
      title=title,
      summary=summary,
      details=dict(details or {}),
  )


class TestFlowSummary(unittest.TestCase):

  def setUp(self):
    self.temp_dir = tempfile.mkdtemp(prefix='cirque_flow_summary_test_')

  def tearDown(self):
    shutil.rmtree(self.temp_dir, ignore_errors=True)

  def test_clock_skew_estimation_and_non_mutation(self):
    e_log1 = _make_event(
        'log_1',
        1000.0,
        details={
            'log_file': 'android_emulator-1000-aa-logcat.log',
            'line_number': 10,
            'joined_events': ['pcap_1'],
        },
    )
    e_pcap1 = _make_event(
        'pcap_1',
        1000.52,
        details={
            'pcap_file': 'bt_hci_hci0.pcap',
            'packet_index': 0,
            'joined_events': ['log_1'],
        },
    )
    e_log2 = _make_event(
        'log_2',
        1001.0,
        details={
            'log_file': 'android_emulator-1000-aa-logcat.log',
            'line_number': 20,
            'joined_events': ['pcap_2'],
        },
    )
    e_pcap2 = _make_event(
        'pcap_2',
        1001.56,
        details={
            'pcap_file': 'bt_hci_hci0.pcap',
            'packet_index': 1,
            'joined_events': ['log_2'],
        },
    )
    e_unaligned = _make_event(
        'log_unaligned',
        1002.0,
        details={
            'log_file': 'android_emulator-1000-bb-logcat.log',
            'line_number': 5,
        },
    )

    data = fs.build_flow_summary_data(
        [e_log1, e_pcap1, e_log2, e_pcap2, e_unaligned]
    )
    self.assertAlmostEqual(
        data['meta']['clock_offsets_sec']['android_emulator-1000-aa-logcat.log'],
        0.54,
        places=3,
    )
    self.assertEqual(
        data['meta']['unaligned_log_files'],
        ['android_emulator-1000-bb-logcat.log'],
    )
    # Raw FlowEvent.timestamp must never be mutated in place.
    self.assertEqual(e_log1.timestamp, 1000.0)
    self.assertEqual(e_log2.timestamp, 1001.0)

  def test_pluggable_flow_phases_optional_na_and_after_phase(self):
    phases = [
        {
            'id': 'ble_discovery',
            'label': 'BLE Discovery',
            'optional': True,
            'stages': ('ADV_DISCOVERY',),
        },
        {
            'id': 'pase',
            'label': 'PASE',
            'optional': False,
            'stages': ('PASE_HANDSHAKE',),
        },
        {
            'id': 'operational',
            'label': 'Operational',
            'optional': False,
            'after_phase': 'pase',
            'stages': ('CLUSTER_CONTROL',),
            'match': lambda ev, ctx: ev.layer == 'MATTER',
            'is_complete': lambda evs: len(evs) >= 2,
        },
        {'id': 'teardown', 'label': 'Teardown', 'after_phase': 'operational', 'stages': ('TEARDOWN',)},
    ]
    events = [
        _make_event(
            'e1',
            100.0,
            layer='MATTER',
            sublayer='SecureChannel',
            stage='PASE_HANDSHAKE',
            details={'pcap_file': 'wifi_medium.pcap', 'packet_index': 0},
        ),
        _make_event(
            'e2',
            101.0,
            layer='MATTER',
            sublayer='IM',
            stage='CLUSTER_CONTROL',
            details={'pcap_file': 'wifi_medium.pcap', 'packet_index': 4},
        ),
        _make_event('e3', 102.0, layer='GENERAL', sublayer='PROCESS', stage='TEARDOWN'),
    ]
    data = fs.build_flow_summary_data(events, phases=phases, test_exit_code=1)
    by_id = {p['id']: p for p in data['phases']}
    # Optional ble_discovery skipped while later phases ran -> n/a.
    self.assertEqual(by_id['ble_discovery']['status'], 'n/a')
    self.assertEqual(by_id['pase']['status'], 'ok')
    # Only 1 operational event when is_complete requires >=2, and teardown is last_reached -> stalled via is_complete.
    self.assertEqual((by_id['operational']['event_count'], by_id['operational']['status']), (1, 'stalled'))
    self.assertEqual(
        by_id['pase']['first_pointer'], 'wifi_medium.pcap#frame=1'
    )

  def test_first_failure_ranking_pass_vs_fail_and_probe_demotion(self):
    probe_ev = _make_event(
        'probe_1',
        10.0,
        layer='MATTER',
        sublayer='IM',
        stage='PASE_HANDSHAKE',
        title='IM:ReportData (RX)',
        summary='ReportData UNSUPPORTED_CLUSTER 0xc3',
        details={
            'is_error': True,
            'matter_status': 'UNSUPPORTED_CLUSTER',
            'log_file': 'CHIPEndDevice-10-aa.log',
            'line_number': 42,
        },
    )
    later_ok = _make_event(
        'ok_1',
        12.0,
        layer='MATTER',
        sublayer='IM',
        stage='CLUSTER_CONTROL',
        title='OnOff:Toggle',
        details={'log_file': 'CHIPEndDevice-10-aa.log', 'line_number': 80},
    )
    fatal_ev = _make_event(
        'fatal_1',
        11.0,
        layer='GENERAL',
        sublayer='CRASH',
        stage='CRASH',
        title='Fatal Signal SIGSEGV (app)',
        summary='Fatal signal 11 (SIGSEGV)',
        details={
            'is_error': True,
            'error_severity': 'fatal',
            'error_code': 'SIGSEGV',
            'log_file': 'android_emulator-10-bb-logcat.log',
            'line_number': 500,
        },
    )
    # Passing run: first_failure is None; errors listed under non_fatal_statuses.
    pass_data = fs.build_flow_summary_data(
        [probe_ev, later_ok], test_exit_code=0
    )
    self.assertIsNone(pass_data['first_failure'])
    self.assertEqual(len(pass_data['non_fatal_statuses']), 1)

    # Failing run: fatal crash beats protocol error, probe demoted.
    fail_data = fs.build_flow_summary_data(
        [probe_ev, fatal_ev, later_ok], test_exit_code=1
    )
    self.assertIsNotNone(fail_data['first_failure'])
    self.assertEqual(fail_data['first_failure']['severity'], 'fatal')
    self.assertEqual(fail_data['first_failure']['error_code'], 'SIGSEGV')
    self.assertEqual(len(fail_data['non_fatal_statuses']), 1)

  def test_unaligned_clock_crash_phase_attribution(self):
    # Host BTP starts at 100.500s; unaligned guest logcat SIGSEGV is at 100.006s
    # (0.494s guest lag). Should attribute to gatt_connect with clock_aligned=False.
    adv_ev = _make_event(
        'adv_1',
        50.0,
        layer='BT',
        sublayer='HCI',
        stage='ADV_DISCOVERY',
        details={'pcap_file': 'bt_hci_hci0.pcap', 'packet_index': 0},
    )
    gatt_ev = _make_event(
        'gatt_1',
        100.500,
        layer='BT',
        sublayer='ATT',
        stage='GATT_CONNECT',
        details={'pcap_file': 'bt_hci_hci0.pcap', 'packet_index': 10},
    )
    crash_ev = _make_event(
        'crash_1',
        100.006,
        layer='GENERAL',
        sublayer='CRASH',
        stage='CRASH',
        details={
            'log_file': 'android_emulator-100-cc-logcat.log',
            'line_number': 5984,
            'is_error': True,
            'error_severity': 'fatal',
            'error_code': 'SIGSEGV',
        },
    )
    data = fs.build_flow_summary_data(
        [adv_ev, gatt_ev, crash_ev], test_exit_code=1
    )
    ff = data['first_failure']
    self.assertIsNotNone(ff)
    self.assertFalse(ff['clock_aligned'])
    self.assertEqual(ff['phase'], 'gatt_connect')

  def test_test_log_fallback_and_ignores_flow_visualizer_lines(self):
    test_log = os.path.join(self.temp_dir, 'runner.log')
    with open(test_log, 'w', encoding='utf-8', newline='\n') as f:
      f.write('INFO starting test\n')
      f.write('Dissected 5 cross-layer events. Output: out.html\n')
      f.write('ERROR Commissioning timed out after 60s\n')
    ev = _make_event(
        'e1',
        10.0,
        stage='GATT_CONNECT',
        details={'pcap_file': 'bt_hci_hci0.pcap', 'packet_index': 0},
    )
    data = fs.build_flow_summary_data(
        [ev], test_exit_code=1, test_log_path=test_log
    )
    self.assertIsNotNone(data['first_failure'])
    self.assertEqual(data['first_failure']['severity'], 'test_runner')
    self.assertEqual(data['first_failure']['error_code'], 'TIMEOUT')
    self.assertEqual(data['first_failure']['pointer'], 'runner.log:3')
    self.assertEqual(data['phases'][0]['status'], 'stalled')

  def test_pointers_1_based_and_joined_and_duplicates(self):
    e_log = _make_event(
        'e_log',
        10.0,
        details={
            'log_file': 'CHIPEndDevice-10-aa.log',
            'line_number': 534,
            'joined_events': ['e_pcap'],
        },
    )
    e_pcap = _make_event(
        'e_pcap',
        10.0,
        details={
            'pcap_file': 'bt_hci_hci0.pcap',
            'packet_index': 0,
            'joined_events': ['e_log'],
        },
    )
    e_trace = _make_event(
        'e_trace',
        11.0,
        details={'trace_file': 'sdk_trace.jsonl', 'trace_line': 7},
    )
    e_dup = _make_event(
        'e_dup',
        12.0,
        details={'duplicates': ['wifi_medium.pcap#4']},
    )
    by_id = {e.event_id: e for e in (e_log, e_pcap, e_trace, e_dup)}
    self.assertEqual(
        fs.format_event_pointer(e_log, by_id),
        'CHIPEndDevice-10-aa.log:534, bt_hci_hci0.pcap#frame=1',
    )
    self.assertEqual(
        fs.format_event_pointer(e_trace, by_id),
        'sdk_trace.jsonl:7',
    )
    self.assertEqual(
        fs.format_event_pointer(e_dup, by_id),
        'wifi_medium.pcap#frame=5',
    )

    # Cap joined pointers to at most 3 distinct-file pointers:
    # primary, first pcap_file, first other-side log_file.
    p_hci0 = _make_event('p_hci0', 10.0, details={'pcap_file': 'bt_hci_hci0.pcap', 'packet_index': 2})
    p_hci1 = _make_event('p_hci1', 10.0, details={'pcap_file': 'bt_hci_hci1.pcap', 'packet_index': 3})
    p_med = _make_event('p_med', 10.0, details={'pcap_file': 'bt_medium.pcap', 'packet_index': 4})
    p_ctrl = _make_event('p_ctrl', 10.0, details={'log_file': 'android_emulator-10-logcat.log', 'line_number': 99})
    p_tbr = _make_event('p_tbr', 10.0, details={'log_file': 'ThreadBorderRouter-10.log', 'line_number': 12})
    p_primary = _make_event(
        'p_primary',
        10.0,
        details={
            'log_file': 'CHIPEndDevice-10-aa.log',
            'line_number': 50,
            'joined_events': ['p_hci0', 'p_hci1', 'p_med', 'p_ctrl', 'p_tbr'],
        },
    )
    by_id_cap = {e.event_id: e for e in (p_primary, p_hci0, p_hci1, p_med, p_ctrl, p_tbr)}
    self.assertEqual(
        fs.format_event_pointer(p_primary, by_id_cap),
        'CHIPEndDevice-10-aa.log:50, bt_hci_hci0.pcap#frame=3, android_emulator-10-logcat.log:99',
    )

  def test_anchored_excerpts_role_collision_and_strict_byte_cap(self):
    # Create two controller logcats (role collision) plus ignored diag/emulator logs.
    ctrl1 = os.path.join(self.temp_dir, 'android_emulator-1000-aa-logcat.log')
    ctrl2 = os.path.join(self.temp_dir, 'android_emulator-1000-bb-logcat.log')
    full_dup = os.path.join(
        self.temp_dir, 'android_emulator-1000-aa-logcat-full.log'
    )
    emu_log = os.path.join(
        self.temp_dir, 'android_emulator-1000-aa-emulator.log'
    )
    with open(ctrl1, 'w', encoding='utf-8', newline='\n') as f:
      for i in range(1, 50):
        f.write(f'12-09 18:10:{i:02d}.000  100  100 I TAG : line {i} \x1b[31mred\x1b[0m\r\n')
    with open(ctrl2, 'w', encoding='utf-8', newline='\n') as f:
      for i in range(1, 40):
        f.write(f'12-09 18:10:{i:02d}.000  200  200 I TAG : peer line {i} café\r\n')
    with open(full_dup, 'w', encoding='utf-8') as f:
      f.write('should be skipped\n')
    with open(emu_log, 'w', encoding='utf-8') as f:
      f.write('should be skipped\n')

    events = [
        _make_event(
            f'ev_{i}',
            1000.0 + i,
            title=f'Milestone {i} café',
            details={
                'log_file': 'android_emulator-1000-aa-logcat.log',
                'line_number': i + 1,
            },
        )
        for i in range(35)
    ]

    md_path = os.path.join(self.temp_dir, 'summary.md')
    jsonl_path = os.path.join(self.temp_dir, 'summary.jsonl')

    # Passing run: omits log_excerpts while keeping phases, milestones, and non-fatal statuses.
    res_pass = fs.write_flow_summary(
        events,
        pcap_dir=self.temp_dir,
        md_path=md_path,
        jsonl_path=jsonl_path,
        test_exit_code=0,
        max_bytes=16384,
    )
    self.assertEqual(res_pass['data']['log_excerpts'], [])
    self.assertFalse(res_pass['md_truncated'])
    self.assertFalse(res_pass['jsonl_truncated'])
    self.assertGreater(len(res_pass['data']['milestones']), 0)

    # Failing run: both controller logs emitted with exact 1-based lines, ANSI stripped.
    res = fs.write_flow_summary(
        events,
        pcap_dir=self.temp_dir,
        md_path=md_path,
        jsonl_path=jsonl_path,
        test_exit_code=1,
        max_bytes=16384,
    )
    self.assertLessEqual(res['md_bytes'], 16384)
    self.assertLessEqual(res['jsonl_bytes'], 16384)
    roles = [ex['role'] for ex in res['data']['log_excerpts']]
    self.assertEqual(roles, ['controller', 'controller_2'])
    with open(md_path, encoding='utf-8') as f:
      md_text = f.read()
    self.assertNotIn('\x1b[', md_text)
    self.assertNotIn('emulator.log', md_text)
    self.assertNotIn('logcat-full.log', md_text)

    # Tight byte caps on failing run: verify deterministic UTF-8 <= max_bytes and valid JSONL.
    for cap in (512, 1500, 4096):
      md_cap = os.path.join(self.temp_dir, f's_{cap}.md')
      jsonl_cap = os.path.join(self.temp_dir, f's_{cap}.jsonl')
      r = fs.write_flow_summary(
          events,
          pcap_dir=self.temp_dir,
          md_path=md_cap,
          jsonl_path=jsonl_cap,
          test_exit_code=1,
          max_bytes=cap,
      )
      with open(md_cap, 'rb') as f:
        raw_md = f.read()
      with open(jsonl_cap, 'rb') as f:
        raw_jsonl = f.read()
      self.assertLessEqual(len(raw_md), cap)
      self.assertLessEqual(len(raw_jsonl), cap)
      raw_md.decode('utf-8')
      decoded_jsonl = raw_jsonl.decode('utf-8')
      parsed_records = [
          json.loads(line) for line in decoded_jsonl.splitlines() if line.strip()
      ]
      self.assertTrue(parsed_records)
      self.assertEqual(parsed_records[0]['type'], 'meta')
      if r['jsonl_truncated']:
        self.assertTrue(parsed_records[0]['truncated'])
        event_recs = [rec for rec in parsed_records if rec.get('type') == 'event']
        if len(parsed_records) > 1:
          self.assertLessEqual(
              len(event_recs), parsed_records[0]['milestone_count']
          )

  def test_chronological_milestone_trimming_and_unicode_line_separator(self):
    # Place a fatal milestone late in the timeline; trimming must keep it AND
    # restore chronological order (not hoist it to index 0).
    milestones = [
        {
            'type': 'event',
            'event_id': f'e_{i}',
            'timestamp': 100.0 + i,
            'layer': 'BT',
            'sublayer': 'GATT',
            'stage': 'GATT_CONNECT',
            'src': 'Controller',
            'dst': 'Device',
            'title': 'Repeated Event',
            'pointer': f'bt_hci.pcap#frame={i + 1}',
        }
        for i in range(18)
    ]
    milestones[14]['is_error'] = True
    milestones[14]['error_severity'] = 'fatal'
    milestones[14]['title'] = 'Late Fatal Crash'
    data = {
        'meta': {
            'type': 'meta',
            'pcap_dir': 'logs',
            'total_events': 18,
            'milestone_count': 18,
            'test_exit_code': 1,
            'status': 'failed',
            'start_ts': 100.0,
            'end_ts': 117.0,
            'duration_s': 17.0,
            'clock_offsets_sec': {},
            'unaligned_log_files': [],
            'truncated': False,
        },
        'phases': [],
        'first_failure': None,
        'non_fatal_statuses': [
            {
                'severity': 'non_fatal',
                'phase': 'gatt',
                'error_code': 'UNSUPPORTED_CLUSTER',
                'title': 'IM:ReportData',
                'pointer': 'dev.log:10',
            }
        ],
        'test_runner_error': {
            'file': 'runner.log',
            'line_number': 99,
            'pointer': 'runner.log:99',
            'summary': 'ERROR timeout',
            'is_timeout': True,
            'lines': ['99: ERROR timeout'],
        },
        'milestones': milestones,
        'log_excerpts': [],
    }
    # Budget triggers Stage 2 milestone slicing to <=10 while keeping JSONL valid.
    jsonl_text, trunc = fs.render_flow_summary_jsonl(data, max_bytes=2200)
    self.assertTrue(trunc)
    self.assertLessEqual(len(jsonl_text.encode('utf-8')), 2200)
    recs = [json.loads(line) for line in jsonl_text.split('\n') if line]
    meta = recs[0]
    ev_recs = [r for r in recs if r['type'] == 'event']
    self.assertEqual(meta['milestone_count'], len(ev_recs))
    self.assertIn('non_fatal_statuses', meta)
    self.assertEqual(meta['test_runner_error']['pointer'], 'runner.log:99')
    timestamps = [r['timestamp'] for r in ev_recs]
    self.assertEqual(timestamps, sorted(timestamps))
    self.assertTrue(any(r['title'] == 'Late Fatal Crash' for r in ev_recs))
    # Fatal event at ts=114.0 must remain after earlier timestamps, not at index 0.
    self.assertGreater(ev_recs[-1]['timestamp'], ev_recs[0]['timestamp'])

    # Stage 4 Markdown truncation with U+2028 must split only on '\n', not U+2028.
    data_u = dict(data, milestones=[], non_fatal_statuses=[], test_runner_error=None)
    data_u['first_failure'] = {
        'type': 'failure',
        'severity': 'fatal',
        'phase': 'gatt',
        'timestamp': 114.0,
        'clock_aligned': True,
        'error_code': 'SIGSEGV',
        'title': 'Crash',
        'summary': 'partA\u2028partB ' + ('x' * 80),
        'pointer': 'ctrl.log:5',
    }
    full_u = fs._render_markdown_body(data_u, truncated=True).encode('utf-8')
    cap_u = full_u.index(b'partA') + len(b'partA') + 1
    md_text, md_trunc = fs.render_flow_summary_markdown(data_u, max_bytes=cap_u)
    self.assertTrue(md_trunc)
    self.assertLessEqual(len(md_text.encode('utf-8')), cap_u)
    self.assertNotIn('partA', md_text)

  def test_tombstone_excerpt_skips_duplicate_lines_when_backtrace_present(self):
    lc_path = os.path.join(self.temp_dir, 'android_emulator-1000-cc-logcat.log')
    with open(lc_path, 'w', encoding='utf-8', newline='\n') as f:
      for i in range(1, 60):
        f.write(f'12-09 18:11:27.{i:03d}  100  100 I TAG : line {i}\n')
    crash_with_bt = _make_event(
        'crash_bt',
        1000.0,
        layer='GENERAL',
        sublayer='CRASH',
        stage='CRASH',
        details={
            'log_file': 'android_emulator-1000-cc-logcat.log',
            'line_number': 15,
            'is_error': True,
            'error_severity': 'fatal',
            'error_code': 'SIGSEGV',
            'tombstone_line': 45,
            'backtrace': ['#00 base.apk (Foo::Bar()+10)'],
        },
    )
    data = fs.build_flow_summary_data(
        [crash_with_bt], pcap_dir=self.temp_dir, test_exit_code=1
    )
    self.assertEqual(len(data['log_excerpts']), 1)
    excerpt_lines = [ln['line'] for ln in data['log_excerpts'][0]['lines']]
    # Tombstone lines 45+ are NOT duplicated when backtrace is already present.
    self.assertNotIn(45, excerpt_lines)
    self.assertLessEqual(max(excerpt_lines), 25)

  def test_cli_summary_only_and_single_plugin_load(self):
    log_path = os.path.join(self.temp_dir, 'CHIPEndDevice-1700000000-aa.log')
    with open(log_path, 'w', encoding='utf-8', newline='\n') as f:
      f.write(
          '[1700000001.000] [1:1] [BLE] Write request received: conn=0x1\r\n'
      )

    marker = os.path.join(self.temp_dir, 'plugin_load_count.txt')
    plugin_path = os.path.join(self.temp_dir, 'my_plugin.py')
    with open(plugin_path, 'w', encoding='utf-8') as f:
      f.write(
          'with open(%r, "a", encoding="utf-8") as _f:\n'
          '  _f.write("1\\n")\n'
          'FLOW_DISSECTORS = {}\n'
          'FLOW_LAYERS = {}\n'
          'FLOW_PHASES = [\n'
          '  {"id": "gatt", "label": "GATT", "stages": ("GATT_CONNECT",)}\n'
          ']\n' % marker
      )

    md_path = os.path.join(self.temp_dir, 'out.md')
    jsonl_path = os.path.join(self.temp_dir, 'out.jsonl')
    fv.main([
        '--pcap-dir',
        self.temp_dir,
        '--summary-md',
        md_path,
        '--summary-jsonl',
        jsonl_path,
        '--plugin',
        plugin_path,
        '--test-exit-code',
        '0',
        '--summary-max-bytes',
        '8192',
    ])
    self.assertTrue(os.path.isfile(md_path))
    self.assertTrue(os.path.isfile(jsonl_path))
    with open(marker, encoding='utf-8') as f:
      self.assertEqual(len(f.read().splitlines()), 1)

    # Reject missing all output flags and non-positive --summary-max-bytes.
    with self.assertRaises(SystemExit):
      fv.main(['--pcap-dir', self.temp_dir])
    with self.assertRaises(SystemExit):
      fv.main([
          '--pcap-dir',
          self.temp_dir,
          '--summary-md',
          md_path,
          '--summary-max-bytes',
          '0',
      ])

  def test_test_log_regex_skips_info_timeout_and_matches_timed_out(self):
    # INFO line with 'exec: timeout 15' and lowercase 'error' must NOT match.
    log_clean = os.path.join(self.temp_dir, 'info_only.log')
    with open(log_clean, 'w', encoding='utf-8', newline='\n') as f:
      f.write('[2026-12-09 18:10:00] INFO exec: timeout 15 adb logcat -d\n')
      f.write('[2026-12-09 18:10:01] DEBUG minor error recovered\n')
      f.write('[2026-12-09 18:10:02] INFO ERROR code=0 ignored in INFO\n')
    self.assertIsNone(fs._read_test_log_error(log_clean))

    # Case-insensitive word-bounded 'timed out' matches.
    log_to = os.path.join(self.temp_dir, 'timed_out.log')
    with open(log_to, 'w', encoding='utf-8', newline='\n') as f:
      f.write('[2026-12-09 18:10:00] INFO exec: timeout 15 adb logcat\n')
      f.write('Commissioning Timed Out waiting for CASE\n')
    err_to = fs._read_test_log_error(log_to)
    self.assertIsNotNone(err_to)
    self.assertEqual(err_to['line_number'], 2)
    self.assertTrue(err_to['is_timeout'])

    # INFO line containing AssertionError or Traceback still matches.
    log_assert = os.path.join(self.temp_dir, 'info_assert.log')
    with open(log_assert, 'w', encoding='utf-8', newline='\n') as f:
      f.write('[2026-12-09 18:10:00] INFO AssertionError: commissioning failed\n')
    err_assert = fs._read_test_log_error(log_assert)
    self.assertIsNotNone(err_assert)
    self.assertEqual(err_assert['line_number'], 1)

  def test_markdown_phases_utc_timestamps_and_pipe_escaping(self):
    phases = [
        {'id': 'ble', 'label': 'BLE | GATT', 'stages': ('GATT_CONNECT',)},
        {'id': 'empty', 'label': 'Empty Phase', 'optional': True, 'stages': ('PASE_HANDSHAKE',)},
    ]
    ev1 = _make_event(
        'e1',
        1765303679.876,
        stage='GATT_CONNECT',
        title='Cmd A | B',
        details={'log_file': 'dev|1.log', 'line_number': 10},
    )
    ev2 = _make_event(
        'e2',
        1765303680.123,
        stage='GATT_CONNECT',
        title='Cmd C',
        details={'log_file': 'dev|1.log', 'line_number': 20},
    )
    data = fs.build_flow_summary_data([ev1, ev2], phases=phases, test_exit_code=0)
    md, _ = fs.render_flow_summary_markdown(data)
    self.assertIn(
        '| Phase | Status | Start -> End (UTC) | Duration | Events | First -> Last |',
        md,
    )
    self.assertIn(
        '| BLE \\| GATT | ok | 18:07:59.876Z -> 18:08:00.123Z | 0.247s | 2 | `dev\\|1.log:10` -> `dev\\|1.log:20` |',
        md,
    )
    self.assertIn('| Empty Phase | not reached | - | - | 0 | - |', md)
    self.assertIn('Cmd A \\| B', md)
    self.assertIn('`dev\\|1.log:10`', md)

  def test_demoted_probe_phase_on_failure_and_failure_window_dedup(self):
    phases = [
        {'id': 'network_commissioning', 'label': 'Network', 'stages': ('NETWORK_CONFIG',)},
        {'id': 'operational', 'label': 'Operational', 'stages': ('CLUSTER_CONTROL',)},
    ]
    net_ev = _make_event(
        'net_1',
        100.0,
        layer='MATTER',
        sublayer='IM',
        stage='NETWORK_CONFIG',
        title='NetworkCommissioning:AddOrUpdateWiFiNetwork',
        details={'log_file': 'CHIPEndDevice-100-aa.log', 'line_number': 10},
    )
    # Probe error whose stage ('GENERAL') is NOT matched by any phase spec;
    # on a failing run it must still get attributed to 'network_commissioning'.
    probe_ev = _make_event(
        'probe_unmatched',
        100.5,
        layer='MATTER',
        sublayer='IM',
        stage='GENERAL',
        title='IM:ReportData (RX)',
        summary='ReportData UNSUPPORTED_ATTRIBUTE 0x86',
        details={
            'is_error': True,
            'matter_status': 'UNSUPPORTED_ATTRIBUTE',
            'log_file': 'CHIPEndDevice-100-aa.log',
            'line_number': 20,
        },
    )
    # Sibling PCAP duplicates right before the fatal failure in failure window.
    op_start = _make_event(
        'op_start',
        100.8,
        layer='MATTER',
        sublayer='IM',
        stage='CLUSTER_CONTROL',
        title='OnOff:Toggle',
        details={'log_file': 'CHIPEndDevice-100-aa.log', 'line_number': 30},
    )
    dup_a = _make_event(
        'dup_a',
        101.001,
        layer='BT',
        sublayer='ATT',
        stage='CLUSTER_CONTROL',
        title='ATT Write Request',
        details={'pcap_file': 'bt_hci_hci0.pcap', 'packet_index': 1},
    )
    dup_b = _make_event(
        'dup_b',
        101.004,
        layer='BT',
        sublayer='ATT',
        stage='CLUSTER_CONTROL',
        title='ATT Write Request',
        details={'pcap_file': 'bt_hci_hci1.pcap', 'packet_index': 1},
    )
    op_end = _make_event(
        'op_end',
        101.050,
        layer='BT',
        sublayer='ATT',
        stage='CLUSTER_CONTROL',
        title='ATT Write Response',
        details={'pcap_file': 'bt_hci_hci0.pcap', 'packet_index': 2},
    )
    fatal_ev = _make_event(
        'fatal_1',
        101.100,
        layer='GENERAL',
        sublayer='CRASH',
        stage='CRASH',
        title='Fatal Signal SIGSEGV',
        details={
            'is_error': True,
            'error_severity': 'fatal',
            'error_code': 'SIGSEGV',
            'log_file': 'android_emulator-100-bb-logcat.log',
            'line_number': 500,
        },
    )
    data = fs.build_flow_summary_data(
        [net_ev, probe_ev, op_start, dup_a, dup_b, op_end, fatal_ev],
        phases=phases,
        test_exit_code=1,
    )
    self.assertEqual(len(data['non_fatal_statuses']), 1)
    self.assertEqual(data['non_fatal_statuses'][0]['phase'], 'network_commissioning')
    att_milestones = [m for m in data['milestones'] if m['title'] == 'ATT Write Request']
    self.assertEqual(len(att_milestones), 1)

  def test_probe_error_matching_and_terminal_fallback(self):
    self.assertFalse(fs._is_probe_error(_make_event(
        'p1', 1.0, title='IM:ReportData',
        details={'is_error': True, 'error_code': '0xC301'},
    )))
    self.assertFalse(fs._is_probe_error(_make_event(
        'p_core', 1.0, title='DMG: Failed to send ReportData',
        details={'is_error': True, 'error_code': '0x000000C3'},
    )))
    self.assertFalse(fs._is_probe_error(_make_event(
        'p_attr_id', 1.0, title='IM:ReportData ep=0 0x0086',
        details={'is_error': True},
    )))
    self.assertTrue(fs._is_probe_error(_make_event(
        'p_im_err', 1.0, title='IM:ReportData',
        details={'is_error': True, 'error_code': '0x000005C3'},
    )))
    self.assertFalse(fs._is_probe_error(_make_event(
        'p2', 1.0, title='SC:Msg',
        details={
            'is_error': True, 'matter_protocol_id': 0,
            'matter_opcode': 0x05, 'matter_status': '0xc3',
        },
    )))
    probe_im = _make_event(
        'p3', 10.0, layer='MATTER', sublayer='IM', stage='PASE_HANDSHAKE',
        title='IM:Msg',
        details={
            'is_error': True, 'matter_protocol_id': 1,
            'matter_opcode': 0x05, 'matter_status': '0xc3',
        },
    )
    self.assertTrue(fs._is_probe_error(probe_im))
    tlog = os.path.join(self.temp_dir, 'r.log')
    with open(tlog, 'w', encoding='utf-8') as f:
      f.write('ERROR runner failed\n')
    with_runner = fs.build_flow_summary_data(
        [probe_im], test_exit_code=1, test_log_path=tlog
    )
    self.assertEqual(with_runner['first_failure']['severity'], 'test_runner')
    no_runner = fs.build_flow_summary_data([probe_im], test_exit_code=1)
    self.assertEqual(no_runner['first_failure']['error_code'], '0xc3')
    arr_ev = _make_event(
        'tr', 1.0, details={'trace_file': 'arr_trace.json', 'trace_index': 1}
    )
    self.assertEqual(
        fs.format_event_pointer(arr_ev, {}), 'arr_trace.json#record=2'
    )

  def test_anchor_line_falls_back_to_nearest_timestamp(self):
    dev_log = os.path.join(self.temp_dir, 'CHIPEndDevice-1700000000-aa.log')
    with open(dev_log, 'w', encoding='utf-8', newline='\n') as f:
      f.write(
          '[1700000000.000] [1:1] [BLE] a\n'
          '[1700000024.000] [1:1] [BLE] b\n'
          '[1700000050.000] [1:1] [BLE] c\n'
      )
    fname = os.path.basename(dev_log)
    ef = _make_event(
        'ef', 1700000050.0, details={'log_file': fname, 'line_number': 3}
    )
    self.assertEqual(
        fs._find_anchor_line_for_file(
            fname, dev_log, None, [ef], {'ef': 1700000050.0}, {}, 1700000024.2
        ),
        (2, 'nearest_timestamp'),
    )
    self.assertEqual(
        fs._find_anchor_line_for_file(
            fname, dev_log, None, [ef], {'ef': 1700000050.0}, {}, 1700000049.5
        ),
        (3, 'nearest_event'),
    )

  def test_excerpt_trim_sync_labels_newline_flattening_and_jsonl_order(self):
    data = {
        'meta': {
            'type': 'meta', 'pcap_dir': 'd', 'total_events': 2,
            'milestone_count': 1, 'test_exit_code': 1, 'status': 'failed',
            'start_ts': 100.0, 'end_ts': 110.0, 'duration_s': 10.0,
            'clock_offsets_sec': {'c\n::error::fn.log': 0.5},
            'unaligned_log_files': ['u\n::error::un.log'],
            'truncated': False,
        },
        'phases': [{
            'type': 'phase', 'id': 'p1', 'label': 'P1', 'optional': False,
            'status': 'failed', 'event_count': 1, 'first_ts': 100.0,
            'last_ts': 101.0, 'duration_s': 1.0,
            'first_pointer': 'a:1', 'last_pointer': 'a:1',
        }],
        'first_failure': {
            'type': 'failure', 'severity': 'fatal', 'phase': 'p1',
            'event_id': 'f1', 'timestamp': 105.5, 'raw_timestamp': 105.0,
            'clock_aligned': True, 'error_code': 'SIG\nSEGV',
            'title': 'T\n1', 'summary': 'bad\r\n::error::x',
            'crash_cause': 'null\nderef', 'pointer': 'c.log:10',
            'backtrace': [f'#0{i} f\n{i} ' + ('z' * 40) for i in range(6)],
        },
        'non_fatal_statuses': [],
        'test_runner_error': {
            'pointer': 'r.log:1', 'summary': 'l1\n::warning::x',
        },
        'milestones': [{
            'type': 'event', 'event_id': 'e0', 'timestamp': 100.0,
            'layer': 'BT', 'sublayer': 'ATT', 'stage': 'S',
            'src': 'A', 'dst': 'B', 'title': 'E\n0',
            'pointer': 'a:1', 'is_error': True,
        }],
        'log_excerpts': [{
            'type': 'log_excerpt', 'role': 'device',
            'file': 'd\n::error::ex.log', 'anchor_line': 10,
            'anchor_reason': 'nearest_event', 'start_line': 1, 'end_line': 20,
            'lines': [
                {'line': i, 'text': f'l{i}\n::error::ln ' + ('a' * 50)}
                for i in range(1, 21)
            ],
        }],
    }
    md, _ = fs.render_flow_summary_markdown(data, max_bytes=16384)
    for expected in (
        'Window (UTC adj)', 'Start -> End (UTC adj)',
        '| Raw UTC (+s adj) |', '(raw) /',
    ):
      self.assertIn(expected, md)
    self.assertNotIn('\n::error::', md)
    self.assertNotIn('\n::warning::', md)

    jl_full, _ = fs.render_flow_summary_jsonl(data, max_bytes=16384)
    recs_full = [json.loads(ln) for ln in jl_full.splitlines()]
    self.assertEqual(
        [recs_full[0]['type'], recs_full[1]['type']], ['meta', 'failure']
    )
    trimmed_cap = len(jl_full.encode('utf-8')) - 500
    jl_trim, _ = fs.render_flow_summary_jsonl(data, max_bytes=trimmed_cap)
    ex_recs = [
        r for r in (json.loads(ln) for ln in jl_trim.splitlines())
        if r['type'] == 'log_excerpt'
    ]
    self.assertEqual(
        (ex_recs[0]['start_line'], ex_recs[0]['end_line']),
        (ex_recs[0]['lines'][0]['line'], ex_recs[0]['lines'][-1]['line']),
    )

    d_bt = dict(data, milestones=[], log_excerpts=[], phases=[])
    no_bt = dict(d_bt, first_failure={**d_bt['first_failure'], 'backtrace': []})
    cap_bt = len(fs._render_jsonl_body(no_bt, True).encode('utf-8')) + 10
    jl_bt, _ = fs.render_flow_summary_jsonl(d_bt, max_bytes=cap_bt)
    recs_bt = [json.loads(ln) for ln in jl_bt.splitlines()]
    self.assertEqual([r['type'] for r in recs_bt], ['meta', 'failure'])
    self.assertEqual(recs_bt[1]['backtrace'], [])


if __name__ == '__main__':
  unittest.main()
