# Copyright (c) 2026 Project CHIP Authors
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
"""Tests.
"""

import base64
import gzip
import os
import shlex
import shutil
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from cirque.nodes.android_diagnostics import _is_adb_device_online
from cirque.nodes.android_diagnostics import _save_android_coverage_files
from cirque.nodes.android_diagnostics import _save_android_screen_recordings
from cirque.nodes.android_diagnostics import CMD_BLUETOOTH_MANAGER_DUMPSYS
from cirque.nodes.android_diagnostics import CMD_HOST_STATE
from cirque.nodes.android_diagnostics import CMD_LOGCAT_BOUNDED
from cirque.nodes.android_diagnostics import CMD_PTY_BRIDGE_LOG
from cirque.nodes.android_diagnostics import save_android_emulator_diagnostics


class FakeHttpResponse:
  """Fake requests response supporting status_code, content, and json()."""

  def __init__(self, status_code=200, content=b'', json_data=None):
    self.status_code = status_code
    self.content = content
    self._json_data = json_data if json_data is not None else {}

  def json(self):
    return self._json_data


class FakeStreamResponse:
  """Fake requests Response object supporting .content bytes."""

  def __init__(self, content: bytes):
    self.content = content


class FakeTestInstance:
  """Fake CHIPTestBase instance providing scripted responses."""

  def __init__(self, non_ap_devices=None, home_id='fake_home_id'):
    self.non_ap_devices = non_ap_devices or []
    self.home_id = home_id
    self.executed_cmds = []
    self.scripted_stream = {}
    self.scripted_json = {}
    self.scripted_return_codes = {}
    self.fail_stream_cmds = set()
    self.fail_all_cmds = set()
    self.logger = None

  def _build_request_url(self, end_point, args=None):
    args = args or []
    arg_part = '/'.join(str(a) for a in args)
    if arg_part:
      return f'http://cirque/{end_point}/{arg_part}'
    return f'http://cirque/{end_point}'

  def execute_device_cmd(self, device_id, cmd, stream=False):
    self.executed_cmds.append((device_id, cmd, stream))
    if cmd in self.fail_all_cmds:
      raise RuntimeError(f'Simulated command failure for {cmd}')
    if stream:
      if cmd in self.fail_stream_cmds:
        raise RuntimeError(f'Simulated stream failure for {cmd}')
      if cmd in self.scripted_stream:
        return FakeStreamResponse(self.scripted_stream[cmd])
      return FakeStreamResponse(b'')
    rc = self.scripted_return_codes.get(cmd, '0')
    if cmd in self.scripted_json:
      return {'return_code': rc, 'output': self.scripted_json[cmd]}
    return {'return_code': rc, 'output': ''}


class TestAndroidEmulatorLogs(unittest.TestCase):

  def setUp(self):
    self.test_dir = tempfile.mkdtemp()
    self.original_env = os.environ.get('DEVICE_LOG_DIR')
    self.original_coverage_env = os.environ.pop('CIRQUE_COVERAGE', None)

  def tearDown(self):
    if self.original_env is not None:
      os.environ['DEVICE_LOG_DIR'] = self.original_env
    else:
      os.environ.pop('DEVICE_LOG_DIR', None)
    if self.original_coverage_env is not None:
      os.environ['CIRQUE_COVERAGE'] = self.original_coverage_env
    else:
      os.environ.pop('CIRQUE_COVERAGE', None)
    if os.path.exists(self.test_dir):
      shutil.rmtree(self.test_dir)

  def test_save_android_emulator_diagnostics_success(self):
    os.environ['DEVICE_LOG_DIR'] = self.test_dir
    fake_inst = FakeTestInstance(
        non_ap_devices=[
            {
                'id': '3dc12c79fe62149dc7cd60cbd30f8fdf54e55326',
                'type': 'android_emulator',
            },
            {
                'id': '156343a66d5e02f3e9c3172e185326ce8438f272',
                'type': 'CHIPEndDevice',
            },
        ]
    )
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'device\n'
    fake_inst.scripted_stream['cat /tmp/emulator.log'] = (
        b'emu log line 1\nemu log line 2\n'
    )
    fake_inst.scripted_stream[CMD_LOGCAT_BOUNDED] = (
        b'01-01 00:00:01.000 1 1 D Test: logcat entry\n'
    )
    fake_inst.scripted_stream[CMD_PTY_BRIDGE_LOG] = (
        b'[pty_bridge] Connected to Cirque!\n'
    )
    fake_inst.scripted_stream[CMD_BLUETOOTH_MANAGER_DUMPSYS] = (
        b'Bluetooth Status\n  enabled: true\n  state: ON\n'
    )
    fake_inst.scripted_json['timeout 10 adb devices -l'] = (
        'emulator-5554 device product:sdk_gphone64_x86_64\n'
    )
    fake_inst.scripted_json[
        "sh -c 'cat /proc/loadavg; free -m; nproc; ls -l /dev/kvm'"
    ] = '0.50 0.40 0.30 1/100 1234\n'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop sys.boot_completed'
    ] = '1\n'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop init.svc.bootanim'
    ] = 'stopped\n'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop ro.build.version.release'
    ] = '14\n'

    timestamp = 1791388126
    with patch.dict(os.environ, {'CIRQUE_COVERAGE': '1'}):
      with patch('cirque.nodes.android_diagnostics.time.sleep'):
        save_android_emulator_diagnostics(fake_inst, timestamp)

    short_id = '3dc12c79'
    emu_file = f'android_emulator-{timestamp}-{short_id}-emulator.log'
    logcat_file = f'android_emulator-{timestamp}-{short_id}-logcat.log'
    pty_file = f'android_emulator-{timestamp}-{short_id}-pty_bridge.log'
    bt_file = f'android_emulator-{timestamp}-{short_id}-bluetooth_manager.log'
    state_file = f'android_emulator-{timestamp}-{short_id}-emulator-state.log'

    emu_path = os.path.join(self.test_dir, emu_file)
    logcat_path = os.path.join(self.test_dir, logcat_file)
    pty_path = os.path.join(self.test_dir, pty_file)
    bt_path = os.path.join(self.test_dir, bt_file)
    state_path = os.path.join(self.test_dir, state_file)

    self.assertTrue(os.path.exists(emu_path), f'Missing {emu_path}')
    self.assertTrue(os.path.exists(logcat_path), f'Missing {logcat_path}')
    self.assertTrue(os.path.exists(pty_path), f'Missing {pty_path}')
    self.assertTrue(os.path.exists(bt_path), f'Missing {bt_path}')
    self.assertTrue(os.path.exists(state_path), f'Missing {state_path}')

    with open(pty_path, 'rb') as fp:
      self.assertEqual(fp.read(), b'[pty_bridge] Connected to Cirque!\n')

    with open(bt_path, 'rb') as fp:
      self.assertEqual(
          fp.read(), b'Bluetooth Status\n  enabled: true\n  state: ON\n'
      )

    with open(emu_path, 'rb') as fp:
      self.assertEqual(fp.read(), b'emu log line 1\nemu log line 2\n')

    with open(logcat_path, 'rb') as fp:
      self.assertEqual(
          fp.read(), b'01-01 00:00:01.000 1 1 D Test: logcat entry\n'
      )

    with open(state_path, 'rb') as fp:
      state_content = fp.read().decode('utf-8')
      self.assertIn('emulator-5554 device', state_content)
      self.assertIn('sys.boot_completed', state_content)
      self.assertIn('init.svc.bootanim', state_content)
      self.assertIn('ro.build.version.release', state_content)

    cmds = [cmd for _, cmd, _ in fake_inst.executed_cmds]
    self.assertIn(CMD_LOGCAT_BOUNDED, cmds)
    self.assertTrue(any('DUMP_COVERAGE' in c for c in cmds))
    self.assertIn('timeout 10 adb devices -l', cmds)
    self.assertIn(CMD_HOST_STATE, cmds)
    self.assertIn('timeout 10 adb shell getprop sys.boot_completed', cmds)
    self.assertIn('timeout 10 adb shell getprop init.svc.bootanim', cmds)
    self.assertIn('timeout 10 adb shell getprop ro.build.version.release', cmds)

  def test_streaming_fallback_to_json(self):
    os.environ['DEVICE_LOG_DIR'] = self.test_dir
    fake_inst = FakeTestInstance(
        non_ap_devices=[
            {
                'id': 'abcdef1234567890',
                'type': 'android_emulator',
            }
        ]
    )
    fake_inst.fail_stream_cmds.add('cat /tmp/emulator.log')
    fake_inst.scripted_json['cat /tmp/emulator.log'] = (
        'fallback emu log content'
    )

    timestamp = 1000
    save_android_emulator_diagnostics(fake_inst, timestamp)

    emu_path = os.path.join(
        self.test_dir, 'android_emulator-1000-abcdef12-emulator.log'
    )
    self.assertTrue(os.path.exists(emu_path))
    with open(emu_path, 'rb') as fp:
      self.assertEqual(fp.read(), b'fallback emu log content')

  def test_raising_command_does_not_propagate(self):
    os.environ['DEVICE_LOG_DIR'] = self.test_dir
    fake_inst = FakeTestInstance(
        non_ap_devices=[
            {
                'id': 'deadbeef00000000',
                'type': 'android_emulator',
            }
        ]
    )
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'device\n'
    fake_inst.scripted_json['timeout 10 adb devices -l'] = (
        'emulator-5554 device\n'
    )
    fake_inst.fail_all_cmds.add('cat /tmp/emulator.log')
    fake_inst.fail_all_cmds.add(CMD_LOGCAT_BOUNDED)

    # Must not raise an exception
    timestamp = 2000
    save_android_emulator_diagnostics(fake_inst, timestamp)

    prefix = f'android_emulator-{timestamp}-deadbeef'
    emu_path = os.path.join(self.test_dir, f'{prefix}-emulator.log')
    logcat_path = os.path.join(self.test_dir, f'{prefix}-logcat.log')
    state_path = os.path.join(self.test_dir, f'{prefix}-emulator-state.log')

    self.assertTrue(os.path.exists(emu_path))
    self.assertTrue(os.path.exists(logcat_path))
    self.assertTrue(os.path.exists(state_path))
    with open(emu_path, 'rb') as fp:
      self.assertEqual(fp.read(), b'')
    with open(logcat_path, 'rb') as fp:
      self.assertEqual(fp.read(), b'')
    with open(state_path, 'r', encoding='utf-8') as fp:
      self.assertIn('emulator-5554 device', fp.read())

    cmds = [cmd for _, cmd, _ in fake_inst.executed_cmds]
    self.assertIn('cat /tmp/emulator.log', cmds)
    self.assertIn(CMD_LOGCAT_BOUNDED, cmds)
    self.assertIn('timeout 10 adb devices -l', cmds)

  def test_device_log_dir_unset_path_only_warns(self):
    os.environ.pop('DEVICE_LOG_DIR', None)
    fake_inst = FakeTestInstance(
        non_ap_devices=[
            {
                'id': 'cafebabe11111111',
                'type': 'android_emulator',
            }
        ]
    )
    # Must not raise and must not execute commands
    save_android_emulator_diagnostics(fake_inst, 3000)
    self.assertEqual(fake_inst.executed_cmds, [])

  @patch('requests.get')
  def test_save_android_screen_recordings_http_endpoint(
      self, mock_requests_get
  ):
    fake_inst = FakeTestInstance(
        non_ap_devices=[
            {'id': '1122334455667788', 'type': 'android_emulator'}
        ],
        home_id='test_home_123',
    )
    dev_id = '1122334455667788'
    prefix = 'android_emulator-5000-11223344'
    mp4_bytes = b'\x00\x00\x00\x1cftypisom\x00\x00\x02\x00isomiso2mp41'

    def fake_get(url, **kwargs):
      del kwargs
      if 'stop_screen_recording' in url:
        return FakeHttpResponse(
            200, b'{"status": "stopped"}', {'status': 'stopped'}
        )
      if 'list_screen_recordings' in url:
        return FakeHttpResponse(
            200,
            (
                b'["1_ble_wifi_commissioning.mp4",'
                b' "3_onoff_cluster_toggle_read.mp4"]'
            ),
            [
                '1_ble_wifi_commissioning.mp4',
                '3_onoff_cluster_toggle_read.mp4',
            ],
        )
      if 'get_screen_recording' in url:
        return FakeHttpResponse(200, mp4_bytes)
      return FakeHttpResponse(404, b'')

    mock_requests_get.side_effect = fake_get

    _save_android_screen_recordings(fake_inst, dev_id, prefix, self.test_dir)

    for name in (
        '1_ble_wifi_commissioning.mp4',
        '3_onoff_cluster_toggle_read.mp4',
    ):
      prefixed = os.path.join(self.test_dir, f'{prefix}-{name}')
      canonical = os.path.join(self.test_dir, name)
      self.assertFalse(
          os.path.exists(prefixed), f'Unexpected duplicate {prefixed}'
      )
      self.assertTrue(os.path.exists(canonical), f'Missing {canonical}')
      with open(canonical, 'rb') as fp:
        self.assertEqual(fp.read(), mp4_bytes)

  def test_save_android_screen_recordings_base64_fallback(self):
    fake_inst = FakeTestInstance(
        non_ap_devices=[
            {'id': 'aabbccdd11223344', 'type': 'android_emulator'}
        ]
    )
    dev_id = 'aabbccdd11223344'
    prefix = 'android_emulator-6000-aabbccdd'
    mp4_bytes = b'FAKE_THREAD_COMMISSIONING_VIDEO_BYTES_DATA'
    b64_str = base64.b64encode(mp4_bytes).decode('utf-8')

    fake_inst.scripted_json[
        "sh -c 'ls -1 /tmp/cirque_videos/*.mp4 2>/dev/null || true'"
    ] = '/tmp/cirque_videos/2_ble_thread_commissioning.mp4\n'
    b64_cmd = (
        "sh -c 'base64 -w 0 /tmp/cirque_videos/2_ble_thread_commissioning.mp4"
        " 2>/dev/null || base64"
        " /tmp/cirque_videos/2_ble_thread_commissioning.mp4 2>/dev/null'"
    )
    fake_inst.scripted_json[b64_cmd] = b64_str

    _save_android_screen_recordings(fake_inst, dev_id, prefix, self.test_dir)

    prefixed = os.path.join(
        self.test_dir, f'{prefix}-2_ble_thread_commissioning.mp4'
    )
    canonical = os.path.join(
        self.test_dir, '2_ble_thread_commissioning.mp4'
    )
    self.assertFalse(
        os.path.exists(prefixed), f'Unexpected duplicate {prefixed}'
    )
    self.assertTrue(os.path.exists(canonical), f'Missing {canonical}')
    with open(canonical, 'rb') as fp:
      self.assertEqual(fp.read(), mp4_bytes)

  def test_save_android_emulator_diagnostics_includes_screen_recordings(self):
    os.environ['DEVICE_LOG_DIR'] = self.test_dir
    fake_inst = FakeTestInstance(
        non_ap_devices=[
            {'id': '5566778899aabbcc', 'type': 'android_emulator'}
        ]
    )
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'device\n'
    fake_inst.scripted_stream['cat /tmp/emulator.log'] = b'emu log'
    fake_inst.scripted_stream[CMD_LOGCAT_BOUNDED] = b'logcat'
    fake_inst.scripted_json[
        "sh -c 'cat /proc/loadavg; free -m; nproc; ls -l /dev/kvm'"
    ] = 'loadavg'
    fake_inst.scripted_json['timeout 10 adb devices -l'] = 'device'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop sys.boot_completed'
    ] = '1'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop init.svc.bootanim'
    ] = 'stopped'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop ro.build.version.release'
    ] = '14'

    mp4_bytes = b'MP4_PAYLOAD_3_TOGGLE_READ'
    fake_inst.scripted_json[
        "sh -c 'ls -1 /tmp/cirque_videos/*.mp4 2>/dev/null || true'"
    ] = '/tmp/cirque_videos/3_onoff_cluster_toggle_read.mp4\n'
    b64_cmd = (
        "sh -c 'base64 -w 0 /tmp/cirque_videos/3_onoff_cluster_toggle_read.mp4"
        " 2>/dev/null || base64"
        " /tmp/cirque_videos/3_onoff_cluster_toggle_read.mp4 2>/dev/null'"
    )
    fake_inst.scripted_json[b64_cmd] = base64.b64encode(mp4_bytes).decode(
        'utf-8'
    )

    timestamp = 7000
    save_android_emulator_diagnostics(fake_inst, timestamp)

    short_id = '55667788'
    prefix = f'android_emulator-{timestamp}-{short_id}'

    self.assertTrue(
        os.path.exists(os.path.join(self.test_dir, f'{prefix}-emulator.log'))
    )
    self.assertTrue(
        os.path.exists(os.path.join(self.test_dir, f'{prefix}-logcat.log'))
    )
    self.assertTrue(
        os.path.exists(
            os.path.join(self.test_dir, f'{prefix}-emulator-state.log')
        )
    )
    prefixed_mp4 = os.path.join(
        self.test_dir, f'{prefix}-3_onoff_cluster_toggle_read.mp4'
    )
    canonical_mp4 = os.path.join(
        self.test_dir, '3_onoff_cluster_toggle_read.mp4'
    )
    self.assertFalse(
        os.path.exists(prefixed_mp4), f'Unexpected duplicate {prefixed_mp4}'
    )
    self.assertTrue(os.path.exists(canonical_mp4), f'Missing {canonical_mp4}')
    with open(canonical_mp4, 'rb') as fp:
      self.assertEqual(fp.read(), mp4_bytes)

  def test_save_android_emulator_diagnostics_pulls_profraw_files(self):
    os.environ['DEVICE_LOG_DIR'] = self.test_dir
    fake_inst = FakeTestInstance(
        non_ap_devices=[{
            'id': '3dc12c79fe62149dc7cd60cbd30f8fdf54e55326',
            'type': 'android_emulator',
        }]
    )
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'device\n'
    fake_inst.scripted_stream['cat /tmp/emulator.log'] = b'emu log'
    fake_inst.scripted_stream[CMD_LOGCAT_BOUNDED] = b'logcat'
    pull_ls_cmd = (
        "sh -c 'rm -rf /tmp/profraw_tmp && mkdir -p /tmp/profraw_tmp && "
        'adb pull /data/user/0/com.google.chip.chiptool/files/ '
        '/tmp/profraw_tmp/ >/dev/null 2>&1; '
        'find /tmp/profraw_tmp -type f -name "*.profraw" 2>/dev/null || true\''
    )
    remote_profraw = '/tmp/profraw_tmp/files/coverage_4521.profraw'
    fake_inst.scripted_json[pull_ls_cmd] = f'{remote_profraw}\n'
    profraw_bytes = b'\xfflprofr\x81MOCK_CONTINUOUS_PROFRAW_PAYLOAD'
    b64_cmd = (
        f"sh -c 'base64 -w 0 {remote_profraw} 2>/dev/null || "
        f"base64 {remote_profraw} 2>/dev/null'"
    )
    fake_inst.scripted_json[b64_cmd] = base64.b64encode(profraw_bytes).decode(
        'utf-8'
    )

    with patch.dict(os.environ, {'CIRQUE_COVERAGE': '1'}):
      save_android_emulator_diagnostics(fake_inst, 8000)

    cmds = [cmd for _, cmd, _ in fake_inst.executed_cmds]
    self.assertTrue(any('DUMP_COVERAGE' in c for c in cmds))

    expected_profraw = os.path.join(
        self.test_dir, 'profraw', '3dc12c79-coverage_4521.profraw'
    )
    self.assertTrue(
        os.path.exists(expected_profraw), f'Missing {expected_profraw}'
    )
    with open(expected_profraw, 'rb') as fp:
      self.assertEqual(fp.read(), profraw_bytes)

  def test_is_adb_device_online(self):
    dev_id = '3dc12c79fe62149dc7cd60cbd30f8fdf54e55326'
    fake_inst = FakeTestInstance()
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'device\n'
    fake_inst.scripted_return_codes['timeout 5 adb get-state'] = '0'
    self.assertTrue(_is_adb_device_online(fake_inst, dev_id))

    fake_inst.scripted_return_codes['timeout 5 adb get-state'] = 0
    self.assertTrue(_is_adb_device_online(fake_inst, dev_id))

    fake_inst.scripted_return_codes['timeout 5 adb get-state'] = None
    self.assertTrue(_is_adb_device_online(fake_inst, dev_id))

    for bad_rc in ('1', '124', 1, 'None', '', False, True):
      fake_inst.scripted_return_codes['timeout 5 adb get-state'] = bad_rc
      self.assertFalse(
          _is_adb_device_online(fake_inst, dev_id),
          f'Expected False for return_code={bad_rc!r}',
      )

    fake_inst.scripted_return_codes['timeout 5 adb get-state'] = '0'
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'offline\n'
    self.assertFalse(_is_adb_device_online(fake_inst, dev_id))

    fake_inst.scripted_json['timeout 5 adb get-state'] = (
        'error: no devices/emulators found\n'
    )
    self.assertFalse(_is_adb_device_online(fake_inst, dev_id))

    fake_inst.fail_all_cmds.add('timeout 5 adb get-state')
    self.assertFalse(_is_adb_device_online(fake_inst, dev_id))

  def test_save_diagnostics_skips_coverage_and_logcat_when_offline(self):
    os.environ['DEVICE_LOG_DIR'] = self.test_dir
    fake_inst = FakeTestInstance(
        non_ap_devices=[{
            'id': 'deadbeef12345678',
            'type': 'android_emulator',
        }]
    )
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'offline\n'
    fake_inst.scripted_stream['cat /tmp/emulator.log'] = b'crash log\n'
    fake_inst.scripted_json['timeout 10 adb devices -l'] = (
        'List of devices attached\n'
    )

    timestamp = 9000
    with patch.dict(os.environ, {'CIRQUE_COVERAGE': '1'}):
      save_android_emulator_diagnostics(fake_inst, timestamp)

    prefix = f'android_emulator-{timestamp}-deadbeef'
    self.assertTrue(
        os.path.exists(os.path.join(self.test_dir, f'{prefix}-emulator.log'))
    )
    self.assertTrue(
        os.path.exists(
            os.path.join(self.test_dir, f'{prefix}-emulator-state.log')
        )
    )
    self.assertFalse(
        os.path.exists(os.path.join(self.test_dir, f'{prefix}-logcat.log'))
    )
    self.assertFalse(
        os.path.exists(os.path.join(self.test_dir, f'{prefix}-pty_bridge.log'))
    )
    self.assertFalse(
        os.path.exists(
            os.path.join(self.test_dir, f'{prefix}-bluetooth_manager.log')
        )
    )

    cmds = [cmd for _, cmd, _ in fake_inst.executed_cmds]
    self.assertIn('timeout 5 adb get-state', cmds)
    self.assertEqual(
        CMD_LOGCAT_BOUNDED, 'timeout 15 adb logcat -d -v threadtime -t 20000'
    )
    self.assertNotIn(CMD_LOGCAT_BOUNDED, cmds)
    self.assertFalse(any('DUMP_COVERAGE' in c for c in cmds))
    self.assertFalse(any('profraw_tmp' in c for c in cmds))
    self.assertIn('timeout 10 adb devices -l', cmds)
    self.assertIn(CMD_HOST_STATE, cmds)
    self.assertNotIn('timeout 10 adb shell getprop sys.boot_completed', cmds)
    self.assertNotIn('timeout 10 adb shell getprop init.svc.bootanim', cmds)
    self.assertNotIn(
        'timeout 10 adb shell getprop ro.build.version.release', cmds
    )

  def _assert_skips_coverage_but_collects_logs(self, timestamp):
    os.environ['DEVICE_LOG_DIR'] = self.test_dir
    fake_inst = FakeTestInstance(
        non_ap_devices=[{
            'id': '3dc12c79fe62149dc7cd60cbd30f8fdf54e55326',
            'type': 'android_emulator',
        }]
    )
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'device\n'
    fake_inst.scripted_stream['cat /tmp/emulator.log'] = b'emu log\n'
    fake_inst.scripted_stream[CMD_LOGCAT_BOUNDED] = b'logcat line\n'
    fake_inst.scripted_json['timeout 10 adb devices -l'] = (
        'emulator-5554 device\n'
    )
    fake_inst.scripted_json[CMD_HOST_STATE] = 'loadavg\n'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop sys.boot_completed'
    ] = '1\n'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop init.svc.bootanim'
    ] = 'stopped\n'
    fake_inst.scripted_json[
        'timeout 10 adb shell getprop ro.build.version.release'
    ] = '14\n'

    save_android_emulator_diagnostics(fake_inst, timestamp)

    prefix = f'android_emulator-{timestamp}-3dc12c79'
    self.assertTrue(
        os.path.exists(os.path.join(self.test_dir, f'{prefix}-emulator.log'))
    )
    self.assertTrue(
        os.path.exists(os.path.join(self.test_dir, f'{prefix}-logcat.log'))
    )
    state_path = os.path.join(self.test_dir, f'{prefix}-emulator-state.log')
    self.assertTrue(os.path.exists(state_path))
    with open(state_path, 'rb') as fp:
      state_content = fp.read().decode('utf-8')
      self.assertIn('sys.boot_completed', state_content)
      self.assertIn('init.svc.bootanim', state_content)
      self.assertIn('ro.build.version.release', state_content)

    cmds = [cmd for _, cmd, _ in fake_inst.executed_cmds]
    self.assertIn(CMD_LOGCAT_BOUNDED, cmds)
    self.assertIn('timeout 10 adb shell getprop sys.boot_completed', cmds)
    self.assertIn('timeout 10 adb shell getprop init.svc.bootanim', cmds)
    self.assertIn('timeout 10 adb shell getprop ro.build.version.release', cmds)
    self.assertFalse(any('DUMP_COVERAGE' in c for c in cmds))
    self.assertFalse(any('profraw_tmp' in c for c in cmds))

  def test_save_diagnostics_skips_coverage_when_env_unset(self):
    self.assertNotIn('CIRQUE_COVERAGE', os.environ)
    self._assert_skips_coverage_but_collects_logs(9100)

  def test_save_diagnostics_skips_coverage_when_env_zero(self):
    with patch.dict(os.environ, {'CIRQUE_COVERAGE': '0'}):
      self._assert_skips_coverage_but_collects_logs(9200)

  def test_screen_recording_stop_runs_in_android_guest_via_adb_shell(self):
    fake_inst = FakeTestInstance(
        non_ap_devices=[{'id': '1122334455667788', 'type': 'android_emulator'}]
    )
    _save_android_screen_recordings(
        fake_inst, '1122334455667788', 'prefix', self.test_dir
    )
    cmds = [cmd for _, cmd, _ in fake_inst.executed_cmds]
    stop_cmds = [c for c in cmds if 'screenrecord' in c]
    self.assertTrue(stop_cmds, f'Expected screenrecord stop command in {cmds}')
    for stop_cmd in stop_cmds:
      self.assertIn('adb shell', stop_cmd)
      self.assertIn('pkill -INT screenrecord', stop_cmd)
      self.assertFalse(
          stop_cmd.startswith("sh -c 'kill"),
          f'Stop fallback must run inside guest via adb shell: {stop_cmd}',
      )

  def test_screen_recording_rejects_unsafe_filenames(self):
    fake_inst = FakeTestInstance(
        non_ap_devices=[{'id': 'aabbccdd11223344', 'type': 'android_emulator'}]
    )
    fake_inst.scripted_json[
        "sh -c 'ls -1 /tmp/cirque_videos/*.mp4 2>/dev/null || true'"
    ] = (
        "/tmp/cirque_videos/evil';id;'.mp4\n"
        '/tmp/cirque_videos/..evil.mp4\n'
        '/tmp/cirque_videos/space name.mp4\n'
        '/tmp/cirque_videos/valid_video-1.mp4\n'
    )
    mp4_bytes = b'SAFE_MP4_DATA'
    valid_cmd = (
        "sh -c 'base64 -w 0 /tmp/cirque_videos/valid_video-1.mp4"
        " 2>/dev/null || base64 /tmp/cirque_videos/valid_video-1.mp4"
        " 2>/dev/null'"
    )
    fake_inst.scripted_json[valid_cmd] = base64.b64encode(mp4_bytes).decode(
        'ascii'
    )

    _save_android_screen_recordings(
        fake_inst, 'aabbccdd11223344', 'prefix', self.test_dir
    )

    cmds = [cmd for _, cmd, _ in fake_inst.executed_cmds]
    self.assertFalse(any('evil' in c for c in cmds))
    self.assertFalse(any('space name' in c for c in cmds))
    self.assertEqual(os.listdir(self.test_dir), ['valid_video-1.mp4'])

  def test_coverage_files_quote_remote_path_and_skip_unsafe_basename(self):
    fake_inst = FakeTestInstance(
        non_ap_devices=[{'id': '3dc12c79fe62149d', 'type': 'android_emulator'}]
    )
    tricky_dir_path = "/tmp/profraw_tmp/sub'dir with space/cov_1.profraw"
    unsafe_base_path = "/tmp/profraw_tmp/evil';id;.profraw"
    pull_ls_cmd = (
        "sh -c 'rm -rf /tmp/profraw_tmp && mkdir -p /tmp/profraw_tmp && "
        'adb pull /data/user/0/com.google.chip.chiptool/files/ '
        '/tmp/profraw_tmp/ >/dev/null 2>&1; '
        'find /tmp/profraw_tmp -type f -name "*.profraw" 2>/dev/null || true\''
    )
    fake_inst.scripted_json[pull_ls_cmd] = (
        f'{tricky_dir_path}\n{unsafe_base_path}\n'
    )
    payload = b'\xfflprofrMOCK'
    q_tricky = shlex.quote(tricky_dir_path)
    expected_gzip_cmd = (
        'sh -c '
        + shlex.quote(f'gzip -c {q_tricky} 2>/dev/null | base64 -w 0 2>/dev/null')
    )
    fake_inst.scripted_json[expected_gzip_cmd] = base64.b64encode(
        payload
    ).decode('ascii')

    with patch('cirque.nodes.android_diagnostics.time.sleep'):
      _save_android_coverage_files(
          fake_inst, '3dc12c79fe62149d', '3dc12c79', self.test_dir
      )

    cmds = [cmd for _, cmd, _ in fake_inst.executed_cmds]
    self.assertIn(expected_gzip_cmd, cmds)
    self.assertFalse(any('evil' in c for c in cmds))
    # Verify outer sh -c splits into a single quoted script whose tokens
    # keep tricky_dir_path intact as one argument to gzip.
    outer = shlex.split(expected_gzip_cmd)
    self.assertEqual(outer[:2], ['sh', '-c'])
    inner_tokens = shlex.split(outer[2])
    self.assertIn(tricky_dir_path, inner_tokens)

    saved = os.path.join(self.test_dir, 'profraw', '3dc12c79-cov_1.profraw')
    self.assertTrue(os.path.exists(saved))
    with open(saved, 'rb') as fp:
      self.assertEqual(fp.read(), payload)

  @patch('requests.get')
  def test_screen_recording_enforces_size_cap_rest_and_base64(
      self, mock_requests_get
  ):
    fake_inst = FakeTestInstance(
        non_ap_devices=[{'id': '1122334455667788', 'type': 'android_emulator'}],
        home_id='home1',
    )

    class _OversizedStreamResponse:
      status_code = 200
      content = b''

      def __init__(self):
        self.closed = False

      def iter_content(self, chunk_size=65536):
        del chunk_size
        yield b'A' * 32
        yield b'B' * 32

      def close(self):
        self.closed = True

    stream_resp = _OversizedStreamResponse()

    def _fake_get(url, **kwargs):
      del kwargs
      if 'list_screen_recordings' in url:
        return FakeHttpResponse(200, b'["big.mp4"]', ['big.mp4'])
      if 'get_screen_recording' in url:
        return stream_resp
      return FakeHttpResponse(200, b'{}', {})

    mock_requests_get.side_effect = _fake_get
    with patch(
        'cirque.nodes.android_diagnostics.DEFAULT_CONTAINER_ARCHIVE_MAX_BYTES',
        16,
    ):
      _save_android_screen_recordings(
          fake_inst, '1122334455667788', 'prefix', self.test_dir
      )
    self.assertTrue(stream_resp.closed)
    self.assertEqual(os.listdir(self.test_dir), [])
    # Must not fall back to base64 after REST rejected oversized recording.
    self.assertFalse(
        any('base64' in cmd for _, cmd, _ in fake_inst.executed_cmds)
    )

  def test_coverage_files_reject_oversized_gzip_bomb(self):
    fake_inst = FakeTestInstance(
        non_ap_devices=[{'id': '3dc12c79fe62149d', 'type': 'android_emulator'}]
    )
    remote_path = '/tmp/profraw_tmp/bomb.profraw'
    pull_ls_cmd = (
        "sh -c 'rm -rf /tmp/profraw_tmp && mkdir -p /tmp/profraw_tmp && "
        'adb pull /data/user/0/com.google.chip.chiptool/files/ '
        '/tmp/profraw_tmp/ >/dev/null 2>&1; '
        'find /tmp/profraw_tmp -type f -name "*.profraw" 2>/dev/null || true\''
    )
    fake_inst.scripted_json[pull_ls_cmd] = f'{remote_path}\n'
    # Highly compressible payload: tiny compressed bytes, large decompressed.
    gz_payload = gzip.compress(b'Z' * 4096)
    q_remote = shlex.quote(remote_path)
    gzip_cmd = 'sh -c ' + shlex.quote(
        f'gzip -c {q_remote} 2>/dev/null | base64 -w 0 2>/dev/null'
    )
    fake_inst.scripted_json[gzip_cmd] = base64.b64encode(gz_payload).decode(
        'ascii'
    )

    cap_attr = (
        'cirque.nodes.android_diagnostics.DEFAULT_CONTAINER_ARCHIVE_MAX_BYTES'
    )
    with (
        patch('cirque.nodes.android_diagnostics.time.sleep'),
        patch(cap_attr, 256),
    ):
      _save_android_coverage_files(
          fake_inst, '3dc12c79fe62149d', '3dc12c79', self.test_dir
      )
    self.assertEqual(os.listdir(os.path.join(self.test_dir, 'profraw')), [])

  def test_diagnostics_refuse_symlinks_and_enforce_0o644_mode(self):
    """Artifact writes use O_NOFOLLOW and chmod 0o644 under strict umask."""
    os.environ['DEVICE_LOG_DIR'] = self.test_dir
    victim_dir = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, victim_dir, ignore_errors=True)
    victim_path = os.path.join(victim_dir, 'victim.txt')
    with open(victim_path, 'wb') as fp:
      fp.write(b'KEEP_ME')

    timestamp = 4242
    dev_id = 'aabbccdd11223344'
    short_id = dev_id[:8]
    prefix = f'android_emulator-{timestamp}-{short_id}'

    # Pre-create symlinks for emulator log, logcat, state, coverage, and mp4.
    os.symlink(
        victim_path, os.path.join(self.test_dir, f'{prefix}-emulator.log')
    )
    os.symlink(victim_path, os.path.join(self.test_dir, f'{prefix}-logcat.log'))
    os.symlink(
        victim_path, os.path.join(self.test_dir, f'{prefix}-emulator-state.log')
    )
    os.symlink(victim_path, os.path.join(self.test_dir, 'rec_sym.mp4'))
    profraw_dir = os.path.join(self.test_dir, 'profraw')
    os.makedirs(profraw_dir, exist_ok=True)
    os.symlink(
        victim_path, os.path.join(profraw_dir, f'{short_id}-cov.profraw')
    )

    fake_inst = FakeTestInstance(
        non_ap_devices=[{'id': dev_id, 'type': 'android_emulator'}]
    )
    fake_inst.scripted_json['timeout 5 adb get-state'] = 'device\n'
    fake_inst.scripted_stream['cat /tmp/emulator.log'] = b'EMU_DATA'
    fake_inst.scripted_stream[CMD_LOGCAT_BOUNDED] = b'LOGCAT_DATA'
    fake_inst.scripted_stream[CMD_PTY_BRIDGE_LOG] = b'PTY_DATA'
    fake_inst.scripted_stream[CMD_BLUETOOTH_MANAGER_DUMPSYS] = b'BT_DATA'
    fake_inst.scripted_json[
        "sh -c 'ls -1 /tmp/cirque_videos/*.mp4 2>/dev/null || true'"
    ] = '/tmp/cirque_videos/rec_sym.mp4\n/tmp/cirque_videos/rec_ok.mp4\n'
    for name in ('rec_sym.mp4', 'rec_ok.mp4'):
      cmd = (
          f"sh -c 'base64 -w 0 /tmp/cirque_videos/{name} 2>/dev/null || "
          f"base64 /tmp/cirque_videos/{name} 2>/dev/null'"
      )
      fake_inst.scripted_json[cmd] = base64.b64encode(b'MP4').decode('ascii')

    pull_ls_cmd = (
        "sh -c 'rm -rf /tmp/profraw_tmp && mkdir -p /tmp/profraw_tmp && "
        'adb pull /data/user/0/com.google.chip.chiptool/files/ '
        '/tmp/profraw_tmp/ >/dev/null 2>&1; '
        'find /tmp/profraw_tmp -type f -name "*.profraw" 2>/dev/null || true\''
    )
    fake_inst.scripted_json[pull_ls_cmd] = '/tmp/profraw_tmp/cov.profraw\n'
    cov_cmd = 'sh -c ' + shlex.quote(
        'gzip -c /tmp/profraw_tmp/cov.profraw 2>/dev/null | '
        'base64 -w 0 2>/dev/null'
    )
    fake_inst.scripted_json[cov_cmd] = base64.b64encode(b'COV').decode('ascii')

    old_umask = os.umask(0o077)
    try:
      with (
          patch.dict(os.environ, {'CIRQUE_COVERAGE': '1'}),
          patch('cirque.nodes.android_diagnostics.time.sleep'),
      ):
        save_android_emulator_diagnostics(fake_inst, timestamp)
    finally:
      os.umask(old_umask)

    # Victim file outside DEVICE_LOG_DIR must be untouched.
    with open(victim_path, 'rb') as fp:
      self.assertEqual(fp.read(), b'KEEP_ME')

    # Real artifacts created under restrictive umask must have mode 0o644.
    pty_path = os.path.join(self.test_dir, f'{prefix}-pty_bridge.log')
    rec_ok_path = os.path.join(self.test_dir, 'rec_ok.mp4')
    self.assertEqual(stat.S_IMODE(os.stat(pty_path).st_mode), 0o644)
    self.assertEqual(stat.S_IMODE(os.stat(rec_ok_path).st_mode), 0o644)


if __name__ == '__main__':
  unittest.main()
