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
"""Unit tests for cirque.common.utils."""

import logging
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cirque.common import utils


class TestHostRun(unittest.TestCase):
  """Tests shell safety, stdin preservation, and pipeline cleanup in host_run."""

  def setUp(self):
    super().setUp()
    self.logger = logging.getLogger('test_utils')

  def test_argv_list_and_tuple_executed_verbatim_without_pipeline_split(self):
    """Verifies list/tuple argv is not joined, pipe-split, or shell-parsed."""
    payload = 'hello | world; echo injected "quoted"'
    for seq_type in (list, tuple):
      cmd = seq_type(
          [sys.executable, '-c', 'import sys; print(sys.argv[1])', payload]
      )
      ret = utils.host_run(self.logger, cmd)
      self.assertEqual(ret.returncode, 0)
      self.assertEqual(ret.stdout.decode('utf-8').strip(), payload)

  def test_argv_list_with_namespace_prepends_ip_netns_exec(self):
    """Verifies namespace prepends ['ip', 'netns', 'exec', ns] as argv."""
    fake_proc = mock.MagicMock()
    fake_proc.communicate.return_value = (b'ok\n', b'')
    fake_proc.returncode = 0
    fake_proc.stdout = None
    fake_proc.stderr = None

    with mock.patch('subprocess.Popen', return_value=fake_proc) as mock_popen:
      ret = utils.host_run(
          self.logger, ['ip', 'addr', 'show', 'wlan0'], namespace='node_1.net'
      )

    self.assertEqual(ret.returncode, 0)
    self.assertEqual(ret.stdout, b'ok\n')
    mock_popen.assert_called_once_with(
        ['ip', 'netns', 'exec', 'node_1.net', 'ip', 'addr', 'show', 'wlan0'],
        stdin=None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

  def test_namespace_not_duplicated_when_already_present(self):
    """Verifies existing ip netns exec prefix is not duplicated."""
    fake_proc = mock.MagicMock()
    fake_proc.communicate.return_value = (b'', b'')
    fake_proc.returncode = 0

    with mock.patch('subprocess.Popen', return_value=fake_proc) as mock_popen:
      utils.host_run(
          self.logger,
          ['ip', 'netns', 'exec', 'ns1', 'ip', 'link'],
          namespace='ns1',
      )

    self.assertEqual(
        mock_popen.call_args.args[0],
        ['ip', 'netns', 'exec', 'ns1', 'ip', 'link'],
    )

  def test_invalid_namespace_rejected(self):
    """Verifies namespaces containing whitespace or shell metachars raise."""
    bad_namespaces = [
        'ns with space',
        'ns;rm',
        'ns|cat',
        'ns&bg',
        'ns\nline',
        'ns`id`',
        '$(id)',
        '-flag',
        '..',
        'dir/ns',
        '   ',
    ]
    for bad_ns in bad_namespaces:
      with self.subTest(namespace=bad_ns):
        with self.assertRaises(ValueError):
          utils.host_run(self.logger, ['true'], namespace=bad_ns)
        with self.assertRaises(ValueError):
          utils.netns_run(self.logger, 'true', bad_ns)

    with self.assertRaises(TypeError):
      utils.host_run(self.logger, ['true'], namespace=123)

  def test_preserves_caller_stdin_on_single_and_pipeline_stage_zero(self):
    """Verifies caller-supplied stdin reaches stage 0 unchanged."""
    with tempfile.TemporaryFile() as tmp_in:
      tmp_in.write(b'alpha\nbeta\ngamma\n')
      tmp_in.seek(0)
      ret = utils.host_run(
          self.logger,
          [sys.executable, '-c', 'import sys; sys.stdout.write(sys.stdin.read())'],
          stdin=tmp_in,
      )
      self.assertEqual(ret.returncode, 0)
      self.assertEqual(ret.stdout, b'alpha\nbeta\ngamma\n')

    with tempfile.TemporaryFile() as tmp_in:
      tmp_in.write(b'line_one\nmatch_me\nline_three\n')
      tmp_in.seek(0)
      ret = utils.host_run(self.logger, 'cat | grep match_me', stdin=tmp_in)
      self.assertEqual(ret.returncode, 0)
      self.assertEqual(ret.stdout, b'match_me\n')

  def test_multistage_pipeline_closes_intermediate_fds_and_reaps_upstreams(self):
    """Verifies intermediate stdout FDs are closed and all upstream stages wait."""
    p0 = mock.MagicMock()
    p0.stdout = mock.MagicMock()
    p0.stdout.closed = False
    p0.stderr = mock.MagicMock()
    p0.stderr.closed = False
    p0.stderr.read.return_value = b''

    p1 = mock.MagicMock()
    p1.stdout = mock.MagicMock()
    p1.stdout.closed = False
    p1.stderr = mock.MagicMock()
    p1.stderr.closed = False
    p1.stderr.read.return_value = b''

    p2 = mock.MagicMock()
    p2.communicate.return_value = (b'final\n', b'')
    p2.returncode = 0

    with mock.patch(
        'subprocess.Popen', side_effect=[p0, p1, p2]
    ) as mock_popen:
      ret = utils.host_run(self.logger, 'cmd0 a | cmd1 b | cmd2 c')

    self.assertEqual(ret.returncode, 0)
    self.assertEqual(ret.stdout, b'final\n')
    self.assertEqual(mock_popen.call_count, 3)
    self.assertEqual(
        [c.args[0] for c in mock_popen.call_args_list],
        [['cmd0', 'a'], ['cmd1', 'b'], ['cmd2', 'c']],
    )
    # Intermediate stdout handles must be closed in parent and upstreams reaped.
    p0.stdout.close.assert_called_once()
    p1.stdout.close.assert_called_once()
    p0.stderr.close.assert_called_once()
    p1.stderr.close.assert_called_once()
    p0.wait.assert_called_once()
    p1.wait.assert_called_once()

  def test_multistage_real_pipeline_executes_cleanly(self):
    """Verifies a real 3-stage pipeline returns the final output."""
    ret = utils.host_run(
        self.logger, 'printf "cherry\\napple\\nbanana\\n" | sort | head -n 2'
    )
    self.assertEqual(ret.returncode, 0)
    self.assertEqual(ret.stdout, b'apple\nbanana\n')

  def test_pipeline_cleans_up_earlier_stage_when_later_stage_fails_to_spawn(self):
    """Verifies upstream processes are terminated and reaped on spawn error."""
    p0 = mock.MagicMock()
    p0.stdout = mock.MagicMock()
    p0.stdout.closed = False
    p0.stderr = mock.MagicMock()
    p0.stderr.closed = False
    p0.poll.return_value = None

    with mock.patch(
        'subprocess.Popen',
        side_effect=[p0, FileNotFoundError('missing binary')],
    ):
      with self.assertRaises(FileNotFoundError):
        utils.host_run(self.logger, 'cmd0 | missing_cmd')

    p0.stdout.close.assert_called_once()
    p0.stderr.close.assert_called_once()
    p0.terminate.assert_called_once()
    p0.wait.assert_called_once()

  def test_invalid_command_types_raise_type_error(self):
    """Verifies invalid command types raise TypeError instead of returning -1."""
    for bad_cmd in (123, None, {'cmd': 'ls'}, b'echo hi', ['echo', 42]):
      with self.subTest(command=bad_cmd):
        with self.assertRaises(TypeError):
          utils.host_run(self.logger, bad_cmd)

  def test_empty_or_malformed_commands_raise_value_error(self):
    """Verifies empty commands and invalid pipe syntax raise ValueError."""
    for bad_cmd in ([], (), '', '   ', '| echo hi', 'echo hi |', 'a || b'):
      with self.subTest(command=bad_cmd):
        with self.assertRaises(ValueError):
          utils.host_run(self.logger, bad_cmd)

  def test_manipulate_iptable_src_dst_rule_uses_argv_lists(self):
    """Verifies iptables helper passes argv lists and falls back to INPUT."""
    calls = []

    def fake_host_run(logger, cmd):
      del logger
      calls.append(cmd)
      if cmd == ['iptables', '-L', 'DOCKER-USER']:
        return utils.Return(1, b'', b'iptables: No chain/target/match by that name.')
      return utils.Return(0, b'', b'')

    with mock.patch.object(utils, 'host_run', side_effect=fake_host_run):
      utils.manipulate_iptable_src_dst_rule(
          self.logger, '10.0.0.0/24', '10.0.0.1', 'ACCEPT', add=False
      )

    self.assertEqual(
        calls,
        [
            ['iptables', '-L', 'DOCKER-USER'],
            [
                'iptables', '-D', 'INPUT', '-s', '10.0.0.0/24',
                '-d', '10.0.0.1', '-j', 'ACCEPT',
            ],
        ],
    )


if __name__ == '__main__':
  unittest.main()
