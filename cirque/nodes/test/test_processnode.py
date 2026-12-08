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
"""Unit tests for ProcessNode safety, lifecycle, and tailfile."""

import os
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from cirque.nodes.processnode import ProcessNode


class TestProcessNode(unittest.TestCase):
  """Regression tests for ProcessNode."""

  def setUp(self):
    self.temp_dir = tempfile.mkdtemp(prefix='cirque_processnode_test_')

  def tearDown(self):
    shutil.rmtree(self.temp_dir, ignore_errors=True)

  def test_run_uses_shell_false_for_string_and_list_commands(self):
    marker = os.path.join(self.temp_dir, 'should_not_exist')
    log_path = os.path.join(self.temp_dir, 'proc.log')

    # Shell metacharacters must be passed literally, never interpreted by sh.
    node = ProcessNode(
        [sys.executable, '-c', 'import sys; print(sys.argv[1])', f'; touch {marker}'],
        log_file=log_path,
    )
    node.run()
    try:
      self.assertIsNotNone(node.id)
      self.assertEqual(node.name, f'{node.id}:{sys.executable}')
      node.process.wait(timeout=5)
      self.assertEqual(node.get_device_log().strip(), f'; touch {marker}')
      self.assertFalse(os.path.exists(marker))
    finally:
      node.stop()

    # String command is parsed via shlex.split and executed with shell=False.
    with patch('cirque.nodes.processnode.subprocess.Popen') as mock_popen:
      mock_proc = MagicMock(pid=4321)
      mock_popen.return_value = mock_proc
      str_node = ProcessNode('echo "hello world"')
      str_node.run()
      mock_popen.assert_called_once()
      args, kwargs = mock_popen.call_args
      self.assertEqual(args[0], ['echo', 'hello world'])
      self.assertFalse(kwargs['shell'])
      self.assertEqual(str_node.name, '4321:echo')
      str_node.stop()

  def test_ip_namespace_validation_and_argv_construction(self):
    valid_ns = SimpleNamespace(namespace_name='ns0_1-a.b')
    with patch('cirque.nodes.processnode.subprocess.Popen') as mock_popen:
      mock_popen.return_value = MagicMock(pid=1234)
      node = ProcessNode('ping -c 1 127.0.0.1', ip_namespace=valid_ns)
      node.run()
      args, kwargs = mock_popen.call_args
      self.assertEqual(
          args[0],
          ['ip', 'netns', 'exec', 'ns0_1-a.b', 'ping', '-c', '1', '127.0.0.1'],
      )
      self.assertFalse(kwargs['shell'])
      self.assertEqual(node.name, '1234:ping')
      node.stop()

    log_path = os.path.join(self.temp_dir, 'never_created.log')
    for bad_ns in ('ns0; id', 'ns0/../../etc', 'ns 0', '', None):
      with self.assertRaises(ValueError):
        ProcessNode(
            'echo ok',
            log_file=log_path,
            ip_namespace=SimpleNamespace(namespace_name=bad_ns),
        )
    self.assertFalse(os.path.exists(log_path))

  def test_rejects_empty_or_invalid_cmd(self):
    for bad_cmd in ('', '   ', [], ['ok', 123]):
      with self.assertRaises(ValueError):
        ProcessNode(bad_cmd)
    with self.assertRaises(TypeError):
      ProcessNode(12345)

  def test_stop_reaps_process_and_is_idempotent(self):
    log_path = os.path.join(self.temp_dir, 'sleep.log')
    node = ProcessNode([sys.executable, '-c', 'import time; time.sleep(30)'], log_file=log_path)
    node.run()
    proc = node.process
    log_fd = node.log_fd
    self.assertIsNotNone(proc)
    self.assertIsNotNone(log_fd)

    node.stop()
    self.assertIsNone(node.process)
    self.assertIsNone(node.log_fd)
    self.assertIsNone(node.id)
    self.assertIsNone(node.name)
    self.assertIsNotNone(proc.poll())
    self.assertTrue(log_fd.closed)

    # Repeated stop and __del__ must be safe no-ops.
    node.stop()
    node.__del__()

  def test_tailfile_handles_non_positive_tail_and_utf8_boundaries(self):
    log_path = os.path.join(self.temp_dir, 'utf8.log')
    lines = [f'line-{i:04d}-日本語テスト-αβγ' for i in range(400)]
    with open(log_path, 'w', encoding='utf-8') as f:
      f.write('\n'.join(lines) + '\n')

    # tail <= 0 must return empty string immediately without looping.
    self.assertEqual(ProcessNode.tailfile(log_path, 0), '')
    self.assertEqual(ProcessNode.tailfile(log_path, -1), '')
    self.assertEqual(ProcessNode.tailfile(log_path, -100), '')

    # Exact tail across multi-chunk binary reads with multi-byte UTF-8 chars.
    self.assertEqual(ProcessNode.tailfile(log_path, 1), lines[-1])
    self.assertEqual(
        ProcessNode.tailfile(log_path, 5), '\n'.join(lines[-5:])
    )
    self.assertEqual(
        ProcessNode.tailfile(log_path, 250), '\n'.join(lines[-250:])
    )
    self.assertEqual(
        ProcessNode.tailfile(log_path, 1000), '\n'.join(lines)
    )

    # Empty file returns empty string.
    empty_path = os.path.join(self.temp_dir, 'empty.log')
    open(empty_path, 'w', encoding='utf-8').close()
    self.assertEqual(ProcessNode.tailfile(empty_path, 5), '')
    self.assertEqual(ProcessNode.tailfile(empty_path, 0), '')


if __name__ == '__main__':
  unittest.main()
