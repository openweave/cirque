# Copyright 2021 Google LLC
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

import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from cirque.capabilities.xvnccapability import XvncCapability


@mock.patch('subprocess.Popen')
class TestXvncCapability(unittest.TestCase):

  def _check_docker_run_args(self, docker_run_args, display_id,
                              docker_display_id):
    self.assertEqual(docker_run_args['environment'],
                     [f'DISPLAY=:{docker_display_id}'])

    src_path = f'/tmp/.X11-unix/X{display_id}'
    dest_path = f'/tmp/.X11-unix/X{docker_display_id}'
    self.assertEqual(docker_run_args['volumes'], [f'{src_path}:{dest_path}'])

  # Backward compatibility alias
  _TestXvncCapability__check_docker_run_args = _check_docker_run_args

  def test_auto_assigned_display_id(self, popen):
    xvnccapability = XvncCapability(display_id=0)

    docker_run_args = xvnccapability.get_docker_run_args(None)
    display_id = xvnccapability.description['display_id']
    self._check_docker_run_args(docker_run_args, display_id, 0)

  def test_fixed_display_id(self, popen):
    xvnccapability = XvncCapability(display_id=2)

    docker_run_args = xvnccapability.get_docker_run_args(None)
    self._check_docker_run_args(docker_run_args, 2, 0)

  def test_fixed_docker_display_id(self, popen):
    xvnccapability = XvncCapability(display_id=42, docker_display_id=13)

    docker_run_args = xvnccapability.get_docker_run_args(None)
    self._check_docker_run_args(docker_run_args, 42, 13)

  def test_disable_capability_terminates_and_reaps_process(self, popen):
    proc = mock.MagicMock()
    popen.return_value = proc
    cap = XvncCapability(display_id=5)

    cap.disable_capability(None)
    proc.terminate.assert_called_once()
    proc.wait.assert_called_once_with(timeout=5)
    proc.kill.assert_not_called()

    # Repeated disable is a no-op.
    cap.disable_capability(None)
    self.assertEqual(proc.terminate.call_count, 1)

  def test_disable_capability_kills_on_wait_timeout(self, popen):
    proc = mock.MagicMock()
    proc.wait.side_effect = [subprocess.TimeoutExpired('Xvnc', 5), 0]
    popen.return_value = proc
    cap = XvncCapability(display_id=6)

    cap.disable_capability(None)
    proc.terminate.assert_called_once()
    proc.kill.assert_called_once()
    self.assertEqual(proc.wait.call_count, 2)

  def test_get_next_display_id_ignores_non_numeric_entries(self, popen):
    tmpdir = tempfile.mkdtemp(prefix='cirque_x11_test_')
    self.addCleanup(shutil.rmtree, tmpdir, ignore_errors=True)
    for name in ('Xfoo', 'Xbar', 'X12abc', 'X'):
      open(os.path.join(tmpdir, name), 'w', encoding='utf-8').close()

    with mock.patch.object(XvncCapability, 'X_SOCKET_PATH', tmpdir):
      cap_empty = XvncCapability(display_id=0)
      self.assertEqual(cap_empty.description['display_id'], 0)

      open(os.path.join(tmpdir, 'X3'), 'w', encoding='utf-8').close()
      open(os.path.join(tmpdir, 'X10'), 'w', encoding='utf-8').close()
      cap_next = XvncCapability(display_id=0)
      self.assertEqual(cap_next.description['display_id'], 11)

  def test_refuses_unauthenticated_non_localhost(self, popen):
    with self.assertRaises(ValueError):
      XvncCapability(localhost=False, display_id=2)
    with self.assertRaises(ValueError):
      XvncCapability(localhost=False, display_id=2, security_types='None')
    with self.assertRaises(ValueError):
      XvncCapability(
          localhost=False, display_id=2, security_types='VncAuth,None'
      )
    popen.assert_not_called()

    cap = XvncCapability(
        localhost=False, display_id=2, security_types='VncAuth'
    )
    self.assertFalse(cap.localhost)
    popen.assert_called_once_with(
        ['Xvnc', '--SecurityTypes=VncAuth', ':2']
    )


if __name__ == '__main__':
  unittest.main()
