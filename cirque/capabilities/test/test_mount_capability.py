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

import os
import shutil
import tempfile
import unittest

from cirque.capabilities.mountcapability import MountCapability


class TestMountCapability(unittest.TestCase):

  def test_mount_capability(self):
    mountcapability = MountCapability([('aaa', 'bbb')])
    self.assertEqual(mountcapability.name, 'Mount')
    args = mountcapability.get_docker_run_args(None)
    self.assertIn('volumes', args)
    self.assertEqual('aaa:bbb', args['volumes'][0])
    self.assertNotIn('privileged', args)

  def test_mount_capability_explicit_privileged_opt_in(self):
    cap = MountCapability([('/tmp/safe_dir', '/mnt/safe_dir')], privileged=True)
    args = cap.get_docker_run_args(None)
    self.assertTrue(args.get('privileged'))

  def test_rejects_colon_bind_option_injection(self):
    for bad_pair in (
        ('/tmp/a:rw', '/mnt/a'),
        ('/tmp/a', '/mnt/a:ro'),
        ('', '/mnt/a'),
        ('/tmp/a', ''),
        ('/tmp/a\n/etc', '/mnt/a'),
    ):
      with self.assertRaises(ValueError):
        MountCapability([bad_pair])

  def test_rejects_dangerous_host_roots_and_symlinks(self):
    dangerous_hosts = (
        '/',
        '//',
        '/tmp/..',
        '/etc',
        '/etc/passwd',
        '/var/run/docker.sock',
        '/run/docker.sock',
        '/proc',
        '/proc/1',
        '/sys',
        '/sys/kernel',
    )
    for host_path in dangerous_hosts:
      with self.assertRaises(ValueError, msg=f'Should reject {host_path!r}'):
        MountCapability([(host_path, '/mnt/target')])

    tmpdir = tempfile.mkdtemp(prefix='cirque_mount_test_')
    self.addCleanup(shutil.rmtree, tmpdir, ignore_errors=True)
    etc_link = os.path.join(tmpdir, 'etc_link')
    os.symlink('/etc', etc_link)
    with self.assertRaises(ValueError):
      MountCapability([(etc_link, '/mnt/target')])


if __name__ == '__main__':
  unittest.main()
