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
from cirque.capabilities.weavecapability import WeaveCapability


class TestMountCapability(unittest.TestCase):

  def test_mount_capability(self):
    mountcapability = MountCapability([('aaa', 'bbb')])
    self.assertEqual(mountcapability.name, 'Mount')
    args = mountcapability.get_docker_run_args(None)
    self.assertIn('volumes', args)
    self.assertEqual(
        '{}:bbb'.format(os.path.realpath(os.path.abspath('aaa'))),
        args['volumes'][0],
    )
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


def _accepted(capability_cls, *args):
  """Returns True if constructing and rendering the capability succeeds."""
  try:
    capability_cls(*args).get_docker_run_args(None)
  except ValueError:
    return False
  return True


class TestHostMountPathHardening(unittest.TestCase):
  """Regression tests for host bind-mount denylist bypasses."""

  def setUp(self):
    super().setUp()
    self.tmpdir = os.path.realpath(
        tempfile.mkdtemp(prefix='cirque_mount_hardening_')
    )
    self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)

  def test_rejects_ancestors_of_blocked_roots_and_device_dirs(self):
    # Each of these either contains the Docker socket (/var, /run, /var/run)
    # or exposes host devices or credentials.
    accepted = []
    for host_path in (
        '/var',
        '/var/',
        '/var/run',
        '/run',
        '/run/',
        '/dev',
        '/dev/sda',
        '/boot',
        '/root',
        '/root/.ssh',
        '/tmp/../var/run',
    ):
      if _accepted(MountCapability, [(host_path, '/mnt/target')]):
        accepted.append(host_path)
    self.assertEqual(accepted, [], 'Dangerous host mounts were accepted')

  def test_rejects_symlinks_to_blocked_roots_and_their_ancestors(self):
    accepted = []
    for name, target in (
        ('var_run_link', '/var/run'),
        ('run_link', '/run'),
        ('var_link', '/var'),
        ('dev_link', '/dev'),
        ('root_link', '/'),
    ):
      link = os.path.join(self.tmpdir, name)
      os.symlink(target, link)
      if _accepted(MountCapability, [(link, '/mnt/target')]):
        accepted.append(f'{name} -> {target}')
    self.assertEqual(accepted, [], 'Symlinked dangerous mounts were accepted')

  def test_mounts_canonical_path_not_raw_symlink(self):
    real_dir = os.path.join(self.tmpdir, 'real')
    os.mkdir(real_dir)
    link = os.path.join(self.tmpdir, 'link')
    os.symlink(real_dir, link)
    cap = MountCapability([(link, '/mnt/target')])
    self.assertEqual(
        cap.get_docker_run_args(None)['volumes'], [f'{real_dir}:/mnt/target']
    )
    self.assertEqual(
        cap.description['mount_pairs'], [(real_dir, '/mnt/target')]
    )

    # Repointing the symlink after validation must not change what is mounted.
    os.unlink(link)
    os.symlink('/etc', link)
    self.assertEqual(
        cap.get_docker_run_args(None)['volumes'], [f'{real_dir}:/mnt/target']
    )

  def test_relative_host_path_is_mounted_as_absolute_path(self):
    cap = MountCapability([('relative_dir', '/mnt/target')])
    expected = os.path.realpath(os.path.abspath('relative_dir'))
    self.assertEqual(
        cap.get_docker_run_args(None)['volumes'], [f'{expected}:/mnt/target']
    )

  def test_allows_ordinary_host_directories(self):
    for host_path in (self.tmpdir, '/var/lib/cirque_data', '/opt/cirque'):
      cap = MountCapability([(host_path, '/mnt/target')])
      self.assertEqual(
          cap.get_docker_run_args(None)['volumes'],
          [f'{os.path.realpath(host_path)}:/mnt/target'],
      )


class TestWeaveCertPathHardening(unittest.TestCase):
  """WeaveCapability mounts cert_path into a privileged container."""

  def setUp(self):
    super().setUp()
    self.tmpdir = os.path.realpath(
        tempfile.mkdtemp(prefix='cirque_weave_hardening_')
    )
    self.addCleanup(shutil.rmtree, self.tmpdir, ignore_errors=True)
    self.cert = os.path.join(self.tmpdir, 'device_provisioning.config')
    with open(self.cert, 'w', encoding='utf-8') as f:
      f.write('cert')

  def test_rejects_docker_socket_and_blocked_roots(self):
    accepted = []
    for cert_path in (
        '/var/run/docker.sock',
        '/run/docker.sock',
        '/etc/passwd',
        '/',
        '/proc/self/environ',
        '/dev/null',
    ):
      if _accepted(WeaveCapability, cert_path):
        accepted.append(cert_path)
    self.assertEqual(accepted, [], 'Dangerous Weave cert paths were accepted')

  def test_rejects_directories_and_missing_files(self):
    accepted = [
        path
        for path in (self.tmpdir, os.path.join(self.tmpdir, 'missing.config'))
        if _accepted(WeaveCapability, path)
    ]
    self.assertEqual(accepted, [], 'Non-regular Weave cert paths were accepted')

  def test_rejects_symlink_to_docker_socket_name(self):
    link = os.path.join(self.tmpdir, 'cert_link')
    os.symlink('/var/run/docker.sock', link)
    with self.assertRaises(ValueError):
      WeaveCapability(link)

  def test_mounts_canonical_regular_file_and_stays_privileged(self):
    link = os.path.join(self.tmpdir, 'cert_link')
    os.symlink(self.cert, link)
    cap = WeaveCapability(link, '/mnt/config')
    args = cap.get_docker_run_args(None)
    self.assertEqual(args['volumes'], [f'{self.cert}:/mnt/config'])
    self.assertEqual(args['cap_add'], ['NET_ADMIN'])
    self.assertNotIn('privileged', args)
    self.assertEqual(cap.description['config'], self.cert)

    priv_cap = WeaveCapability(link, '/mnt/config', privileged=True)
    self.assertTrue(priv_cap.get_docker_run_args(None)['privileged'])


if __name__ == '__main__':
  unittest.main()
