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

from cirque.capabilities.basecapability import BaseCapability

_BLOCKED_HOST_ROOTS = (
    '/etc',
    '/proc',
    '/sys',
    '/var/run/docker.sock',
    '/run/docker.sock',
)


def _normalize_posix_path(path):
  normalized = os.path.normpath(path)
  if normalized.startswith('//'):
    normalized = '/' + normalized.lstrip('/')
  return normalized


class MountCapability(BaseCapability):

  @staticmethod
  def _validate_mount_pair(host_path, target_path):
    for label, value in (
        ('host_path', host_path),
        ('target_path', target_path),
    ):
      if (
          not isinstance(value, str)
          or not value
          or ':' in value
          or '\x00' in value
          or '\r' in value
          or '\n' in value
      ):
        raise ValueError(f'Invalid mount {label}: {value!r}')

    candidates = [_normalize_posix_path(os.path.realpath(host_path))]
    if os.path.isabs(host_path):
      candidates.append(_normalize_posix_path(host_path))

    for candidate in candidates:
      if candidate == '/':
        raise ValueError(f'Refusing dangerous host mount path: {host_path!r}')
      for root in _BLOCKED_HOST_ROOTS:
        if candidate == root or candidate.startswith(root + '/'):
          raise ValueError(
              f'Refusing dangerous host mount path: {host_path!r}'
          )

  def __init__(self, mount_pairs, privileged=False):
    validated_pairs = []
    for host_path, target_path in mount_pairs:
      self._validate_mount_pair(host_path, target_path)
      validated_pairs.append((host_path, target_path))
    self.mount_pairs = validated_pairs
    self.privileged = bool(privileged)

  @property
  def name(self):
    return 'Mount'

  def get_docker_run_args(self, docker_node):
    volumes = []
    for host_path, target_path in self.mount_pairs:
      self._validate_mount_pair(host_path, target_path)
      volumes.append('{}:{}'.format(host_path, target_path))
    args = {'volumes': volumes}
    if self.privileged:
      args['privileged'] = True
    return args

  @property
  def description(self):
    return {
        'mount_pairs': self.mount_pairs,
    }
