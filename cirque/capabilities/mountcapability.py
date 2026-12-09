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

from cirque.capabilities.basecapability import BaseCapability
from cirque.capabilities.hostpath import canonical_host_path
from cirque.capabilities.hostpath import check_mount_spec
from cirque.common.container_runtime import use_privileged_containers


class MountCapability(BaseCapability):

  @staticmethod
  def _validate_mount_pair(host_path, target_path):
    """Returns `(canonical_host_path, target_path)` or raises ValueError."""
    check_mount_spec(target_path, 'mount target_path')
    return canonical_host_path(host_path, 'mount host_path'), target_path

  def __init__(self, mount_pairs, privileged=False):
    self.mount_pairs = [
        self._validate_mount_pair(host_path, target_path)
        for host_path, target_path in mount_pairs
    ]
    self.privileged = bool(privileged)

  @property
  def name(self):
    return 'Mount'

  def get_docker_run_args(self, docker_node):
    volumes = []
    for host_path, target_path in self.mount_pairs:
      # Re-resolve right before handing the spec to Docker and mount the
      # resolved path, never a caller-supplied symlink.
      host_path, target_path = self._validate_mount_pair(host_path, target_path)
      volumes.append('{}:{}'.format(host_path, target_path))
    args = {'volumes': volumes}
    if self.privileged or use_privileged_containers():
      args['privileged'] = True
    return args

  @property
  def description(self):
    return {
        'mount_pairs': self.mount_pairs,
    }
