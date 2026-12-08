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

import re

from cirque.capabilities.basecapability import BaseCapability

_DAEMON_NAME_RE = re.compile(r'^[A-Za-z0-9._-]+$')


class WeaveCapability(BaseCapability):

  @staticmethod
  def _validate_mount_path(path, label):
    if (
        not isinstance(path, str)
        or not path
        or ':' in path
        or '\x00' in path
        or '\r' in path
        or '\n' in path
    ):
      raise ValueError(f'Invalid Weave {label}: {path!r}')

  @staticmethod
  def _validate_daemon(daemon):
    if not isinstance(daemon, str) or not _DAEMON_NAME_RE.fullmatch(daemon):
      raise ValueError(f'Invalid Weave daemon name: {daemon!r}')

  def __init__(self, cert_path, cert_target_path=None, daemon='nldaemon'):
    self._validate_mount_path(cert_path, 'cert_path')
    resolved_target = (
        cert_target_path
        if cert_target_path
        else '/mnt/stateful_partition/nestlabs/device_provisioning.config'
    )
    self._validate_mount_path(resolved_target, 'cert_target_path')
    self._validate_daemon(daemon)
    self.cert_path = cert_path
    self.cert_target_path = resolved_target
    self.daemon = daemon

  @property
  def name(self):
    return 'Weave'

  def get_docker_run_args(self, docker_node):
    self._validate_mount_path(self.cert_path, 'cert_path')
    self._validate_mount_path(self.cert_target_path, 'cert_target_path')
    return {
        'volumes': ['{}:{}'.format(self.cert_path, self.cert_target_path)],
        'sysctls': {
            'net.ipv6.conf.all.disable_ipv6': 0,
            'net.ipv4.conf.all.forwarding': 1,
            'net.ipv6.conf.all.forwarding': 1,
        },
        'privileged': True,
    }

  def disable_capability(self, docker_node):
    self._validate_daemon(self.daemon)
    container = getattr(docker_node, 'container', None)
    if container is not None:
      container.exec_run(['killall', self.daemon])

  @property
  def description(self):
    return {
        'config': self.cert_path,
        'target_path': self.cert_target_path,
    }
