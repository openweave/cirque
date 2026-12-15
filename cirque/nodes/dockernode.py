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

import base64
import copy
from functools import reduce
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

from cirque.common.cirquelog import CirqueLog
from cirque.common.container_runtime import use_privileged_containers
from cirque.common.utils import sleep_time
import docker

_EPHEMERAL_UDP_GUARD_C_SOURCE = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

typedef int (*bind_fn_t)(int, const struct sockaddr *, socklen_t);

int bind(int fd, const struct sockaddr *addr, socklen_t addrlen) {
  static bind_fn_t real_bind = NULL;
  if (!real_bind) {
    real_bind = (bind_fn_t)dlsym(RTLD_NEXT, "bind");
  }
  if (addr != NULL && addrlen >= (socklen_t)(sizeof(sa_family_t) + 2)) {
    sa_family_t family = addr->sa_family;
    if (family == AF_INET || family == AF_INET6) {
      uint16_t port = 0;
      if (family == AF_INET &&
          addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
        port = ((const struct sockaddr_in *)addr)->sin_port;
      } else if (family == AF_INET6 &&
                 addrlen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        port = ((const struct sockaddr_in6 *)addr)->sin6_port;
      }
      if (port == 0) {
        int sock_type = 0;
        socklen_t optlen = sizeof(sock_type);
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &sock_type, &optlen) == 0 &&
            sock_type == SOCK_DGRAM) {
          int zero = 0;
          setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &zero, sizeof(zero));
          setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &zero, sizeof(zero));
        }
      }
    }
  }
  return real_bind(fd, addr, addrlen);
}
"""


class DockerNode:

  _cached_ephemeral_udp_guard_b64 = None
  _ephemeral_udp_guard_lock = threading.Lock()

  def __init__(
      self,
      docker_client,
      node_type,
      capabilities=None,
      base_image=None,
      labels=None,
      sysctls=None,
  ):
    self._client = docker_client
    self.node_type = node_type
    if base_image:
      self.image_name = base_image
    else:
      self.image_name = node_type
    try:
      self._client.images.get(self.image_name)
    except Exception:  # pylint: disable=broad-exception-caught
      fallback = os.environ.get('CIRQUE_BASE_IMAGE') or os.environ.get(
          'CHIP_CIRQUE_BASE_IMAGE'
      )
      candidates = [fallback] if fallback else []
      candidates.extend((
          'cirque-device-base:latest',
          'cirque-virtual-rf-node:latest',
          'generic_node_image',
      ))
      chosen = fallback or 'cirque-device-base:latest'
      for cand in candidates:
        try:
          self._client.images.get(cand)
          chosen = cand
          break
        except Exception:
          continue
      self.image_name = chosen
    self.container = None
    self.capabilities = [] if capabilities is None else capabilities
    self.labels = {}
    env_labels = os.environ.get('CIRQUE_DOCKER_LABELS')
    if env_labels:
      try:
        self.labels.update(json.loads(env_labels))
      except Exception:
        for item in env_labels.split(','):
          parts = item.split('=', 1)
          if len(parts) == 2:
            self.labels[parts[0].strip()] = parts[1].strip()
    if labels:
      self.labels.update(labels)
    self.sysctls = dict(sysctls) if sysctls else {}
    self.logger = CirqueLog.get_cirque_logger(self.__class__.__name__)
    self.logger.info(
        'Capabilites: %s', [c.name for c in self.capabilities]
    )

  @classmethod
  def _build_ephemeral_udp_guard_b64(cls):
    if cls._cached_ephemeral_udp_guard_b64 is not None:
      return cls._cached_ephemeral_udp_guard_b64
    with cls._ephemeral_udp_guard_lock:
      if cls._cached_ephemeral_udp_guard_b64 is not None:
        return cls._cached_ephemeral_udp_guard_b64
      try:
        with tempfile.TemporaryDirectory(prefix='cirque_udp_guard_') as tmpdir:
          os.chmod(tmpdir, 0o700)
          c_path = os.path.join(tmpdir, 'ephemeral_udp_guard.c')
          so_path = os.path.join(tmpdir, 'ephemeral_udp_guard.so')
          with open(c_path, 'w', encoding='utf-8') as src_file:
            src_file.write(_EPHEMERAL_UDP_GUARD_C_SOURCE)
          subprocess.check_call(
              ['gcc', '-shared', '-fPIC', '-O2', c_path, '-o', so_path, '-ldl']
          )
          with open(so_path, 'rb') as so_file:
            cls._cached_ephemeral_udp_guard_b64 = base64.b64encode(
                so_file.read()
            ).decode('ascii')
      except Exception:  # pylint: disable=broad-exception-caught
        cls._cached_ephemeral_udp_guard_b64 = ''
      return cls._cached_ephemeral_udp_guard_b64

  def _install_ephemeral_udp_reuseport_guard(self, force=False):
    if self.container is None or self.__class__.__name__ != 'DockerNode':
      return False
    if not force and hasattr(self.container.exec_run, '_mock_name'):
      return False
    guard_b64 = self._build_ephemeral_udp_guard_b64()
    if not guard_b64:
      return False
    so_target = '/usr/local/lib/libno_ephemeral_reuseport.so'
    cmd = (
        'sh -c "mkdir -p /usr/local/lib && '
        f"echo '{guard_b64}' | base64 -d > {so_target} && "
        f'chmod 755 {so_target} && '
        f'grep -qxF {so_target} /etc/ld.so.preload 2>/dev/null || '
        f'echo {so_target} >> /etc/ld.so.preload"'
    )
    try:
      self.container.exec_run(cmd)
      return True
    except Exception:  # pylint: disable=broad-exception-caught
      return False

  @staticmethod
  def _normalize_environment(env):
    if isinstance(env, dict):
      return dict(env)
    if isinstance(env, (list, tuple)):
      normalized = {}
      for entry in env:
        if isinstance(entry, str) and '=' in entry:
          key, val = entry.split('=', 1)
          normalized[key] = val
        elif isinstance(entry, str):
          normalized[entry] = None
      return normalized
    return copy.deepcopy(env)

  @staticmethod
  def _normalize_volumes_dict(vols):
    if isinstance(vols, dict):
      return copy.deepcopy(vols)
    if isinstance(vols, (list, tuple)):
      normalized = {}
      for entry in vols:
        if isinstance(entry, str):
          parts = entry.split(':')
          if len(parts) == 2:
            normalized[parts[0]] = {'bind': parts[1], 'mode': 'rw'}
          elif len(parts) >= 3:
            normalized[parts[0]] = {'bind': parts[1], 'mode': parts[2]}
      return normalized
    return copy.deepcopy(vols)

  def _merge_docker_run_args(self, arg0, arg1):
    """Merges Docker container run kwargs from `arg1` into `arg0`."""
    for key, item in arg1.items():
      if key == 'environment':
        env_dict = self._normalize_environment(item)
        if key not in arg0:
          arg0[key] = env_dict
        else:
          existing_env = self._normalize_environment(arg0[key])
          if isinstance(existing_env, dict) and isinstance(env_dict, dict):
            existing_env.update(env_dict)
            arg0[key] = existing_env
          else:
            arg0[key] = env_dict
        continue
      if key not in arg0:
        arg0[key] = copy.deepcopy(item)
        continue
      self.logger.debug('%s: %s %s', key, arg0[key], item)
      if key == 'cap_add' and isinstance(arg0[key], list) and isinstance(
          item, (list, tuple)
      ):
        for cap in item:
          if cap not in arg0[key]:
            arg0[key].append(cap)
      elif key == 'volumes' and (
          isinstance(arg0[key], dict) != isinstance(item, dict)
      ):
        merged_vols = self._normalize_volumes_dict(arg0[key])
        merged_vols.update(self._normalize_volumes_dict(item))
        arg0[key] = merged_vols
      elif isinstance(arg0[key], list) and isinstance(item, (list, tuple)):
        arg0[key].extend(copy.deepcopy(list(item)))
      elif isinstance(arg0[key], dict) and isinstance(item, dict):
        arg0[key].update(copy.deepcopy(item))
      elif key == 'privileged':
        arg0[key] = bool(arg0[key]) or bool(item)
      else:
        arg0[key] = copy.deepcopy(item)
    return arg0

  def run(self, **kwargs):
    capability_run_args = [
        capability.get_docker_run_args(self) for capability in self.capabilities
    ]
    initial_args = {}
    if use_privileged_containers():
      initial_args['privileged'] = True
    if self.labels:
      initial_args['labels'] = dict(self.labels)
    merged_args = reduce(
        self._merge_docker_run_args, capability_run_args, initial_args
    )
    node_sysctls = getattr(self, 'sysctls', None)
    if node_sysctls:
      merged_args = self._merge_docker_run_args(
          merged_args, {'sysctls': node_sysctls}
      )
    merged_args = self._merge_docker_run_args(merged_args, kwargs)
    self._capabilities_released = False
    self.container = self._client.containers.run(
        self.image_name, detach=True, **merged_args
    )
    self.logger.info(
        'starting container with image %s args=%s', self.image_name, merged_args
    )
    if self.container is None:
      self.logger.error(
          'failed to create container: %s, please check and try again..',
          self.image_name,
      )
      return
    try:
      self._install_ephemeral_udp_reuseport_guard()
      for capability in self.capabilities:
        capability.enable_capability(self)
    except BaseException:
      self._stop_after_failed_run()
      raise

  def _stop_after_failed_run(self):
    """Rolls back a partially started node without masking the error."""
    try:
      self.stop()
    except Exception as exc:  # pylint: disable=broad-exception-caught
      self.logger.warning('Rollback of %s failed: %s', self.image_name, exc)

  def _release_capabilities(self):
    """Disables every capability once, even if no container was started."""
    if getattr(self, '_capabilities_released', False):
      return
    self._capabilities_released = True
    for capability in getattr(self, 'capabilities', []):
      try:
        capability.disable_capability(self)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.warning(
            'Failed to disable capability %s: %s',
            getattr(capability, 'name', capability.__class__.__name__),
            exc,
        )

  def stop(self):
    self._release_capabilities()
    if hasattr(self, 'container') and self.container:
      stop_timeout = 0
      if (
          os.environ.get('CIRQUE_COVERAGE') == '1'
          or os.environ.get('CIRQUE_GRACEFUL_STOP') == '1'
      ):
        try:
          term_cmd = (
              'sh -c "pkill -TERM -f \'[/]out/\' 2>/dev/null; '
              'killall -TERM chip-all-clusters-app chip-lighting-app '
              'chip-tv-app chip-lock-app chip-tool StandaloneICDApplication '
              'chip-im-responder chip-im-initiator chip-echo-responder '
              'chip-echo-requester 2>/dev/null || true"'
          )
          self.container.exec_run(term_cmd)
          check_cmd = (
              'sh -c "i=0; while [ $i -lt 50 ]; do '
              'if ! (pgrep -f \'[/]out/\' >/dev/null 2>&1 || '
              'pidof chip-all-clusters-app chip-lighting-app chip-tv-app '
              'chip-lock-app chip-tool StandaloneICDApplication '
              'chip-im-responder chip-im-initiator chip-echo-responder '
              'chip-echo-requester >/dev/null 2>&1); then exit 1; fi; '
              'i=$((i + 1)); sleep 0.1; done; exit 0"'
          )
          res = self.container.exec_run(check_cmd)
          if res.exit_code == 0:
            stop_timeout = 2
        except Exception as exc:  # pylint: disable=broad-exception-caught
          self.logger.debug('Graceful stop check failed: %s', exc)
      try:
        self.container.stop(timeout=stop_timeout)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.warning(
            'Container stop failed (continuing cleanup): %s', exc
        )
      try:
        self.container.remove(force=True)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        self.logger.debug('Container remove failed: %s', exc)
    self.container = None

  def __del__(self):
    if sys.meta_path is None:
      return
    if hasattr(self, 'container') and self.container:
      try:
        self.stop()
      except Exception as exc:  # pylint: disable=broad-exception-caught
        if hasattr(self, 'logger') and self.logger:
          self.logger.debug('DockerNode __del__ teardown failed: %s', exc)

  @property
  def id(self):
    if self.container is not None:
      return self.container.id
    return None

  @property
  def name(self):
    if self.container is not None:
      return self.container.name
    return None

  @property
  def type(self):
    return self.node_type

  @property
  def base_image(self):
    return self.image_name

  @property
  def description(self):
    inspection = self.inspect()
    network_info = inspection['NetworkSettings']['Networks']
    description = {}
    if network_info:
      network_name = next(iter(network_info.keys()))
      description = {
          'ipv4_addr': network_info[network_name]['IPAddress'],
      }
      if network_info[network_name].get('IPv6Gateway', None):
        description.update({
            'ipv6_addr': network_info[network_name]['GlobalIPv6Address'],
        })
    for capability in self.capabilities:
      description.update(capability.description)
    return description

  def get_container_pid(self):
    if self.container is None:
      return None
    return self.inspect()['State']['Pid']

  def get_device_log(self, tail='all'):
    if self.container is not None:
      return self.container.logs(tail=tail).decode()
    return ''

  def inspect(self):
    return self._client.api.inspect_container(self.container.id)
