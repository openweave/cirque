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

import glob
import os
import re
import subprocess
from threading import Lock

from cirque.capabilities.basecapability import BaseCapability

_SECURITY_TYPES_RE = re.compile(r'^[A-Za-z0-9,_+-]+$')


class XvncCapability(BaseCapability):
  X_SOCKET_PATH = '/tmp/.X11-unix'
  _DISPLAY_ID_LOCK = Lock()

  @staticmethod
  def _has_none_security_type(security_types):
    if security_types is None:
      return True
    tokens = [tok.strip().lower() for tok in str(security_types).split(',')]
    return any(tok in ('', 'none') for tok in tokens)

  def __init__(
      self,
      localhost=True,
      display_id=0,
      docker_display_id=0,
      security_types=None,
  ):
    if display_id < 0 or docker_display_id < 0:
      raise ValueError(
          f'Invalid display IDs: display_id={display_id}, '
          f'docker_display_id={docker_display_id}'
      )
    if security_types is None:
      security_types = 'None' if localhost else None
    if not localhost and self._has_none_security_type(security_types):
      raise ValueError(
          'Refusing unauthenticated Xvnc (--SecurityTypes=None) when '
          'localhost=False; set localhost=True or specify explicit '
          'security_types.'
      )
    if (
        not isinstance(security_types, str)
        or not _SECURITY_TYPES_RE.fullmatch(security_types)
    ):
      raise ValueError(f'Invalid Xvnc security_types: {security_types!r}')
    self.localhost = bool(localhost)
    self.security_types = security_types
    self.__display_id = display_id
    self.__docker_display_id = docker_display_id
    self.__xvnc_process = None
    self._launch_xvnc_server()

  def _launch_xvnc_server(self):
    if not self.localhost and self._has_none_security_type(self.security_types):
      raise ValueError(
          'Refusing unauthenticated Xvnc (--SecurityTypes=None) when '
          'localhost=False.'
      )
    xvnc_args = ['Xvnc', f'--SecurityTypes={self.security_types}']
    if self.__display_id == 0:
      self.__display_id = self._get_next_display_id()
    if self.localhost:
      xvnc_args.append('-localhost')
    xvnc_args.append(':{}'.format(self.__display_id))
    self.__xvnc_process = subprocess.Popen(xvnc_args)

  def _get_next_display_id(self):
    with self._DISPLAY_ID_LOCK:
      if not os.path.exists(self.X_SOCKET_PATH):
        return 0
      x_server_ids = [
          int(os.path.basename(f)[1:])
          for f in glob.glob(os.path.join(self.X_SOCKET_PATH, 'X*'))
          if os.path.basename(f)[1:].isdigit()
      ]
      if not x_server_ids:
        return 0
      return max(x_server_ids) + 1

  # Backward compatibility aliases for double-underscore methods
  _XvncCapability__launch_xvnc_server = _launch_xvnc_server
  _XvncCapability__get_next_display_id = _get_next_display_id

  @property
  def name(self):
    return 'Xvnc'

  @property
  def description(self):
    return {
        'localhost': self.localhost,
        'display_id': self.__display_id,
    }

  def get_docker_run_args(self, dockernode):
    return {
        'environment': ['DISPLAY=:{}'.format(self.__docker_display_id)],
        'volumes': [
            '{}/X{}:{}/X{}'.format(self.X_SOCKET_PATH, self.__display_id,
                                   self.X_SOCKET_PATH, self.__docker_display_id)
        ]
    }

  def enable_capability(self, docker_node):
    pass

  def disable_capability(self, docker_node):
    proc = self.__xvnc_process
    if proc is not None:
      self.__xvnc_process = None
      try:
        proc.terminate()
      except ProcessLookupError:
        pass
      try:
        proc.wait(timeout=5)
      except subprocess.TimeoutExpired:
        try:
          proc.kill()
        except ProcessLookupError:
          pass
        proc.wait(timeout=5)
