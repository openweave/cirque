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
import re
import shlex
import subprocess
import sys

from cirque.connectivity.ipnamespace import IpNameSpace

_NAMESPACE_NAME_RE = re.compile(r'^[A-Za-z0-9._-]+$')


class ProcessNode:

  @staticmethod
  def tailfile(filename, tail):
    if tail <= 0:
      return ''
    chunk_size = 4096
    with open(filename, 'rb') as f:
      f.seek(0, os.SEEK_END)
      file_size = f.tell()
      if file_size == 0:
        return ''
      pos = file_size
      chunks = []
      newline_count = 0
      while pos > 0 and newline_count <= tail:
        read_size = min(chunk_size, pos)
        pos -= read_size
        f.seek(pos, os.SEEK_SET)
        data = f.read(read_size)
        chunks.append(data)
        newline_count += data.count(b'\n')
      raw = b''.join(reversed(chunks))
      if pos > 0:
        first_nl = raw.find(b'\n')
        if first_nl != -1:
          raw = raw[first_nl + 1:]
      text = raw.decode('utf-8', errors='replace')
      lines = text.splitlines()
      return '\n'.join(lines[-tail:])

  @staticmethod
  def _parse_cmd(cmd):
    if isinstance(cmd, str):
      argv = shlex.split(cmd)
      if not argv:
        raise ValueError('cmd must not be empty')
      return argv
    if isinstance(cmd, (list, tuple)):
      if not cmd or not all(isinstance(arg, str) for arg in cmd):
        raise ValueError('cmd sequence must be a non-empty sequence of strings')
      return list(cmd)
    raise TypeError(f'cmd must be a str or sequence of str, got {type(cmd)}')

  @staticmethod
  def _validate_namespace_name(namespace_name):
    if (
        not isinstance(namespace_name, str)
        or not _NAMESPACE_NAME_RE.fullmatch(namespace_name)
    ):
      raise ValueError(f'Invalid ip_namespace name: {namespace_name!r}')

  def __init__(self, cmd, log_file=None, ip_namespace=None):
    self.process = None
    self.log_fd = None
    self.raw_cmd = cmd
    self.ip_namespace = ip_namespace
    self.log_file = log_file
    self.capabilities = set()
    self._raw_argv = self._parse_cmd(cmd)
    if ip_namespace is not None:
      ns_name = getattr(ip_namespace, 'namespace_name', None)
      self._validate_namespace_name(ns_name)
      self._cmd = ['ip', 'netns', 'exec', ns_name] + list(self._raw_argv)
    else:
      self._cmd = list(self._raw_argv)
    if log_file is not None:
      self.log_fd = open(log_file, 'w', encoding='utf-8')

  def run(self):
    target_output = self.log_fd if self.log_fd is not None else sys.stdout
    self.process = subprocess.Popen(
        self._cmd, shell=False, stdout=target_output, stderr=target_output
    )

  def get_device_log(self, tail='all'):
    if self.log_file is not None:
      if self.log_fd is not None and not self.log_fd.closed:
        self.log_fd.flush()
      if tail == 'all':
        with open(self.log_file, 'r', encoding='utf-8', errors='replace') as f:
          return f.read()
      else:
        return ProcessNode.tailfile(self.log_file, tail)
    return ''

  def stop(self):
    proc = getattr(self, 'process', None)
    if proc is not None:
      self.process = None
      try:
        proc.kill()
      except ProcessLookupError:
        pass
      try:
        proc.wait(timeout=5)
      except subprocess.TimeoutExpired:
        pass
    log_fd = getattr(self, 'log_fd', None)
    if log_fd is not None:
      self.log_fd = None
      try:
        log_fd.close()
      except OSError:
        pass

  def __del__(self):
    self.stop()

  @property
  def id(self):
    if self.process is not None:
      return self.process.pid
    return None

  @property
  def name(self):
    if self.process is not None:
      return '{}:{}'.format(self.process.pid, self._raw_argv[0])
    return None
