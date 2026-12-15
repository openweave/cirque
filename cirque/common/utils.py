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
import shlex
import subprocess
import time

_INVALID_NETNS_RE = re.compile(r'[\s\x00-\x1f\x7f;|&`$<>()\'\"\\/*?\[\]{}!#]')


class Return:

  def __init__(self, returncode, stdout, stderr):
    self.returncode = returncode
    self.stdout = stdout
    self.stderr = stderr


def sleep_time(logger, seconds, reason=None):
  if reason:
    reason = 'for ' + reason
  logger.debug('sleeps %ss %s', seconds, reason)
  time.sleep(seconds)


def _validate_namespace(namespace):
  """Validates a Linux network namespace name against injection characters."""
  if namespace is None or namespace == '':
    return None
  if not isinstance(namespace, str):
    raise TypeError(
        f'namespace must be a str or None, got {type(namespace).__name__}'
    )
  if (
      namespace in ('.', '..')
      or namespace.startswith('-')
      or _INVALID_NETNS_RE.search(namespace)
  ):
    raise ValueError(f'Invalid network namespace: {namespace!r}')
  return namespace


def _split_pipeline_command(command):
  """Splits a shell-like pipeline string into per-stage argv lists."""
  lexer = shlex.shlex(command, posix=True, punctuation_chars='|')
  lexer.whitespace_split = True
  tokens = list(lexer)
  if not tokens:
    raise ValueError('command must not be empty')
  stages = []
  current = []
  for tok in tokens:
    if tok == '|':
      if not current:
        raise ValueError(f'Empty pipeline stage in command: {command!r}')
      stages.append(current)
      current = []
    elif tok.startswith('|') and set(tok) == {'|'}:
      raise ValueError(
          f'Unsupported shell operator {tok!r} in command: {command!r}'
      )
    else:
      current.append(tok)
  if not current:
    raise ValueError(f'Empty pipeline stage in command: {command!r}')
  stages.append(current)
  return stages


def _has_netns_exec_prefix(argv):
  return len(argv) >= 3 and argv[:3] == ['ip', 'netns', 'exec']


def host_run(logger,
             command,
             namespace=None,
             stdin=None,
             stdout=subprocess.PIPE,
             stderr=subprocess.PIPE):
  validated_ns = _validate_namespace(namespace)

  if isinstance(command, (list, tuple)):
    argv = list(command)
    if not argv:
      raise ValueError('command must not be empty')
    if not all(isinstance(arg, str) for arg in argv):
      raise TypeError('command sequence elements must all be str')
    if validated_ns and not _has_netns_exec_prefix(argv):
      argv = ['ip', 'netns', 'exec', validated_ns] + argv
    stages = [argv]
    logger.debug('CMD RUN: %s', argv)
  elif isinstance(command, str):
    stages = _split_pipeline_command(command)
    if validated_ns and not _has_netns_exec_prefix(stages[0]):
      stages[0] = ['ip', 'netns', 'exec', validated_ns] + stages[0]
    logger.debug('CMD RUN: %s', stages)
  else:
    logger.error(
        'unable to parse desired commands..Supporting only list, tuple, or str!'
    )
    raise TypeError(
        'command must be a str, list, or tuple of str, '
        f'got {type(command).__name__}'
    )

  processes = []
  try:
    for idx, stage_argv in enumerate(stages):
      is_last = idx == len(stages) - 1
      stage_stdin = stdin if idx == 0 else processes[-1].stdout
      stage_stdout = stdout if is_last else subprocess.PIPE
      proc = subprocess.Popen(
          stage_argv,
          stdin=stage_stdin,
          stdout=stage_stdout,
          stderr=stderr,
      )
      if idx > 0 and processes[-1].stdout is not None:
        processes[-1].stdout.close()
      processes.append(proc)
    out, err = processes[-1].communicate()
    returncode = processes[-1].returncode
  except BaseException:
    for proc in processes:
      if proc.stdout is not None and not proc.stdout.closed:
        proc.stdout.close()
      if proc.stderr is not None and not proc.stderr.closed:
        proc.stderr.close()
      if proc.poll() is None:
        proc.terminate()
      proc.wait()
    raise
  else:
    for proc in processes[:-1]:
      if proc.stderr is not None and not proc.stderr.closed:
        try:
          proc.stderr.read()
        finally:
          proc.stderr.close()
      proc.wait()

  logger.debug('CMD RESULT: \n'
               'ReturnCode: %s,\nStdout: %s,\nStderr: %s',
               returncode, out, err)

  return Return(returncode, out, err)


def netns_run(logger,
              command,
              namespace,
              stdin=None,
              stdout=subprocess.PIPE,
              stderr=subprocess.PIPE):
  return host_run(logger, command, namespace, stdin, stdout, stderr)


def manipulate_iptable_src_dst_rule(
    logger, src, dst, action, add=True, rootless_netns=False
):
  manipulate_action = '-I' if add else '-D'
  if rootless_netns:
    cmd = [
        'podman', 'unshare', '--rootless-netns',
        'iptables', manipulate_action, 'FORWARD',
        '-s', src, '-d', dst, '-j', action,
    ]
    ret = host_run(logger, cmd)
    if ret.returncode != 0:
      logger.debug('Failed to update rootless-netns iptables rule %s',
                   ' '.join(cmd))
    return
  chain = 'DOCKER-USER'
  ret = host_run(logger, ['iptables', '-L', 'DOCKER-USER'])
  if b'No chain/target/match by that name' in ret.stderr:
    chain = 'INPUT'
  cmd = [
      'iptables', manipulate_action, chain, '-s', src, '-d', dst, '-j', action
  ]
  ret = host_run(logger, cmd)
  if ret.returncode != 0:
    op = 'add' if add else 'delete'
    logger.error('Failed to %s iptables rule %s', op, ' '.join(cmd))
