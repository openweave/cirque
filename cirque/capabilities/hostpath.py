# Copyright 2026 Google LLC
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
"""Validation for host paths that get bind-mounted into device containers."""

import os

# Host paths that are never bind-mounted into a device container. They expose
# the Docker daemon socket (/run, /var/run), host devices (/dev), kernel state
# (/proc, /sys), or host configuration and credentials (/boot, /etc, /root).
# Ancestors of these paths are refused as well, because mounting a parent
# directory exposes everything below it.
BLOCKED_HOST_ROOTS = (
    '/boot',
    '/dev',
    '/etc',
    '/proc',
    '/root',
    '/run',
    '/sys',
    '/var/run',
)

_FORBIDDEN_CHARS = (':', '\x00', '\r', '\n')


def check_mount_spec(value, label):
  """Rejects values that would corrupt a Docker `host:target` volume spec.

  Args:
    value: Path string placed on either side of the volume spec.
    label: Name of the value, used in the error message.

  Raises:
    ValueError: If `value` is not a non-empty string, or contains ':' (which
      would inject bind options) or NUL, CR or LF characters.
  """
  if (
      not isinstance(value, str)
      or not value
      or any(ch in value for ch in _FORBIDDEN_CHARS)
  ):
    raise ValueError(f'Invalid {label}: {value!r}')


def _normalize(path):
  normalized = os.path.normpath(path)
  if normalized.startswith('//'):
    normalized = '/' + normalized.lstrip('/')
  return normalized


def _blocked_roots():
  roots = set()
  for root in BLOCKED_HOST_ROOTS:
    roots.add(root)
    # /var/run is usually a symlink to /run; match both spellings.
    roots.add(_normalize(os.path.realpath(root)))
  return roots


def _is_blocked(path, roots):
  if path == '/':
    return True
  for root in roots:
    if path == root or path.startswith(root + '/'):
      return True
    if root.startswith(path + '/'):
      return True
  return False


def canonical_host_path(host_path, label='host_path'):
  """Validates a host bind-mount source and returns its canonical path.

  The path is made absolute and fully resolved, so relative paths and symlinks
  are checked (and later mounted) as the real directory or file they name.

  Args:
    host_path: Host path requested for a bind mount.
    label: Name of the value, used in error messages.

  Returns:
    The absolute, symlink-free path that callers must hand to Docker.

  Raises:
    ValueError: If the path is malformed, is `/`, is or is below a blocked
      root, or is an ancestor of a blocked root.
  """
  check_mount_spec(host_path, label)
  absolute = _normalize(os.path.abspath(host_path))
  canonical = _normalize(os.path.realpath(absolute))
  check_mount_spec(canonical, label)
  roots = _blocked_roots()
  for candidate in (absolute, canonical):
    if _is_blocked(candidate, roots):
      raise ValueError(f'Refusing dangerous host mount {label}: {host_path!r}')
  return canonical


def canonical_host_file(host_path, label='host_path'):
  """Like canonical_host_path(), but also requires an existing regular file.

  Args:
    host_path: Host file requested for a bind mount.
    label: Name of the value, used in error messages.

  Returns:
    The absolute, symlink-free path of the file.

  Raises:
    ValueError: If canonical_host_path() rejects the path, or it does not name
      an existing regular file.
  """
  canonical = canonical_host_path(host_path, label)
  if not os.path.isfile(canonical):
    raise ValueError(f'{label} is not a regular file: {host_path!r}')
  return canonical
