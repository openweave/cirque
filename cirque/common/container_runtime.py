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
"""Container runtime discovery and Docker/Podman client factory for Cirque."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import logging
import os
import threading
from typing import Optional
import urllib.parse

try:
  import docker
except ImportError:  # pragma: no cover - optional without docker SDK
  docker = None

logger = logging.getLogger(__name__)

RUNTIME_ENV_VAR = 'CIRQUE_CONTAINER_RUNTIME'
PODMAN_SOCKET_ENV_VAR = 'CIRQUE_PODMAN_SOCKET'
PRIVILEGED_ENV_VAR = 'CIRQUE_PRIVILEGED_CONTAINERS'
VALID_RUNTIMES = ('auto', 'docker', 'podman')

_CACHE_LOCK = threading.Lock()
_CLIENT_CACHE: dict[tuple, object] = {}
_RUNTIME_CACHE: dict[tuple, 'ContainerRuntimeInfo'] = {}


def clear_runtime_cache() -> None:
  """Clears cached container clients and detected runtime metadata."""
  with _CACHE_LOCK:
    _CLIENT_CACHE.clear()
    _RUNTIME_CACHE.clear()


@dataclass(frozen=True)
class ContainerRuntimeInfo:
  """Metadata describing the active container engine."""

  runtime: str = 'docker'
  is_podman: bool = False
  is_rootless: bool = False
  cli: str = 'docker'
  base_url: Optional[str] = None


def get_configured_runtime() -> str:
  """Returns the normalized runtime selection from CIRQUE_CONTAINER_RUNTIME."""
  raw = os.environ.get(RUNTIME_ENV_VAR, 'auto').strip().lower()
  if not raw:
    return 'auto'
  if raw not in VALID_RUNTIMES:
    raise ValueError(
        f'Invalid {RUNTIME_ENV_VAR}={raw!r}; expected one of'
        f' {", ".join(VALID_RUNTIMES)}'
    )
  return raw


def use_privileged_containers() -> bool:
  """Returns True when legacy unconditional privileged=True is opted in."""
  raw = os.environ.get(PRIVILEGED_ENV_VAR, '0').strip().lower()
  return raw in ('1', 'true', 'yes')


def resolve_podman_socket() -> str:
  """Returns the rootless Podman Docker-compatible socket URI."""
  explicit = os.environ.get(PODMAN_SOCKET_ENV_VAR, '').strip()
  if explicit:
    return explicit if '://' in explicit else f'unix://{explicit}'
  xdg_runtime_dir = os.environ.get('XDG_RUNTIME_DIR', '').strip()
  if xdg_runtime_dir:
    candidate = os.path.join(xdg_runtime_dir, 'podman', 'podman.sock')
  else:
    candidate = f'/run/user/{os.getuid()}/podman/podman.sock'
  return f'unix://{candidate}'


def _socket_path_from_uri(uri: str) -> Optional[str]:
  if uri.startswith('unix://'):
    return uri[len('unix://'):]
  return None


def _get_or_create_client(cache_key: tuple, factory) -> docker.DockerClient:
  with _CACHE_LOCK:
    cached = _CLIENT_CACHE.get(cache_key)
  if cached is not None:
    return cached  # type: ignore[return-value]
  client = factory()
  with _CACHE_LOCK:
    existing = _CLIENT_CACHE.get(cache_key)
    if existing is None:
      _CLIENT_CACHE[cache_key] = client
      return client
  with contextlib.suppress(Exception):
    client.close()
  return existing  # type: ignore[return-value]


def create_container_client(
    runtime: Optional[str] = None,
    base_url: Optional[str] = None,
) -> docker.DockerClient:
  """Creates a docker-py client targeting Docker or Podman.

  When `runtime` is `'auto'` (default) and `base_url` is unset:
    1. Respects `DOCKER_HOST` via `docker.from_env()`.
    2. When `DOCKER_HOST` is unset and `/var/run/docker.sock` is absent while a
       user Podman socket exists, connects directly to the Podman socket.
    3. If `docker.from_env()` fails to connect and a user Podman socket exists
       at `$XDG_RUNTIME_DIR/podman/podman.sock`, falls back to Podman.

  When `runtime` is `'podman'`, connects to `base_url`, `CIRQUE_PODMAN_SOCKET`,
  a Podman `DOCKER_HOST`, or `unix://$XDG_RUNTIME_DIR/podman/podman.sock`.

  Args:
    runtime: Optional runtime override (`'auto'`, `'docker'`, `'podman'`).
    base_url: Optional explicit Docker-compatible socket URL.

  Returns:
    A configured `docker.DockerClient` instance.
  """
  if docker is None:
    raise ImportError(
        'The docker Python package is required to create a container client. '
        'Install it with: pip install docker'
    )

  selected = (runtime or get_configured_runtime()).strip().lower()
  if selected not in VALID_RUNTIMES:
    raise ValueError(
        f'Invalid container runtime {selected!r}; expected one of'
        f' {", ".join(VALID_RUNTIMES)}'
    )

  if base_url:
    return _get_or_create_client(
        ('base_url', base_url),
        lambda: docker.DockerClient(base_url=base_url),
    )

  if selected == 'podman':
    explicit_podman = os.environ.get(PODMAN_SOCKET_ENV_VAR, '').strip()
    docker_host = os.environ.get('DOCKER_HOST', '').strip()
    if not explicit_podman and docker_host and 'podman' in docker_host.lower():
      target_url = docker_host
    else:
      target_url = resolve_podman_socket()
    return _get_or_create_client(
        ('podman', target_url),
        lambda: docker.DockerClient(base_url=target_url),
    )

  if selected == 'docker':
    cache_key = (
        'docker',
        os.environ.get('DOCKER_HOST', '').strip(),
        os.environ.get('DOCKER_TLS_VERIFY', '').strip(),
        os.environ.get('DOCKER_CERT_PATH', '').strip(),
    )
    return _get_or_create_client(cache_key, docker.from_env)

  # selected == 'auto'
  docker_host = os.environ.get('DOCKER_HOST', '').strip()
  explicit_podman = os.environ.get(PODMAN_SOCKET_ENV_VAR, '').strip()
  xdg_runtime_dir = os.environ.get('XDG_RUNTIME_DIR', '').strip()
  cache_key = (
      'auto',
      docker_host,
      explicit_podman,
      xdg_runtime_dir,
      os.geteuid(),
  )

  def _auto_factory():
    if (
        not docker_host
        and not os.path.exists('/var/run/docker.sock')
    ):
      podman_uri = resolve_podman_socket()
      sock_path = _socket_path_from_uri(podman_uri)
      if sock_path and os.path.exists(sock_path):
        logger.info(
            'Docker socket absent; connecting directly to Podman socket %s',
            podman_uri,
        )
        return docker.DockerClient(base_url=podman_uri)
    try:
      return docker.from_env()
    except Exception:  # pylint: disable=broad-exception-caught
      podman_uri = resolve_podman_socket()
      sock_path = _socket_path_from_uri(podman_uri)
      if sock_path and os.path.exists(sock_path):
        logger.info(
            'Docker daemon unavailable; falling back to Podman socket %s',
            podman_uri,
        )
        return docker.DockerClient(base_url=podman_uri)
      raise

  return _get_or_create_client(cache_key, _auto_factory)


def _extract_client_base_url(client: Optional[object]) -> Optional[str]:
  if client is None:
    return None
  api = getattr(client, 'api', None)
  if api is None:
    return None
  adapter = getattr(api, '_custom_adapter', None)
  if adapter is None:
    adapters = getattr(api, 'adapters', None)
    if isinstance(adapters, dict):
      adapter = adapters.get('http+docker://')
  sock_path = getattr(adapter, 'socket_path', None)
  if isinstance(sock_path, str) and sock_path:
    return f'unix://{sock_path}'
  raw_url = getattr(api, 'base_url', None)
  if isinstance(raw_url, str):
    return urllib.parse.unquote(raw_url)
  return None


def detect_runtime(client: Optional[object] = None) -> ContainerRuntimeInfo:
  """Detects whether `client` is connected to Docker or (rootless) Podman."""
  configured = get_configured_runtime()
  unquoted_base_url = _extract_client_base_url(client)
  inferred_podman = False
  if client is None:
    docker_host = os.environ.get('DOCKER_HOST', '').strip()
    explicit_podman = os.environ.get(PODMAN_SOCKET_ENV_VAR, '').strip()
    xdg_runtime_dir = os.environ.get('XDG_RUNTIME_DIR', '').strip()
    if configured == 'auto':
      if docker_host:
        unquoted_base_url = urllib.parse.unquote(docker_host)
      elif not os.path.exists('/var/run/docker.sock'):
        podman_uri = resolve_podman_socket()
        sock_path = _socket_path_from_uri(podman_uri)
        if sock_path and os.path.exists(sock_path):
          unquoted_base_url = urllib.parse.unquote(podman_uri)
          inferred_podman = True
    cache_key = (
        configured,
        unquoted_base_url,
        docker_host,
        explicit_podman,
        xdg_runtime_dir,
        os.geteuid(),
    )
  else:
    cache_key = (configured, unquoted_base_url, os.geteuid())
  with _CACHE_LOCK:
    cached = _RUNTIME_CACHE.get(cache_key)
  if cached is not None:
    return cached

  is_podman = configured == 'podman' or inferred_podman
  is_rootless = False

  if unquoted_base_url and 'podman' in unquoted_base_url.lower():
    is_podman = True

  if client is not None and not is_podman:
    try:
      ver = client.version()
      if isinstance(ver, dict):
        platform_name = str(ver.get('Platform', {}).get('Name', '')).lower()
        if 'podman' in platform_name:
          is_podman = True
        for comp in ver.get('Components', []) or []:
          if isinstance(comp, dict) and 'podman' in str(
              comp.get('Name', '')
          ).lower():
            is_podman = True
            break
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug('Runtime version detection skipped: %s', exc)

  if is_podman and unquoted_base_url and '/run/user/' in unquoted_base_url:
    is_rootless = True

  if client is not None and not (is_podman and is_rootless):
    try:
      info = client.info()
      if isinstance(info, dict):
        sec_opts = info.get('SecurityOptions') or []
        if any('rootless' in str(opt).lower() for opt in sec_opts):
          is_rootless = True
        if 'podman' in str(info.get('ServerVersion', '')).lower():
          is_podman = True
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug('Runtime info detection skipped: %s', exc)

  if is_podman and not is_rootless:
    # Heuristic fallback when SecurityOptions is unavailable (e.g. unit tests
    # or older Podman API payloads) and the socket is in a per-user run dir.
    if unquoted_base_url and '/run/user/' in unquoted_base_url:
      is_rootless = True
    elif os.geteuid() != 0 and client is None:
      is_rootless = True

  runtime_name = 'podman' if is_podman else 'docker'
  result = ContainerRuntimeInfo(
      runtime=runtime_name,
      is_podman=is_podman,
      is_rootless=is_rootless,
      cli=runtime_name,
      base_url=unquoted_base_url,
  )
  with _CACHE_LOCK:
    _RUNTIME_CACHE[cache_key] = result
  return result


def is_rootless_runtime(client: Optional[object] = None) -> bool:
  """Returns True if the active or configured runtime is rootless."""
  return detect_runtime(client).is_rootless


def require_rootful_feature(
    feature_name: str,
    client: Optional[object] = None,
    alternative: Optional[str] = None,
) -> None:
  """Raises RuntimeError if `feature_name` is requested under rootless mode."""
  if not is_rootless_runtime(client):
    return
  msg = (
      f'{feature_name} is not supported in rootless container mode '
      '(requires host init_user_ns privileges).'
  )
  if alternative:
    msg = f'{msg} {alternative}'
  raise RuntimeError(msg)
