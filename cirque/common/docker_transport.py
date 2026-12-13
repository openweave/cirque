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
"""Shared Docker container transport, D-Bus, and Unix sockets."""

import base64
import contextlib
import errno
import io
import json
import logging
import os
import selectors
import socket
import struct
import tarfile
import tempfile
import threading
import time
from typing import Collection, Optional, Union
import weakref

logger = logging.getLogger(__name__)

# Containers run under arbitrary UIDs, so proxy sockets must be world-writable.
_UNIX_SOCKET_MODE = 0o666
# World-writable with sticky bit so non-root containers can create sockets
# without allowing non-owners to unlink or replace existing entries.
CONTAINER_RUNTIME_DIR_MODE = 0o1777
# Default size cap (64 MiB) for files extracted from container archives/exec.
DEFAULT_CONTAINER_ARCHIVE_MAX_BYTES = 64 * 1024 * 1024
_TAR_HEADER_OVERHEAD_BYTES = 65536
# Single-RPC newline-framed read caps (256 KiB accommodates >500-AP scan JSON).
_RPC_REQUEST_MAX_BYTES = 262144
_RPC_RESPONSE_MAX_BYTES = 262144
_PUMP_CHUNK_BYTES = 65535
# Longest time an open bidirectional stream takes to notice stop().
_PUMP_POLL_INTERVAL_S = 1.0
_ACCEPT_THREAD_JOIN_TIMEOUT_S = 2.0
_HANDSHAKE_ID_MAX_BYTES = 256


def _recv_exact(sock: socket.socket, num_bytes: int) -> Optional[bytes]:
  """Reads exactly `num_bytes` from `sock`, returning None on EOF."""
  buf = bytearray()
  while len(buf) < num_bytes:
    chunk = sock.recv(num_bytes - len(buf))
    if not chunk:
      return None
    buf.extend(chunk)
  return bytes(buf)


def _recv_line_or_eof(sock: socket.socket, max_bytes: int) -> bytes:
  """Reads from `sock` until a newline byte, EOF, or `max_bytes` is reached."""
  buf = bytearray()
  while len(buf) < max_bytes:
    chunk = sock.recv(min(_PUMP_CHUNK_BYTES, max_bytes - len(buf)))
    if not chunk:
      break
    buf.extend(chunk)
    if b'\n' in chunk:
      break
  return bytes(buf)


def build_dbus_system_local_conf_xml() -> str:
  """Returns /etc/dbus-1/system-local.conf XML permitting ANONYMOUS auth.

  Under rootless Podman, a host process connecting to a container's bind-mounted
  `/run/dbus/system_bus_socket` has its `SO_PEERCRED.uid` mapped to container
  UID 0 while host `Gio.DBusConnection` proposes `AUTH EXTERNAL <host_uid>`.
  Allowing `ANONYMOUS` on a per-container socket inside a `0700` host-owned
  parent directory preserves user isolation while letting host virtual RF
  daemons authenticate cleanly across the user namespace boundary.
  """
  doctype = (
      '<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus '
      'Configuration 1.0//EN"\n '
      '"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">'
  )
  return f"""{doctype}
<busconfig>
  <auth>EXTERNAL</auth>
  <auth>ANONYMOUS</auth>
  <allow_anonymous/>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_type="method_return"/>
    <allow send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="signal"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
  </policy>
</busconfig>
"""


def ensure_dbus_system_local_conf(runtime_dir: str) -> str:
  """Writes and returns a reusable `system-local.conf` under `runtime_dir`."""
  os.makedirs(runtime_dir, exist_ok=True)
  conf_path = os.path.join(runtime_dir, 'dbus_system_local.conf')
  content = build_dbus_system_local_conf_xml()
  with contextlib.suppress(OSError):
    with open(conf_path, 'r', encoding='utf-8') as existing:
      if existing.read() == content:
        return conf_path
  fd, tmp_path = tempfile.mkstemp(
      dir=runtime_dir, prefix='.dbus_system_local.', suffix='.tmp'
  )
  try:
    with os.fdopen(fd, 'w', encoding='utf-8') as tmp_file:
      tmp_file.write(content)
    try:
      os.chmod(tmp_path, 0o644)
    except OSError as exc:
      logger.warning('Failed to chmod %s to 0644: %s', tmp_path, exc)
    os.replace(tmp_path, conf_path)
  except BaseException:
    with contextlib.suppress(OSError):
      os.unlink(tmp_path)
    raise
  return conf_path


def prepare_container_dbus_dir(
    dbus_dir: str,
    restrict_parent: bool = True,
) -> str:
  """Creates a container's /run/dbus host directory and clears stale files.

  Removes the `pid` file and `system_bus_socket` left behind by a previous
  container so that a new dbus-daemon can start in the same directory. When
  `restrict_parent` is True, tightens the parent container directory to mode
  `0o700` so only the invoking user can traverse to the socket when D-Bus
  `ANONYMOUS` authentication is enabled.

  Args:
    dbus_dir: Host directory that is bind-mounted as /run/dbus.
    restrict_parent: Whether to chmod the parent directory to 0o700.

  Returns:
    The prepared `dbus_dir` path.
  """
  os.makedirs(dbus_dir, exist_ok=True)
  if restrict_parent:
    parent_dir = os.path.dirname(os.path.normpath(dbus_dir))
    if parent_dir and parent_dir != os.path.normpath(dbus_dir):
      try:
        os.chmod(parent_dir, 0o700)
      except OSError as exc:
        logger.warning('Failed to chmod %s to 0700: %s', parent_dir, exc)
  try:
    os.chmod(dbus_dir, CONTAINER_RUNTIME_DIR_MODE)
  except OSError:
    pass
  for stale_name in ('pid', 'system_bus_socket'):
    stale_path = os.path.join(dbus_dir, stale_name)
    if os.path.lexists(stale_path):
      try:
        os.unlink(stale_path)
      except OSError:
        pass
  return dbus_dir


def prepare_container_wpa_dir(wpa_dir: str) -> str:
  """Creates a container's /run/wpa_supplicant host dir and clears stale files.

  Args:
    wpa_dir: Host directory bind-mounted as /run/wpa_supplicant.

  Returns:
    The prepared `wpa_dir` path.
  """
  os.makedirs(wpa_dir, exist_ok=True)
  try:
    os.chmod(wpa_dir, CONTAINER_RUNTIME_DIR_MODE)
  except OSError as exc:
    logger.debug('chmod(%s) ignored: %s', wpa_dir, exc)
  try:
    entries = os.listdir(wpa_dir)
  except OSError:
    entries = []
  for name in entries:
    stale_path = os.path.join(wpa_dir, name)
    if os.path.lexists(stale_path):
      try:
        os.unlink(stale_path)
      except OSError as exc:
        logger.debug('unlink(%s) ignored: %s', stale_path, exc)
  return wpa_dir


def wait_for_socket_file(
    sock_path: str,
    timeout_s: float = 5.0,
    poll_interval_s: float = 0.05,
) -> bool:
  """Polls until a socket file appears on the host filesystem.

  Args:
    sock_path: Path to the expected socket file.
    timeout_s: Maximum seconds to wait.
    poll_interval_s: Interval between poll iterations in seconds.

  Returns:
    True if the socket file exists before the deadline, False otherwise.
  """
  deadline = time.time() + timeout_s
  while time.time() < deadline:
    if os.path.exists(sock_path):
      return True
    time.sleep(poll_interval_s)
  return os.path.exists(sock_path)


def bind_tcp_listener(
    host: str,
    port: int = 0,
    backlog: int = 32,
) -> socket.socket:
  """Creates, binds, and begins listening on an AF_INET TCP stream socket."""
  sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
  try:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, int(port)))
    sock.listen(backlog)
  except BaseException:
    sock.close()
    raise
  return sock


_PREPARED_DBUS_LOCK = threading.Lock()
_PREPARED_DBUS_CONTAINERS: weakref.WeakKeyDictionary = (
    weakref.WeakKeyDictionary()
)


def _container_dbus_cache_subkey(container: object, sock_path: str) -> tuple:
  container_id = getattr(container, 'id', None)
  if not isinstance(container_id, str):
    container_id = ''
  attrs = getattr(container, 'attrs', None)
  state_info = attrs.get('State') if isinstance(attrs, dict) else None
  started_at = (
      state_info.get('StartedAt', '')
      if isinstance(state_info, dict)
      else ''
  )
  if not isinstance(started_at, str):
    started_at = ''
  return (sock_path, container_id, started_at)


def prepare_container_dbus_socket(
    container: object,
    sock_path: str,
    stop_wpa: bool = False,
    timeout_s: float = 5.0,
) -> None:
  """Ensures host UID exists in container, waits for socket, and sets perms.

  Args:
    container: Docker container instance with an `exec_run` method.
    sock_path: Host path to the container D-Bus system bus socket.
    stop_wpa: Whether to kill existing wpa_supplicant processes in container.
    timeout_s: Maximum seconds to wait for the host socket file.
  """
  if container is None:
    return
  subkey = _container_dbus_cache_subkey(container, sock_path)
  with _PREPARED_DBUS_LOCK:
    try:
      per_sock = _PREPARED_DBUS_CONTAINERS.setdefault(container, {})
      state = per_sock.setdefault(subkey, {'dbus': False, 'wpa': False})
    except TypeError:
      state = {'dbus': False, 'wpa': False}
    need_dbus = not state['dbus']
    need_wpa = bool(stop_wpa and not state['wpa'])

  if not need_dbus and not need_wpa:
    return

  uid, gid = os.getuid(), os.getgid()
  try:
    if need_dbus:
      wait_for_socket_file(sock_path, timeout_s=timeout_s)
    exec_run = getattr(container, 'exec_run', None)
    if not callable(exec_run):
      return
    cmds = []
    if need_dbus:
      cmds.append(
          f'{{ id -u {uid} >/dev/null 2>&1 || '
          f'echo hostuser:x:{uid}:{gid}:host:/tmp:/bin/sh >> /etc/passwd; }}'
      )
    if need_wpa:
      cmds.append('killall -9 wpa_supplicant >/dev/null 2>&1 || true')
    if need_dbus:
      cmds.append('chmod 0777 /run/dbus/system_bus_socket')
    res = exec_run(['sh', '-c', ' && '.join(cmds)])
    exit_code = getattr(res, 'exit_code', None)
    if exit_code is None and isinstance(res, tuple) and res:
      exit_code = res[0]
    if exit_code == 0:
      with _PREPARED_DBUS_LOCK:
        if need_dbus:
          state['dbus'] = True
        if need_wpa:
          state['wpa'] = True
  except Exception as exc:  # pylint: disable=broad-exception-caught
    logger.debug(
        'Container D-Bus socket setup best-effort step failed: %s', exc
    )


def write_executable_script(
    script_path: str,
    content: str,
    mode: int = 0o755,
) -> str:
  """Writes a script file, ensures parent directories, and applies chmod mode.

  Args:
    script_path: Target path for the executable script.
    content: Script content string to write.
    mode: File permission mode flags (default 0o755).

  Returns:
    The path to the created script.
  """
  parent_dir = os.path.dirname(script_path)
  if parent_dir:
    os.makedirs(parent_dir, exist_ok=True)
  with open(script_path, 'w', encoding='utf-8') as script_file:
    script_file.write(content)
  try:
    os.chmod(script_path, mode)
  except OSError:
    pass
  return script_path


def _bind_unix_socket(
    sock_path: str,
    sock_type: int,
    chmod_mode: Optional[int] = 0o666,
) -> socket.socket:
  """Creates and binds an AF_UNIX socket of `sock_type`, applying chmod."""
  if len(sock_path.encode('utf-8')) >= 108:
    raise OSError(
        errno.ENAMETOOLONG,
        f'AF_UNIX socket path exceeds 107 bytes: {sock_path}',
    )
  parent_dir = os.path.dirname(sock_path)
  if parent_dir:
    os.makedirs(parent_dir, exist_ok=True)
  if os.path.lexists(sock_path):
    try:
      os.unlink(sock_path)
    except OSError:
      pass
  srv = socket.socket(socket.AF_UNIX, sock_type)
  bound = False
  try:
    srv.bind(sock_path)
    bound = True
    if chmod_mode is not None:
      try:
        os.chmod(sock_path, chmod_mode)
      except OSError:
        pass
  except BaseException:
    srv.close()
    if bound:
      with contextlib.suppress(OSError):
        os.unlink(sock_path)
    raise
  return srv


def bind_unix_listener(
    sock_path: str,
    backlog: int = 16,
    chmod_mode: Optional[int] = 0o666,
) -> socket.socket:
  """Creates, binds, and begins listening on an AF_UNIX stream socket.

  Args:
    sock_path: Filesystem path for the Unix domain socket.
    backlog: Maximum number of queued incoming connections.
    chmod_mode: Optional permission bits to apply after socket bind.

  Returns:
    An active listening socket.AF_UNIX socket instance.
  """
  srv = _bind_unix_socket(sock_path, socket.SOCK_STREAM, chmod_mode=chmod_mode)
  try:
    srv.listen(backlog)
  except BaseException:
    srv.close()
    with contextlib.suppress(OSError):
      os.unlink(sock_path)
    raise
  return srv


def bind_unix_dgram_listener(
    sock_path: str,
    chmod_mode: Optional[int] = 0o666,
) -> socket.socket:
  """Creates and binds a non-blocking AF_UNIX SOCK_DGRAM socket.

  Args:
    sock_path: Filesystem path for the Unix datagram socket.
    chmod_mode: Optional permission bits to apply after socket bind.

  Returns:
    A bound non-blocking AF_UNIX SOCK_DGRAM socket instance.
  """
  srv = _bind_unix_socket(sock_path, socket.SOCK_DGRAM, chmod_mode=chmod_mode)
  try:
    srv.setblocking(False)
  except BaseException:
    srv.close()
    with contextlib.suppress(OSError):
      os.unlink(sock_path)
    raise
  return srv


def read_container_archive_file(
    container: object,
    container_path: str,
    max_bytes: int = DEFAULT_CONTAINER_ARCHIVE_MAX_BYTES,
) -> bytes:
  """Reads a single regular file from a container via get_archive with a cap.

  Args:
    container: Docker container instance providing `get_archive(path)`.
    container_path: Path inside the container to extract.
    max_bytes: Maximum allowed extracted file size in bytes.

  Returns:
    Extracted file bytes, or b'' if no regular file member is present.

  Raises:
    ValueError: If `max_bytes <= 0` or the archive/file exceeds `max_bytes`.
  """
  if max_bytes <= 0:
    raise ValueError(f'max_bytes must be positive, got {max_bytes}')
  max_tar_bytes = max_bytes + _TAR_HEADER_OVERHEAD_BYTES
  archive_stream, _ = container.get_archive(container_path)
  raw_tar = bytearray()
  try:
    for chunk in archive_stream:
      if not chunk:
        continue
      if len(raw_tar) + len(chunk) > max_tar_bytes:
        raise ValueError(
            f'Container archive {container_path} exceeds size limit '
            f'({max_bytes} bytes)'
        )
      raw_tar.extend(chunk)
  finally:
    close_fn = getattr(archive_stream, 'close', None)
    if callable(close_fn):
      with contextlib.suppress(Exception):
        close_fn()

  with tarfile.open(fileobj=io.BytesIO(raw_tar), mode='r:*') as tf:
    for member in tf.getmembers():
      if not member.isfile():
        continue
      if member.size > max_bytes:
        raise ValueError(
            f'Container file {container_path} ({member.size} bytes) '
            f'exceeds size limit ({max_bytes} bytes)'
        )
      extracted = tf.extractfile(member)
      if extracted is None:
        continue
      data = extracted.read(max_bytes + 1)
      if len(data) > max_bytes:
        raise ValueError(
            f'Container file {container_path} exceeds size limit '
            f'({max_bytes} bytes)'
        )
      return data
  return b''


def decode_bounded_base64(
    encoded: Union[str, bytes],
    max_bytes: int = DEFAULT_CONTAINER_ARCHIVE_MAX_BYTES,
) -> bytes:
  """Decodes a base64 payload only if its decoded size stays within `max_bytes`.

  Args:
    encoded: Base64-encoded string or bytes (whitespace is stripped).
    max_bytes: Maximum allowed decoded payload size in bytes.

  Returns:
    Decoded bytes.

  Raises:
    ValueError: If `max_bytes <= 0` or the payload exceeds `max_bytes`.
  """
  if max_bytes <= 0:
    raise ValueError(f'max_bytes must be positive, got {max_bytes}')
  if isinstance(encoded, bytes):
    text = encoded.decode('utf-8', errors='replace')
  else:
    text = str(encoded)
  cleaned = ''.join(text.split())
  if not cleaned:
    return b''
  max_b64_len = ((max_bytes + 2) // 3) * 4
  if len(cleaned) > max_b64_len:
    raise ValueError(
        f'Base64 payload ({len(cleaned)} chars) exceeds size limit '
        f'({max_bytes} bytes)'
    )
  decoded = base64.b64decode(cleaned)
  if len(decoded) > max_bytes:
    raise ValueError(
        f'Decoded payload ({len(decoded)} bytes) exceeds size limit '
        f'({max_bytes} bytes)'
    )
  return decoded


class UnixToTcpProxy:
  """Forwards clients of a Unix domain socket to a TCP endpoint.

  Containers reach the host-side virtual radio servers through Unix sockets
  bind-mounted into them; this class relays those sockets to the servers' TCP
  ports in one of two modes:

  * Single-RPC (default): each client gets one exchange. The proxy reads one
    request, opens a TCP connection, sends the request, reads one response,
    replies, and closes. This matches the `hciconfig` and `iwlist` shims,
    which write one JSON line and read one line back.
  * Bidirectional: each client is paired with its own TCP connection and bytes
    are pumped both ways until either side closes or `stop()` is called. The
    Wi-Fi `vwifi_l2_agent.py` data plane uses this mode.
  """

  def __init__(
      self,
      sock_path: str,
      host: str,
      port: int,
      *,
      bidirectional: bool = False,
      backlog: int = 16,
      connect_timeout_s: float = 5.0,
      io_timeout_s: Optional[float] = 5.0,
      name: str = 'unix-tcp-proxy',
      allowed_rpc_cmds: Optional[Collection[str]] = None,
      bound_handshake_id: Optional[str] = None,
  ) -> None:
    """Initializes the proxy; `start()` begins accepting clients.

    Args:
      sock_path: Filesystem path of the listening Unix domain socket.
      host: Host of the TCP endpoint.
      port: Port of the TCP endpoint.
      bidirectional: Whether to pump a persistent stream instead of relaying one
        request and one response per client.
      backlog: Listen backlog of the Unix domain socket.
      connect_timeout_s: Timeout in seconds for each TCP connect.
      io_timeout_s: Timeout in seconds for each blocking read or write after
        connecting. Idle bidirectional streams stay open because they are only
        read after the selector reports data.
      name: Name of the accept thread; client threads append `-client`.
      allowed_rpc_cmds: Optional collection of lowercase JSON RPC command names
        permitted on a single-RPC proxy. Requests outside the allowlist are
        rejected locally without contacting the upstream TCP server.
      bound_handshake_id: Optional host-bound station ID enforced on the
        2-byte length-prefixed handshake of a bidirectional data stream. Clients
        that present a different ID are disconnected before opening TCP.
    """
    self.sock_path = sock_path
    self._host = host
    self._port = port
    self._bidirectional = bidirectional
    self._backlog = backlog
    self._connect_timeout_s = connect_timeout_s
    self._io_timeout_s = io_timeout_s
    self._name = name
    self._allowed_rpc_cmds = (
        frozenset(str(c).strip().lower() for c in allowed_rpc_cmds)
        if allowed_rpc_cmds is not None
        else None
    )
    self._bound_handshake_id = (
        bound_handshake_id.strip() if bound_handshake_id is not None else None
    )
    self._running = threading.Event()
    self._listener: Optional[socket.socket] = None
    self._accept_thread: Optional[threading.Thread] = None

  def start(self) -> None:
    """Binds `sock_path` with mode 0o666 and starts the accept thread."""
    if self._listener is not None:
      raise RuntimeError('UnixToTcpProxy is already running')
    self._listener = bind_unix_listener(
        self.sock_path, backlog=self._backlog, chmod_mode=_UNIX_SOCKET_MODE
    )
    try:
      self._running.set()
      self._accept_thread = threading.Thread(
          target=self._accept_loop,
          args=(self._listener,),
          name=self._name,
          daemon=True,
      )
      self._accept_thread.start()
    except BaseException:
      self.stop()
      raise

  def stop(self) -> None:
    """Stops accepting, removes `sock_path`, and joins the accept thread.

    Idempotent: calling it again, or before `start()`, has no effect.
    """
    self._running.clear()
    listener, self._listener = self._listener, None
    if listener is None:
      return
    # close() alone does not wake a thread blocked in accept() on Linux;
    # shutdown() does. Some platforms reject it for listening sockets.
    with contextlib.suppress(OSError):
      listener.shutdown(socket.SHUT_RDWR)
    listener.close()
    # The socket file may already be gone, e.g. removed by hand.
    with contextlib.suppress(OSError):
      os.unlink(self.sock_path)
    accept_thread, self._accept_thread = self._accept_thread, None
    if accept_thread is not None and accept_thread.is_alive():
      accept_thread.join(timeout=_ACCEPT_THREAD_JOIN_TIMEOUT_S)

  def _accept_loop(self, listener: socket.socket) -> None:
    while self._running.is_set():
      try:
        client_sock, _ = listener.accept()
      except OSError:
        return  # stop() shut the listener down.
      threading.Thread(
          target=self._serve_client,
          args=(client_sock,),
          name=f'{self._name}-client',
          daemon=True,
      ).start()

  def _serve_client(self, client_sock: socket.socket) -> None:
    # A peer that disconnects or times out, or an unreachable TCP endpoint,
    # only ends this client's session.
    with client_sock, contextlib.suppress(OSError):
      client_sock.settimeout(self._io_timeout_s)
      if self._bidirectional:
        self._pump_stream(client_sock)
      else:
        self._forward_single_rpc(client_sock)

  def _connect_tcp(self) -> socket.socket:
    tcp_sock = socket.create_connection(
        (self._host, self._port), timeout=self._connect_timeout_s
    )
    tcp_sock.settimeout(self._io_timeout_s)
    return tcp_sock

  def _forward_single_rpc(self, client_sock: socket.socket) -> None:
    request = _recv_line_or_eof(client_sock, _RPC_REQUEST_MAX_BYTES)
    if not request:
      return
    if self._allowed_rpc_cmds is not None:
      try:
        req_obj = json.loads(request.decode('utf-8').strip())
      except (UnicodeDecodeError, json.JSONDecodeError):
        err = {
            'ok': False,
            'status': 'error',
            'error': 'invalid_request',
        }
        client_sock.sendall((json.dumps(err) + '\n').encode('utf-8'))
        return
      if not isinstance(req_obj, dict):
        err = {
            'ok': False,
            'status': 'error',
            'error': 'invalid_request',
        }
        client_sock.sendall((json.dumps(err) + '\n').encode('utf-8'))
        return
      cmd = str(req_obj.get('cmd', req_obj.get('command', ''))).strip().lower()
      if cmd not in self._allowed_rpc_cmds:
        err = {
            'ok': False,
            'status': 'error',
            'error': 'command_not_allowed',
        }
        client_sock.sendall((json.dumps(err) + '\n').encode('utf-8'))
        return
    with self._connect_tcp() as tcp_sock:
      tcp_sock.sendall(request)
      response = _recv_line_or_eof(tcp_sock, _RPC_RESPONSE_MAX_BYTES)
    if response:
      client_sock.sendall(response)

  @staticmethod
  def _forward_ready_keys(selector: selectors.BaseSelector) -> bool:
    """Forwards ready socket chunks; returns False when a peer closes."""
    for key, _ in selector.select(timeout=_PUMP_POLL_INTERVAL_S):
      chunk = key.fileobj.recv(_PUMP_CHUNK_BYTES)
      if not chunk:
        return False
      key.data.sendall(chunk)
    return True

  def _verify_bound_handshake(self, client_sock: socket.socket) -> Optional[bytes]:
    """Reads and validates the 2-byte length-prefixed handshake against bound ID."""
    client_sock.settimeout(self._connect_timeout_s)
    hdr = _recv_exact(client_sock, 2)
    if not hdr:
      return None
    ident_len = struct.unpack('!H', hdr)[0]
    if ident_len == 0 or ident_len > _HANDSHAKE_ID_MAX_BYTES:
      return None
    raw_ident = _recv_exact(client_sock, ident_len)
    if not raw_ident:
      return None
    claimed = raw_ident.decode('utf-8', errors='replace').strip()
    if claimed != self._bound_handshake_id:
      logger.warning(
          'Rejected mismatched handshake ID %r on %s (expected %r)',
          claimed,
          self._name,
          self._bound_handshake_id,
      )
      return None
    client_sock.settimeout(self._io_timeout_s)
    bound_bytes = self._bound_handshake_id.encode('utf-8')
    return struct.pack('!H', len(bound_bytes)) + bound_bytes

  def _pump_stream(self, client_sock: socket.socket) -> None:
    handshake_packet: Optional[bytes] = None
    if self._bound_handshake_id is not None:
      handshake_packet = self._verify_bound_handshake(client_sock)
      if handshake_packet is None:
        return
    with (
        self._connect_tcp() as tcp_sock,
        selectors.DefaultSelector() as selector,
    ):
      if handshake_packet is not None:
        tcp_sock.sendall(handshake_packet)
      selector.register(client_sock, selectors.EVENT_READ, tcp_sock)
      selector.register(tcp_sock, selectors.EVENT_READ, client_sock)
      while self._running.is_set():
        if not self._forward_ready_keys(selector):
          return
