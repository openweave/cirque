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
"""Host-side AF_UNIX SOCK_DGRAM wpa_supplicant ctrl_iface server."""

from dataclasses import dataclass, field
import logging
import os
import selectors
import socket
import stat
import threading
from typing import Callable, Dict, Optional, Set

from cirque.common.docker_transport import (
    CONTAINER_RUNTIME_DIR_MODE,
    bind_unix_dgram_listener,
)

logger = logging.getLogger('VirtualWiFiWpaCtrl')

MAX_EVENT_CLIENTS_PER_ENDPOINT = 64


def decode_wpa_ssid(raw_value: str) -> Optional[str]:
  """Decodes a wpa_supplicant SET_NETWORK ssid value (quoted ASCII or hex)."""
  value = raw_value.strip()
  if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
    return value[1:-1]
  if not value or len(value) % 2 != 0:
    return None
  try:
    return bytes.fromhex(value).decode('utf-8', errors='surrogateescape')
  except ValueError:
    return None


def is_raw_hex_pmk(raw_value: str) -> bool:
  """Returns True for an unquoted 64-hex-character raw WPA PMK."""
  value = raw_value.strip()
  return len(value) == 64 and all(c in '0123456789abcdefABCDEF' for c in value)


@dataclass
class _CtrlEndpoint:
  """Registered host ctrl_iface socket endpoint for one container station."""

  station_id: str
  host_wpa_dir: str
  ifname: str
  sock_path: str
  sock: socket.socket
  event_clients: Set[str] = field(default_factory=set)


def _contained_socket_path(path: str, host_wpa_dir: str) -> Optional[str]:
  """Returns the real path of `path` if it is a socket inside host_wpa_dir."""
  try:
    real_dir = os.path.realpath(host_wpa_dir)
    real_path = os.path.realpath(path)
    if (
        real_path == real_dir
        or os.path.commonpath([real_dir, real_path]) != real_dir
    ):
      return None
    if not stat.S_ISSOCK(os.lstat(real_path).st_mode):
      return None
  except (OSError, ValueError):
    return None
  return real_path


def resolve_ctrl_reply_path(
    peer_addr: object,
    host_wpa_dir: str,
    ifname: str = 'wlan0',
) -> Optional[str]:
  """Resolves container-namespace peer_addr to a host-reachable sun_path.

  When a container binds `/var/run/wpa_supplicant/wpa_ctrl_wlan0_<pid>` inside
  its bind-mounted directory, recvfrom() delivers the container path. This
  maps the basename into `host_wpa_dir` while rejecting empty, abstract, or
  self-echo paths.

  The container chooses `peer_addr` and can write to `host_wpa_dir`, so the
  result is only ever a socket whose real path (after resolving `..` and
  symlinks) is inside `host_wpa_dir`. Anything else returns None, so replies
  can never be sent to other host sockets.
  """
  if not isinstance(peer_addr, str) or not peer_addr:
    return None
  if peer_addr.startswith('\x00'):
    return None
  base = os.path.basename(peer_addr)
  if not base or base in ('.', '..') or base == ifname:
    return None
  host_prefix = host_wpa_dir.rstrip(os.sep) + os.sep
  candidates = [os.path.join(host_wpa_dir, base)]
  if peer_addr.startswith(host_prefix):
    candidates.insert(0, peer_addr)
  for candidate in candidates:
    resolved = _contained_socket_path(candidate, host_wpa_dir)
    # Never answer into the server's own ctrl socket (self-echo).
    if resolved is not None and os.path.basename(resolved) != ifname:
      return resolved
  return None


class WpaCtrlIfaceServer:
  """Non-blocking selectors loop serving AF_UNIX SOCK_DGRAM ctrl_iface."""

  def __init__(self, command_handler: Callable[[str, str], str]):
    self._command_handler = command_handler
    self._lock = threading.RLock()
    self._running = False
    self._thread: Optional[threading.Thread] = None
    self._endpoints: Dict[str, _CtrlEndpoint] = {}
    self._wake_r: Optional[int] = None
    self._wake_w: Optional[int] = None

  def start(self) -> None:
    """Starts the background ctrl_iface selector thread."""
    with self._lock:
      if self._running:
        return
      self._wake_r, self._wake_w = os.pipe()
      try:
        os.set_blocking(self._wake_r, False)
        os.set_blocking(self._wake_w, False)
        self._running = True
        self._thread = threading.Thread(
            target=self._serve_loop,
            name='virtual-wifi-ctrl-iface',
            daemon=True,
        )
        self._thread.start()
      except BaseException:
        self.stop()
        raise

  def _wakeup(self) -> None:
    wake_w = self._wake_w
    if wake_w is not None:
      try:
        os.write(wake_w, b'\x01')
      except OSError as exc:
        logger.debug('ctrl_iface wakeup write ignored: %s', exc)

  @staticmethod
  def _close_and_unlink_socket(sock: socket.socket, sock_path: str) -> None:
    try:
      sock.close()
    except OSError as exc:
      logger.debug('ctrl_iface socket close ignored: %s', exc)
    try:
      if os.path.lexists(sock_path):
        os.unlink(sock_path)
    except OSError as exc:
      logger.debug('ctrl_iface socket unlink ignored: %s', exc)

  @classmethod
  def _cleanup_endpoint(cls, ep: _CtrlEndpoint) -> None:
    cls._close_and_unlink_socket(ep.sock, ep.sock_path)

  def attach(
      self,
      station_id: str,
      host_wpa_dir: str,
      ifname: str = 'wlan0',
      chmod_dir: Optional[bool] = None,
  ) -> str:
    """Binds <host_wpa_dir>/<ifname> and starts servicing ctrl_iface cmds."""
    self.detach(station_id)
    dir_existed = os.path.exists(host_wpa_dir)
    os.makedirs(host_wpa_dir, exist_ok=True)
    should_chmod = (not dir_existed) if chmod_dir is None else bool(chmod_dir)
    if should_chmod:
      os.chmod(host_wpa_dir, CONTAINER_RUNTIME_DIR_MODE)
    sock_path = os.path.join(host_wpa_dir, ifname)
    sock = bind_unix_dgram_listener(sock_path, chmod_mode=0o666)
    try:
      with self._lock:
        if not self._running:
          self.start()
        self._endpoints[station_id] = _CtrlEndpoint(
            station_id=station_id,
            host_wpa_dir=host_wpa_dir,
            ifname=ifname,
            sock_path=sock_path,
            sock=sock,
        )
        self._wakeup()
    except BaseException:
      self._close_and_unlink_socket(sock, sock_path)
      raise
    return sock_path

  def detach(self, station_id: str) -> None:
    """Closes and unlinks the ctrl_iface socket for station_id."""
    with self._lock:
      ep = self._endpoints.pop(station_id, None)
      self._wakeup()
    if ep is not None:
      self._cleanup_endpoint(ep)

  def stop(self) -> None:
    """Stops the selector loop, joins its thread, and unlinks all sockets."""
    with self._lock:
      self._running = False
      endpoints = list(self._endpoints.values())
      self._endpoints.clear()
      thread = self._thread
      self._thread = None
      self._wakeup()
    if (
        thread is not None
        and thread is not threading.current_thread()
        and thread.is_alive()
    ):
      thread.join(timeout=2.0)
    for ep in endpoints:
      self._cleanup_endpoint(ep)
    with self._lock:
      for fd_attr in ('_wake_r', '_wake_w'):
        fd = getattr(self, fd_attr)
        setattr(self, fd_attr, None)
        if fd is not None:
          try:
            os.close(fd)
          except OSError as exc:
            logger.debug('ctrl_iface pipe close ignored: %s', exc)

  def _serve_loop(self) -> None:
    while True:
      with self._lock:
        if not self._running:
          return
        wake_r = self._wake_r
        endpoints = list(self._endpoints.values())
      if wake_r is None:
        return
      with selectors.DefaultSelector() as sel:
        try:
          sel.register(wake_r, selectors.EVENT_READ, data=None)
        except (OSError, ValueError):
          return
        for ep in endpoints:
          try:
            sel.register(ep.sock, selectors.EVENT_READ, data=ep)
          except (OSError, ValueError) as exc:
            logger.debug('ctrl_iface sel.register ignored: %s', exc)
        try:
          ready = sel.select(timeout=0.5)
        except (OSError, ValueError):
          continue
        for key, _ in ready:
          if key.data is None:
            try:
              while os.read(wake_r, 1024):
                pass
            except OSError as exc:
              logger.debug('ctrl_iface wake pipe drain ended: %s', exc)
            continue
          self._handle_readable_endpoint(key.data)

  def broadcast_event(self, station_id: str, event_line: str) -> None:
    """Broadcasts an unsolicited CTRL-EVENT-* line to attached monitors."""
    with self._lock:
      ep = self._endpoints.get(station_id)
      if ep is None or not ep.event_clients:
        return
      sock = ep.sock
      host_wpa_dir = ep.host_wpa_dir
      ifname = ep.ifname
      targets = list(ep.event_clients)
    payload = event_line.rstrip('\r\n').encode(
        'utf-8', errors='surrogateescape'
    )
    stale = []
    for peer in targets:
      if os.path.islink(peer):
        stale.append(peer)
        continue
      safe_peer = resolve_ctrl_reply_path(peer, host_wpa_dir, ifname)
      if safe_peer is None or os.path.islink(peer):
        stale.append(peer)
        continue
      try:
        sock.sendto(payload, safe_peer)
      except OSError:
        stale.append(peer)
    if stale:
      with self._lock:
        ep_now = self._endpoints.get(station_id)
        if ep_now is ep:
          for peer in stale:
            ep_now.event_clients.discard(peer)

  def _handle_readable_endpoint(self, ep: _CtrlEndpoint) -> None:
    try:
      data, peer_addr = ep.sock.recvfrom(4096)
    except OSError:
      return
    cmd_line = data.decode('utf-8', errors='surrogateescape').rstrip('\x00\r\n')
    reply_addr = resolve_ctrl_reply_path(peer_addr, ep.host_wpa_dir, ep.ifname)
    upper_cmd = cmd_line.strip().upper()
    if upper_cmd == 'ATTACH':
      if reply_addr is None:
        logger.debug(
            'Ignoring ATTACH from uncontained ctrl_iface peer for %s (peer=%r)',
            ep.station_id,
            peer_addr,
        )
        return
      with self._lock:
        if (
            reply_addr not in ep.event_clients
            and len(ep.event_clients) >= MAX_EVENT_CLIENTS_PER_ENDPOINT
        ):
          reply = 'FAIL\n'
        else:
          ep.event_clients.add(reply_addr)
          reply = 'OK\n'
    elif upper_cmd == 'DETACH':
      if reply_addr is None:
        return
      with self._lock:
        ep.event_clients.discard(reply_addr)
      reply = 'OK\n'
    else:
      try:
        reply = self._command_handler(ep.station_id, cmd_line)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning(
            'ctrl_iface command error for %s (%s): %s',
            ep.station_id,
            cmd_line,
            exc,
        )
        reply = 'FAIL\n'
    if reply_addr is None:
      logger.debug(
          'No host-reachable ctrl_iface reply path for %s (peer=%r)',
          ep.station_id,
          peer_addr,
      )
      return
    try:
      ep.sock.sendto(
          reply.encode('utf-8', errors='surrogateescape'), reply_addr
      )
    except OSError as exc:
      logger.debug('ctrl_iface sendto(%s) ignored: %s', reply_addr, exc)
