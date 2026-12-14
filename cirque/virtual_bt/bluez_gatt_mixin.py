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
"""Userspace BlueZ-compatible D-Bus GATT mixin (not bluetoothd).

Provides peripheral SEQPACKET socket bridge and Device1/GattCharacteristic1
handlers for userspace BlueZ emulation.
"""

import logging
import os
import queue
import socket
import struct
import threading
import time
from typing import Any, Dict, Optional

from cirque.virtual_bt.adapter_bridge import VirtualBluezAdapterBridge
from cirque.virtual_bt.bluez_gatt_helpers import (
    acquire_gatt_characteristic_fd,
    build_managed_objects_dict,
    is_gatt_acquire_unsupported_error,
    remove_bridge_device,
)

logger = logging.getLogger('VirtualBtBluezDbus')
_C2_SUB_PENDING = object()
_MAX_C2_IND_QUEUE_SIZE = 256


class BluezGattPeripheralMixin:
  """Mixin providing GATT peripheral SEQPACKET bridge and Device1 handlers."""

  def _state_lock(self) -> threading.RLock:
    """Returns self._lock, lazily creating an RLock for bare mixin hosts."""
    return self.__dict__.setdefault('_lock', threading.RLock())

  @staticmethod
  def _bridge_lock(bridge) -> threading.RLock:
    """Returns bridge._lock, lazily creating an RLock for test doubles."""
    return bridge.__dict__.setdefault('_lock', threading.RLock())

  def _on_glib_mainloop_thread(self) -> bool:
    """Returns True when executing on the active GLib MainLoop thread."""
    thread = getattr(self, '_thread', None)
    return bool(
        getattr(self, '_running', False)
        and thread is not None
        and threading.current_thread() is thread
    )

  def _snapshot_adapter_bridges(self) -> list:
    """Snapshots (controller_id, bridge) pairs under docker_manager._lock."""
    mgr_lock = getattr(self.docker_manager, '_lock', None)
    if mgr_lock is not None:
      with mgr_lock:
        return list(self.docker_manager.adapter_bridges.items())
    return list(self.docker_manager.adapter_bridges.items())

  @staticmethod
  def _shutdown_and_close_fd(fd: int) -> None:
    """Shuts down socket FDs cleanly to unblock readers, then closes fd."""
    sock = None
    try:
      sock = socket.socket(fileno=fd)
      try:
        sock.shutdown(socket.SHUT_RDWR)
      except OSError as exc:
        logger.debug('Shutdown peripheral socket FD %d notice: %s', fd, exc)
    except OSError as exc:
      logger.debug('FD %d is not a socket (skipping shutdown): %s', fd, exc)
    finally:
      if sock is not None:
        sock.detach()
    try:
      os.close(fd)
    except OSError as exc:
      logger.debug('Failed closing peripheral FD %d: %s', fd, exc)

  def _build_managed_objects_dict(self) -> dict:
    """Builds the GetManagedObjects dictionary for all virtual adapters."""
    with self.docker_manager._lock:  # pylint: disable=protected-access
      return build_managed_objects_dict(self.docker_manager.adapter_bridges)

  def _mark_device_announced(self, dev_path: str) -> bool:
    """Records dev_path as announced; returns False if it already was.

    BlueZ emits InterfacesAdded for a Device1 object once, when it is
    created. Re-announcing it makes GDBusObjectManagerClient replace the
    client's Device1 proxy, dropping any state attached to it.
    """
    lock = self.__dict__.setdefault('_announced_lock', threading.Lock())
    with lock:
      announced = self.__dict__.setdefault('_announced_dev_paths', set())
      if dev_path in announced:
        return False
      announced.add(dev_path)
      return True

  def _forget_announced_devices(self) -> None:
    """Lets every device be announced again, e.g. after a reset."""
    with self.__dict__.setdefault('_announced_lock', threading.Lock()):
      self.__dict__.pop('_announced_dev_paths', None)

  def _forget_announced_device(self, dev_path: str) -> None:
    """Lets dev_path be announced again after it left the object tree."""
    with self.__dict__.setdefault('_announced_lock', threading.Lock()):
      self.__dict__.get('_announced_dev_paths', set()).discard(dev_path)

  def _emit_device_removed(
      self, dev_path: str, objs_before: Dict[str, Any]
  ) -> None:
    """Emits InterfacesRemoved for dev_path and its GATT children."""
    from gi.repository import GLib  # pylint: disable=g-import-not-at-top

    self._forget_announced_device(dev_path)
    paths = [
        f'{dev_path}/service00/char01',
        f'{dev_path}/service00/char00',
        f'{dev_path}/service00',
        dev_path,
    ]
    for path in paths:
      if path in objs_before:
        self._emit_all(
            '/',
            'org.freedesktop.DBus.ObjectManager',
            'InterfacesRemoved',
            GLib.Variant('(oas)', (path, list(objs_before[path]))),
        )

  def _remove_adapter_device(
      self,
      bridge: Optional[VirtualBluezAdapterBridge],
      dev_path: str,
      invocation: object,
  ) -> None:
    """Handles Adapter1.RemoveDevice with signal-before-reply ordering.

    A connected device stays in discovered_peripherals and
    _discovered_dev_paths so its properties stay intact while connected and
    it remains in GetManagedObjects consistent with _announced_dev_paths
    after disconnect. An unconnected device is removed and forgotten before
    the D-Bus reply is sent, so rediscovery announces a new Device1 object.
    """
    with self._lock:
      # pylint: disable=protected-access
      with self.docker_manager._lock:
        objs_before = self._build_managed_objects_dict()
        parts = dev_path.split('/')
        path_cid = parts[3] if len(parts) > 4 else None
        wrong_adapter = (
            path_cid is not None
            and path_cid in self.docker_manager.adapter_bridges
            and self.docker_manager.adapter_bridges[path_cid] is not bridge
        )
        if wrong_adapter:
          still_listed = True
        elif bridge is not None:
          with bridge._sync_lock:
            is_connected = remove_bridge_device(bridge, dev_path)
            if not is_connected:
              self._discovered_dev_paths.discard(dev_path)
            still_listed = (
                is_connected
                or dev_path in self._build_managed_objects_dict()
            )
            if not still_listed:
              self._forget_announced_device(dev_path)
        else:
          self._discovered_dev_paths.discard(dev_path)
          still_listed = dev_path in self._build_managed_objects_dict()
          if not still_listed:
            self._forget_announced_device(dev_path)
      if not still_listed:
        try:
          self._emit_device_removed(dev_path, objs_before)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.debug('InterfacesRemoved emit failed: %s', exc)
    if invocation is not None:
      invocation.return_value(None)

  def _emit_gatt_tree_added(
      self,
      base_path: str,
      objs: Dict[str, Any],
      include_device_path: bool = True,
  ) -> None:
    """Emits InterfacesAdded for a device and its GATT service/char paths."""
    from gi.repository import GLib  # pylint: disable=g-import-not-at-top

    paths = [
        f'{base_path}/service00',
        f'{base_path}/service00/char00',
        f'{base_path}/service00/char01',
    ]
    if (
        include_device_path
        and base_path in objs
        and self._mark_device_announced(base_path)
    ):
      paths.insert(0, base_path)
    for path in paths:
      if path in objs:
        self._emit_all(
            '/',
            'org.freedesktop.DBus.ObjectManager',
            'InterfacesAdded',
            GLib.Variant('(oa{sa{sv}})', (path, objs[path])),
        )

  def _on_peripheral_discovered(
      self, controller_id: str, addr: str, _info: Dict[str, object]
  ) -> None:
    """Emits InterfacesAdded and RSSI changes when a device is discovered."""
    if not self._running:
      return
    with self._lock:
      if not self._running:
        return
      try:
        from gi.repository import GLib  # pylint: disable=g-import-not-at-top

        objs = self._build_managed_objects_dict()
        dev_path = f'/org/bluez/{controller_id}/dev_{addr.replace(":", "_")}'
        if dev_path not in objs or 'org.bluez.Device1' not in objs[dev_path]:
          return
        dev_path = self._export_device_gatt_tree(controller_id, addr)
        is_first_discovery = False
        discovered = getattr(self, '_discovered_dev_paths', None)
        if discovered is not None and dev_path not in discovered:
          discovered.add(dev_path)
          is_first_discovery = True
        if is_first_discovery:
          self._emit_gatt_tree_added(dev_path, objs)
        dev_props = objs[dev_path]['org.bluez.Device1']
        changed = {
            'RSSI': dev_props['RSSI'],
            'ServiceData': dev_props['ServiceData'],
        }
        self._emit_all(
            dev_path,
            'org.freedesktop.DBus.Properties',
            'PropertiesChanged',
            GLib.Variant('(sa{sv}as)', ('org.bluez.Device1', changed, [])),
        )
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug('InterfacesAdded emit failed: %s', exc)

  @classmethod
  def _enable_peripheral_c2_cccd(cls, p_bridge) -> None:
    """Writes 0x0002 (indications) to the discovered C2 CCCD over ATT."""
    with cls._bridge_lock(p_bridge):
      handle = next(iter(p_bridge.connected_handles.keys()), None)
      disc = (
          p_bridge.discovered_gatt.get(handle)
          if handle is not None
          else None
      )
      cccd_handle = disc.indicate_cccd_handle if disc else None
    if handle is not None and cccd_handle:
      cccd_write_pdu = struct.pack('<BHH', 0x12, cccd_handle, 0x0002)
      try:
        p_bridge.send_att_request(handle, cccd_write_pdu, timeout=3.0)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning('C2 CCCD write on %s failed: %s', p_bridge.bd_addr, exc)

  def _notify_peripheral_c2_subscribers(
      self, bridge, peer_addr: str
  ) -> None:
    """Worker that enables C2 indications and acquires notify sockets."""
    del peer_addr  # Unused; kept for the worker call signature.
    time.sleep(0.05)
    self._enable_peripheral_c2_cccd(bridge)
    for p_cid, _ in self._snapshot_adapter_bridges():
      with self._state_lock():
        has_c1 = p_cid in self._get_c1_written_set()
        epoch = self._get_peripheral_session_epochs().get(p_cid, 0)
      if has_c1:
        self._dispatch_c2_notify_acquire(p_cid, bridge.bd_addr, epoch)

  def _get_c1_written_set(self) -> set:
    """Returns the per-instance set of controllers with an active C1 write."""
    written = getattr(self, '_c1_written_controllers', None)
    if written is None:
      written = set()
      self._c1_written_controllers = written
    return written

  def _resolve_peripheral_peer_addr(self, controller_id: str) -> str:
    """Resolves the Central peer BD_ADDR connected to controller_id."""
    bridges = self._snapshot_adapter_bridges()
    bridge = dict(bridges).get(controller_id)
    peer_addr = 'AA:BB:CC:DD:EE:01'
    if bridge is not None:
      with self._bridge_lock(bridge):
        if bridge.connected_handles:
          return next(iter(bridge.connected_handles.values()))
    for other_cid, other_b in bridges:
      if other_cid != controller_id:
        return other_b.bd_addr
    return peer_addr

  def _on_peripheral_c1_write(self, controller_id: str, data: bytes) -> None:
    """Queues an H4 TCP C1 ATT Write payload for the peripheral socketpair.

    This runs on the adapter bridge poll thread. Acquiring the C1 FD is a
    blocking D-Bus round trip (with up to 1.5 s of retries), so delivery
    happens on a per-controller worker that preserves write order (BTP
    fragments must reach the app in sequence) without stalling ATT
    processing on the poll thread.
    """
    self._c1_write_queue(controller_id).put(bytes(data))

  def _c1_write_queue(self, controller_id: str) -> 'queue.Queue':
    """Returns the C1 write queue of controller_id, starting its worker."""
    with self._c1_workers_lock():
      queues = self.__dict__.setdefault('_c1_write_queues', {})
      q = queues.get(controller_id)
      if q is None:
        q = queues[controller_id] = queue.Queue()
        threading.Thread(
            target=self._c1_write_worker,
            args=(controller_id, q),
            name=f'BluezC1Writer-{controller_id}',
            daemon=True,
        ).start()
      return q

  def _c1_workers_lock(self) -> threading.Lock:
    # The mixin has no __init__; dict.setdefault is atomic under the GIL.
    return self.__dict__.setdefault('_c1_queues_lock', threading.Lock())

  def _stop_c1_writer(self, controller_id: str) -> None:
    """Stops controller_id's C1 worker after its already-queued writes."""
    with self._c1_workers_lock():
      q = self.__dict__.get('_c1_write_queues', {}).pop(controller_id, None)
    if q is not None:
      q.put(None)

  def _stop_all_c1_writers(self) -> None:
    with self._c1_workers_lock():
      cids = list(self.__dict__.get('_c1_write_queues', {}))
    for cid in cids:
      self._stop_c1_writer(cid)

  def _c1_write_worker(self, controller_id: str, q: 'queue.Queue') -> None:
    while True:
      data = q.get()
      if data is None:
        return
      try:
        self._deliver_peripheral_c1_write(controller_id, data)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning('C1 write delivery on %s failed: %s', controller_id, exc)

  def _resolve_peripheral_char_path(
      self, controller_id: str, role: str, app_path: str
  ) -> str:
    """Returns discovered GattCharacteristic1 path for role ('c1'/'c2')."""
    with self._state_lock():
      char_map = self.__dict__.get('_peripheral_char_paths', {}).get(
          controller_id, {}
      )
      resolved = char_map.get(role)
    return resolved or f'{app_path}/service/{role}'

  def _get_c1_method_mode_set(self) -> set:
    return self.__dict__.setdefault('_c1_write_value_controllers', set())

  def _c2_notify_lock(self) -> threading.Lock:
    # The mixin has no __init__; dict.setdefault is atomic under the GIL.
    return self.__dict__.setdefault('_c2_state_lock', threading.Lock())

  def _get_c2_prop_subs(self) -> dict:
    return self.__dict__.setdefault('_peripheral_c2_prop_subs', {})

  def _get_c2_ind_state(self) -> dict:
    return self.__dict__.setdefault('_peripheral_c2_ind_state', {})

  def _get_peripheral_session_epochs(self) -> Dict[str, int]:
    return self.__dict__.setdefault('_peripheral_session_epochs', {})

  def _get_c2_confirm_unsupported(self) -> set:
    return self.__dict__.setdefault('_c2_confirm_unsupported', set())

  def _is_peripheral_connected(self, controller_id: str) -> bool:
    bridge = dict(self._snapshot_adapter_bridges()).get(controller_id)
    if bridge is None:
      return False
    with self._bridge_lock(bridge):
      return bool(bridge.connected_handles)

  def _is_peripheral_session_current(
      self, controller_id: str, expected_epoch: int
  ) -> bool:
    if not getattr(self, '_running', True):
      return False
    if not self._is_peripheral_connected(controller_id):
      return False
    with self._state_lock():
      return (
          getattr(self, '_running', True)
          and self._get_peripheral_session_epochs().get(controller_id, 0)
          == expected_epoch
      )

  def _dispatch_c2_notify_acquire(
      self, controller_id: str, peer_addr: str, expected_epoch: int
  ) -> None:
    if not self._is_peripheral_session_current(controller_id, expected_epoch):
      return
    if (
        type(self)._acquire_peripheral_c2_notify
        is BluezGattPeripheralMixin._acquire_peripheral_c2_notify
    ):
      self._acquire_peripheral_c2_notify(
          controller_id, peer_addr, expected_epoch=expected_epoch
      )
    else:
      self._acquire_peripheral_c2_notify(controller_id, peer_addr)

  @staticmethod
  def _signal_c2_queue_stop(ind_q: 'queue.Queue') -> None:
    """Unblocks a C2 indication worker without blocking on a full queue."""
    while True:
      try:
        ind_q.put_nowait(None)
        return
      except queue.Full:
        try:
          ind_q.get_nowait()
        except queue.Empty:
          continue

  def _invoke_c2_stop_notify(
      self, controller_id: str, app_conn: object, sender: str, c2_path: str
  ) -> None:
    """Invokes best-effort GattCharacteristic1.StopNotify off-lock."""
    if not sender or not c2_path or not hasattr(app_conn, 'call_sync'):
      return

    def _call_stop():
      try:
        from gi.repository import Gio  # pylint: disable=g-import-not-at-top

        app_conn.call_sync(
            sender,
            c2_path,
            'org.bluez.GattCharacteristic1',
            'StopNotify',
            None,
            None,
            Gio.DBusCallFlags.NONE,
            1000,
            None,
        )
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug(
            'StopNotify on %s for %s failed: %s', c2_path, controller_id, exc
        )

    if self._on_glib_mainloop_thread():
      threading.Thread(target=_call_stop, daemon=True).start()
    else:
      _call_stop()

  def _stop_peripheral_c2_ind_worker(
      self,
      controller_id: str,
      expected_state: Optional[tuple] = None,
      call_stop_notify: bool = True,
  ) -> bool:
    with self._c2_notify_lock():
      if (
          expected_state is not None
          and self._get_c2_ind_state().get(controller_id) is not expected_state
      ):
        return False
      sub_entry = self._get_c2_prop_subs().pop(controller_id, None)
      ind_entry = self._get_c2_ind_state().pop(controller_id, None)
    if sub_entry is None and ind_entry is None:
      return False
    sub_conn = None
    sender = ''
    c2_path = ''
    if sub_entry is not None and sub_entry is not _C2_SUB_PENDING:
      if len(sub_entry) >= 4:
        sub_conn, sub_id, sender, c2_path = sub_entry[:4]
      else:
        sub_conn, sub_id = sub_entry
      try:
        sub_conn.signal_unsubscribe(sub_id)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug(
            'C2 signal_unsubscribe failed for %s: %s', controller_id, exc
        )
    if ind_entry is not None:
      ind_q, confirm_ev, stop_ev = ind_entry
      stop_ev.set()
      confirm_ev.set()
      self._signal_c2_queue_stop(ind_q)
    if call_stop_notify and sub_conn is not None and sender and c2_path:
      self._invoke_c2_stop_notify(controller_id, sub_conn, sender, c2_path)
    return True

  def _resolve_peripheral_mtu(self, controller_id: str) -> int:
    bridge = dict(self._snapshot_adapter_bridges()).get(controller_id)
    if bridge is not None:
      with self._bridge_lock(bridge):
        att_server = getattr(bridge, 'att_server', None)
        mtu = getattr(att_server, 'mtu', 0) if att_server is not None else 0
      if isinstance(mtu, int) and 23 <= mtu <= 517:
        return mtu
    return 247

  def _call_peripheral_c1_write_value(
      self, controller_id: str, peer_addr: str, data: bytes
  ) -> bool:
    """Delivers one C1 write via BlueZ GattCharacteristic1.WriteValue."""
    with self._state_lock():
      app_entry = self._registered_apps.get(controller_id)
      app_conn = self._registered_app_conns.get(controller_id, self._conn)
    if not app_entry or app_conn is None or not hasattr(app_conn, 'call_sync'):
      return False
    sender, app_path = app_entry
    c1_path = self._resolve_peripheral_char_path(controller_id, 'c1', app_path)
    periph_dev_path = (
        f'/org/bluez/{controller_id}/dev_{peer_addr.replace(":", "_")}'
    )
    mtu = self._resolve_peripheral_mtu(controller_id)
    from gi.repository import Gio, GLib  # pylint: disable=g-import-not-at-top

    params = GLib.Variant(
        '(aya{sv})',
        (
            list(data),
            {
                'device': GLib.Variant('o', periph_dev_path),
                'mtu': GLib.Variant('q', mtu),
            },
        ),
    )
    app_conn.call_sync(
        sender,
        c1_path,
        'org.bluez.GattCharacteristic1',
        'WriteValue',
        params,
        None,
        Gio.DBusCallFlags.NONE,
        2000,
        None,
    )
    return True

  def _pump_peripheral_c2_ind_queue(
      self,
      controller_id: str,
      ind_q: 'queue.Queue',
      confirm_ev: threading.Event,
      stop_ev: threading.Event,
  ) -> None:
    """Sends queued PropertiesChanged C2 indications strictly 1-in-flight."""
    bridge = dict(self._snapshot_adapter_bridges()).get(controller_id)
    while (
        not stop_ev.is_set()
        and getattr(self, '_running', True)
        and bridge is not None
    ):
      payload = ind_q.get()
      if payload is None or stop_ev.is_set():
        return
      with self._bridge_lock(bridge):
        handle = next(iter(bridge.connected_handles.keys()), None)
      if handle is None:
        continue
      h4_client = getattr(bridge, 'h4_client', None)
      if h4_client is not None:
        with h4_client._cv:  # pylint: disable=protected-access
          # pylint: disable=protected-access
          if h4_client._connections and handle not in h4_client._connections:
            handle = next(iter(h4_client._connections.keys()))
      confirm_ev.clear()
      if stop_ev.is_set():
        return
      try:
        bridge.send_indication(handle, payload)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.warning(
            'Queued C2 indication failed for %s: %s', controller_id, exc
        )
        continue
      confirm_ev.wait(timeout=2.0)

  def _start_peripheral_c2_notify_method(
      self,
      periph_cid: str,
      app_conn: object,
      sender: str,
      c2_path: str,
      expected_epoch: Optional[int] = None,
  ) -> None:
    """Subscribes to C2 PropertiesChanged before invoking StartNotify."""
    if not hasattr(app_conn, 'signal_subscribe') or not hasattr(
        app_conn, 'call_sync'
    ):
      return
    if not self._is_peripheral_connected(periph_cid):
      return
    from gi.repository import Gio  # pylint: disable=g-import-not-at-top

    ind_q: 'queue.Queue' = queue.Queue(maxsize=_MAX_C2_IND_QUEUE_SIZE)
    confirm_ev = threading.Event()
    stop_ev = threading.Event()
    state_entry = (ind_q, confirm_ev, stop_ev)
    with self._state_lock():
      cur_epoch = self._get_peripheral_session_epochs().get(periph_cid, 0)
      if not getattr(self, '_running', True) or (
          expected_epoch is not None and cur_epoch != expected_epoch
      ):
        return
      session_epoch = cur_epoch
      with self._c2_notify_lock():
        subs = self._get_c2_prop_subs()
        if periph_cid in subs:
          return
        subs[periph_cid] = _C2_SUB_PENDING
        self._get_c2_ind_state()[periph_cid] = state_entry

    def _on_c2_props_changed(
        _conn, _sender_name, _obj_path, _iface_name, _sig_name, parameters
    ) -> None:
      if stop_ev.is_set():
        return
      try:
        iface_name, changed, _invalidated = parameters.unpack()
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug(
            'Malformed C2 PropertiesChanged on %s: %s', periph_cid, exc
        )
        return
      if iface_name != 'org.bluez.GattCharacteristic1' or not isinstance(
          changed, dict
      ):
        return
      raw_val = changed.get('Value')
      if not raw_val:
        return
      try:
        payload = bytes(raw_val)
      except (TypeError, ValueError) as exc:
        logger.debug('Malformed C2 Value payload on %s: %s', periph_cid, exc)
        return
      try:
        ind_q.put_nowait(payload)
      except queue.Full:
        logger.warning(
            'Dropping C2 indication on %s: queue full (maxsize=%d)',
            periph_cid,
            _MAX_C2_IND_QUEUE_SIZE,
        )

    try:
      sub_id = app_conn.signal_subscribe(
          sender,
          'org.freedesktop.DBus.Properties',
          'PropertiesChanged',
          c2_path,
          'org.bluez.GattCharacteristic1',
          Gio.DBusSignalFlags.NONE,
          _on_c2_props_changed,
      )
    except BaseException as exc:
      with self._c2_notify_lock():
        if self._get_c2_ind_state().get(periph_cid) is state_entry:
          self._get_c2_prop_subs().pop(periph_cid, None)
          self._get_c2_ind_state().pop(periph_cid, None)
      stop_ev.set()
      confirm_ev.set()
      if not isinstance(exc, Exception):
        raise
      logger.warning(
          'C2 signal_subscribe on %s for %s failed: %s',
          c2_path,
          periph_cid,
          exc,
      )
      return

    connected = self._is_peripheral_connected(periph_cid)
    pump_thread = None
    with self._state_lock():
      epoch_ok = (
          self._get_peripheral_session_epochs().get(periph_cid, 0)
          == session_epoch
      )
      with self._c2_notify_lock():
        canceled = (
            not getattr(self, '_running', True)
            or not connected
            or not epoch_ok
            or self._get_c2_prop_subs().get(periph_cid) is not _C2_SUB_PENDING
            or self._get_c2_ind_state().get(periph_cid) is not state_entry
        )
        if not canceled:
          self._get_c2_prop_subs()[periph_cid] = (
              app_conn,
              sub_id,
              sender,
              c2_path,
          )
          pump_thread = threading.Thread(
              target=self._pump_peripheral_c2_ind_queue,
              args=(periph_cid, ind_q, confirm_ev, stop_ev),
              name=f'BluezC2Ind-{periph_cid}',
              daemon=True,
          )
        elif self._get_c2_ind_state().get(periph_cid) is state_entry:
          self._get_c2_prop_subs().pop(periph_cid, None)
          self._get_c2_ind_state().pop(periph_cid, None)
    if canceled:
      try:
        app_conn.signal_unsubscribe(sub_id)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug(
            'Canceled C2 signal_unsubscribe failed for %s: %s', periph_cid, exc
        )
      stop_ev.set()
      confirm_ev.set()
      self._signal_c2_queue_stop(ind_q)
      return

    try:
      if pump_thread is not None:
        pump_thread.start()
      app_conn.call_sync(
          sender,
          c2_path,
          'org.bluez.GattCharacteristic1',
          'StartNotify',
          None,
          None,
          Gio.DBusCallFlags.NONE,
          2000,
          None,
      )
    except BaseException as exc:
      self._stop_peripheral_c2_ind_worker(
          periph_cid, expected_state=state_entry, call_stop_notify=False
      )
      if not isinstance(exc, Exception):
        raise
      logger.warning(
          'StartNotify on %s for %s failed: %s', c2_path, periph_cid, exc
      )
      return

    if not self._is_peripheral_session_current(periph_cid, session_epoch):
      stopped = self._stop_peripheral_c2_ind_worker(
          periph_cid, expected_state=state_entry, call_stop_notify=True
      )
      if not stopped:
        with self._c2_notify_lock():
          still_inactive = periph_cid not in self._get_c2_prop_subs()
        if still_inactive:
          self._invoke_c2_stop_notify(periph_cid, app_conn, sender, c2_path)

  def _maybe_schedule_c2_notify(
      self, controller_id: str, peer_addr: str
  ) -> None:
    with self._state_lock():
      if not getattr(self, '_running', True):
        return
      epoch = self._get_peripheral_session_epochs().get(controller_id, 0)
    bridge = dict(self._snapshot_adapter_bridges()).get(controller_id)
    if bridge is None:
      return
    with self._bridge_lock(bridge):
      if not bridge.connected_handles:
        return
      conn_states = getattr(bridge.att_server, '_conn_states', None)
      if conn_states is not None:
        cccd_ready = any(
            any(v != 0 for v in st.cccd_states.values())
            for st in conn_states.values()
        )
      else:
        cccd_ready = any(v != 0 for v in bridge.att_server.cccd_states.values())
    with self._state_lock():
      if (
          not getattr(self, '_running', True)
          or self._get_peripheral_session_epochs().get(controller_id, 0)
          != epoch
      ):
        return
      self._get_c1_written_set().add(controller_id)
    if cccd_ready:

      def _deferred_c2_notify():
        time.sleep(0.05)
        self._dispatch_c2_notify_acquire(controller_id, peer_addr, epoch)

      threading.Thread(target=_deferred_c2_notify, daemon=True).start()

  def _deliver_peripheral_c1_write(
      self, controller_id: str, data: bytes
  ) -> None:
    """Forwards one C1 ATT Write payload into the peripheral socket or D-Bus."""
    peer_addr = self._resolve_peripheral_peer_addr(controller_id)
    with self._state_lock():
      has_c1 = controller_id in self._peripheral_c1_fds
      method_mode = controller_id in self._get_c1_method_mode_set()
    if not has_c1 and not method_mode:
      self._acquire_peripheral_gatt_sockets(controller_id, peer_addr)
    with self._state_lock():
      method_mode = controller_id in self._get_c1_method_mode_set()
    if method_mode:
      if self._call_peripheral_c1_write_value(controller_id, peer_addr, data):
        self._maybe_schedule_c2_notify(controller_id, peer_addr)
      return
    deadline = time.time() + 1.5
    while time.time() < deadline:
      with self._state_lock():
        method_mode = controller_id in self._get_c1_method_mode_set()
        fd = self._peripheral_c1_fds.get(controller_id)
      if method_mode:
        if self._call_peripheral_c1_write_value(controller_id, peer_addr, data):
          self._maybe_schedule_c2_notify(controller_id, peer_addr)
        return
      if fd is not None:
        try:
          os.write(fd, data)
        except OSError as exc:
          logger.debug('write to c1_fd failed: %s', exc)
        self._maybe_schedule_c2_notify(controller_id, peer_addr)
        return
      time.sleep(0.02)

  def _on_peripheral_cccd_write(
      self, controller_id: str, attr_handle: int, cccd_val: int
  ) -> None:
    """Triggers AcquireNotify after Central enables C2 CCCD indications."""
    del attr_handle
    with self._state_lock():
      has_c1 = controller_id in self._get_c1_written_set()
      epoch = self._get_peripheral_session_epochs().get(controller_id, 0)
    if (
        cccd_val == 0
        or not has_c1
        or not self._is_peripheral_connected(controller_id)
    ):
      return
    peer_addr = self._resolve_peripheral_peer_addr(controller_id)

    def _deferred_c2_notify():
      time.sleep(0.05)
      self._dispatch_c2_notify_acquire(controller_id, peer_addr, epoch)

    threading.Thread(target=_deferred_c2_notify, daemon=True).start()

  def _on_central_c2_indication(self, controller_id: str, data: bytes) -> None:
    """Emits PropertiesChanged('Value') on char01 when C2 indication arrives."""
    bridge = dict(self._snapshot_adapter_bridges()).get(controller_id)
    if not self._running or bridge is None:
      return
    with self._bridge_lock(bridge):
      peer_addr = next(iter(bridge.connected_handles.values()), None)
    if not peer_addr:
      return
    c2_path = (
        f'/org/bluez/{controller_id}/dev_{peer_addr.replace(":", "_")}'
        '/service00/char01'
    )
    try:
      from gi.repository import GLib  # pylint: disable=g-import-not-at-top

      self._emit_all(
          c2_path,
          'org.freedesktop.DBus.Properties',
          'PropertiesChanged',
          GLib.Variant(
              '(sa{sv}as)',
              (
                  'org.bluez.GattCharacteristic1',
                  {'Value': GLib.Variant('ay', list(data))},
                  [],
              ),
          ),
      )
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug('c2 indication emit notice: %s', exc)

  def _on_peripheral_c2_confirm(self, controller_id: str) -> None:
    """Delivers ATT indication confirmation to peripheral C2 characteristic.

    Calls BlueZ's ``org.bluez.GattCharacteristic1.Confirm`` D-Bus method (which
    all Matter Linux BlueZ versions <= 5.73 and >= 5.80 handle), releasing any
    1-in-flight method-based indication waiter and falling back to writing a
    1-byte confirmation to ``c2_fd`` in FD mode if D-Bus ``Confirm`` fails.
    """
    with self._c2_notify_lock():
      ind_entry = self._get_c2_ind_state().get(controller_id)
    confirmed_via_dbus = False
    try:
      with self._state_lock():
        app_entry = self._registered_apps.get(controller_id)
        app_conn = self._registered_app_conns.get(controller_id, self._conn)
      if app_entry and app_conn is not None and hasattr(app_conn, 'call_sync'):
        sender, app_path = app_entry
        c2_path = self._resolve_peripheral_char_path(
            controller_id, 'c2', app_path
        )
        cache_key = (controller_id, sender, c2_path)
        with self._state_lock():
          skip_confirm = cache_key in self._get_c2_confirm_unsupported()
        if not skip_confirm:
          try:
            from gi.repository import Gio  # pylint: disable=g-import-not-at-top

            app_conn.call_sync(
                sender,
                c2_path,
                'org.bluez.GattCharacteristic1',
                'Confirm',
                None,
                None,
                Gio.DBusCallFlags.NONE,
                1000,
                None,
            )
            confirmed_via_dbus = True
          except Exception as exc:  # pylint: disable=broad-exception-caught
            if is_gatt_acquire_unsupported_error(str(exc)):
              with self._state_lock():
                self._get_c2_confirm_unsupported().add(cache_key)
            logger.debug(
                'D-Bus C2 Confirm failed for %s (%s)',
                controller_id,
                exc,
            )
    finally:
      if ind_entry is not None:
        ind_entry[1].set()
    if ind_entry is not None or confirmed_via_dbus:
      return
    with self._state_lock():
      fd = self._peripheral_c2_fds.get(controller_id)
    if fd is not None:
      try:
        os.write(fd, b'\x01')
      except OSError as exc:
        logger.debug('write to c2_fd confirm failed: %s', exc)

  def _acquire_peripheral_gatt_sockets(
      self,
      periph_cid: str,
      central_bd_addr: str,
      expected_epoch: Optional[int] = None,
  ) -> None:
    """Acquires C1 write SEQPACKET FD from peripheral app.

    Matter's Linux BlueZ peripheral (`BluezEndpoint.cpp`) exports
    `org.bluez.GattCharacteristic1.AcquireWrite` on `/service/c1`, returning a
    Unix `SOCK_SEQPACKET` file descriptor via D-Bus `GUnixFDList`. Writing raw
    BTP v4 frames into `c1_fd` delivers them directly into Matter's
    `BLEManagerImpl` event loop with sub-millisecond latency.
    """
    if not self._is_peripheral_connected(periph_cid):
      return
    with self._state_lock():
      cur_epoch = self._get_peripheral_session_epochs().get(periph_cid, 0)
      if not self._running or (
          expected_epoch is not None and cur_epoch != expected_epoch
      ):
        return
      session_epoch = cur_epoch
      app_entry = self._registered_apps.get(periph_cid)
      app_conn = self._registered_app_conns.get(periph_cid, self._conn)
    if not app_entry or app_conn is None:
      return
    sender, app_path = app_entry
    periph_dev_path = self._export_device_gatt_tree(periph_cid, central_bd_addr)
    try:
      from gi.repository import GLib  # pylint: disable=g-import-not-at-top

      objs = self._build_managed_objects_dict()
      if periph_dev_path in objs:
        if self._mark_device_announced(periph_dev_path):
          self._emit_all(
              '/',
              'org.freedesktop.DBus.ObjectManager',
              'InterfacesAdded',
              GLib.Variant(
                  '(oa{sa{sv}})', (periph_dev_path, objs[periph_dev_path])
              ),
          )
        self._emit_all(
            periph_dev_path,
            'org.freedesktop.DBus.Properties',
            'PropertiesChanged',
            GLib.Variant(
                '(sa{sv}as)',
                (
                    'org.bluez.Device1',
                    {
                        'Connected': GLib.Variant('b', True),
                        'ServicesResolved': GLib.Variant('b', True),
                    },
                    [],
                ),
            ),
        )
      with self._state_lock():
        need_c1 = (
            periph_cid not in self._peripheral_c1_fds
            and periph_cid not in self._get_c1_method_mode_set()
        )
      if need_c1 and self._is_peripheral_session_current(
          periph_cid, session_epoch
      ):
        c1_path = self._resolve_peripheral_char_path(periph_cid, 'c1', app_path)
        acquire_errors: list[str] = []
        c1_fd = acquire_gatt_characteristic_fd(
            app_conn,
            sender,
            c1_path,
            'AcquireWrite',
            periph_dev_path,
            error_out=acquire_errors,
        )
        connected = self._is_peripheral_connected(periph_cid)
        if c1_fd is not None:
          stale_fd = None
          with self._state_lock():
            epoch_ok = (
                self._get_peripheral_session_epochs().get(periph_cid, 0)
                == session_epoch
            )
            if (
                periph_cid in self._peripheral_c1_fds
                or not self._running
                or not connected
                or not epoch_ok
            ):
              stale_fd = c1_fd
            else:
              self._peripheral_c1_fds[periph_cid] = c1_fd
          if stale_fd is not None:
            self._shutdown_and_close_fd(stale_fd)
        elif any(
            is_gatt_acquire_unsupported_error(err) for err in acquire_errors
        ):
          with self._state_lock():
            epoch_ok = (
                self._get_peripheral_session_epochs().get(periph_cid, 0)
                == session_epoch
            )
            if self._running and connected and epoch_ok:
              self._get_c1_method_mode_set().add(periph_cid)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug('AcquireWrite skipped: %s', exc)

  def _acquire_peripheral_c2_notify(
      self,
      periph_cid: str,
      central_bd_addr: str,
      expected_epoch: Optional[int] = None,
  ) -> None:
    """Acquires C2 notify FD or falls back to PropertiesChanged+StartNotify."""
    if not self._is_peripheral_connected(periph_cid):
      return
    with self._state_lock():
      cur_epoch = self._get_peripheral_session_epochs().get(periph_cid, 0)
      with self._c2_notify_lock():
        c2_sub_active = periph_cid in self._get_c2_prop_subs()
      if (
          not self._running
          or periph_cid in self._peripheral_c2_fds
          or c2_sub_active
          or (expected_epoch is not None and cur_epoch != expected_epoch)
      ):
        return
      session_epoch = cur_epoch
      app_entry = self._registered_apps.get(periph_cid)
      app_conn = self._registered_app_conns.get(periph_cid, self._conn)
      method_mode = periph_cid in self._get_c1_method_mode_set()
    if not app_entry or app_conn is None:
      return
    sender, app_path = app_entry
    c2_path = self._resolve_peripheral_char_path(periph_cid, 'c2', app_path)
    if method_mode:
      self._start_peripheral_c2_notify_method(
          periph_cid, app_conn, sender, c2_path, expected_epoch=session_epoch
      )
      return
    periph_dev_path = (
        f'/org/bluez/{periph_cid}/dev_{central_bd_addr.replace(":", "_")}'
    )
    acquire_errors: list[str] = []
    c2_fd = acquire_gatt_characteristic_fd(
        app_conn,
        sender,
        c2_path,
        'AcquireNotify',
        periph_dev_path,
        error_out=acquire_errors,
    )
    connected = self._is_peripheral_connected(periph_cid)
    if c2_fd is not None:
      stale_fd = None
      with self._state_lock():
        epoch_ok = (
            self._get_peripheral_session_epochs().get(periph_cid, 0)
            == session_epoch
        )
        if (
            periph_cid in self._peripheral_c2_fds
            or not self._running
            or not connected
            or not epoch_ok
        ):
          stale_fd = c2_fd
        else:
          self._peripheral_c2_fds[periph_cid] = c2_fd
      if stale_fd is not None:
        self._shutdown_and_close_fd(stale_fd)
        return
      threading.Thread(
          target=self._pump_peripheral_c2_fd,
          args=(periph_cid, c2_fd),
          daemon=True,
      ).start()
    elif any(is_gatt_acquire_unsupported_error(err) for err in acquire_errors):
      if not self._is_peripheral_session_current(periph_cid, session_epoch):
        return
      self._start_peripheral_c2_notify_method(
          periph_cid, app_conn, sender, c2_path, expected_epoch=session_epoch
      )

  def _pump_peripheral_c2_fd(self, periph_cid: str, c2_fd: int) -> None:
    """Reads indications from peripheral C2 fd and sends over H4 TCP ACL."""
    bridge = dict(self._snapshot_adapter_bridges()).get(periph_cid)
    while self._running and bridge is not None:
      try:
        data = os.read(c2_fd, 512)
        if not data:
          break
        with self._bridge_lock(bridge):
          handle = next(iter(bridge.connected_handles.keys()), None)
        if handle is not None:
          h4 = bridge.h4_client
          if h4 is not None:
            with h4._cv:  # pylint: disable=protected-access
              # pylint: disable=protected-access
              if h4._connections and handle not in h4._connections:
                handle = next(iter(h4._connections.keys()))
          bridge.send_indication(handle, data)
      except (BlockingIOError, InterruptedError):
        time.sleep(0.005)
      except OSError:
        break

  @staticmethod
  def _resolve_peripheral_conn_handle(p_bridge, central_bd_addr: str) -> int:
    """Resolves the active connection handle on `p_bridge` for central."""
    if not p_bridge.h4_client:
      return 0x0040
    target_addr = central_bd_addr.upper()
    with p_bridge.h4_client._cv:  # pylint: disable=protected-access
      conns = (
          p_bridge.h4_client._connections  # pylint: disable=protected-access
      )
      for ch, cdata in conns.items():
        if str(cdata.get('peer_bd_addr', '')).upper() == target_addr:
          return ch
      if conns:
        return next(iter(conns.keys()))
    return 0x0040

  def _connect_device_worker(
      self,
      cid: str,
      bridge: VirtualBluezAdapterBridge,
      object_path: str,
      invocation,
  ) -> None:
    """Establishes an LE connection and emits BlueZ connected signals."""
    from gi.repository import GLib  # pylint: disable=g-import-not-at-top

    parts = object_path.split('/')
    dev_part = parts[4] if len(parts) > 4 else parts[-1]
    peer_addr = dev_part.replace('dev_', '').replace('_', ':')
    try:
      bridge.connect_to_peripheral(peer_addr)
      for p_cid, p_bridge in self._snapshot_adapter_bridges():
        if p_bridge.bd_addr.upper() != peer_addr.upper():
          continue
        p_handle = self._resolve_peripheral_conn_handle(
            p_bridge, bridge.bd_addr
        )
        with self._bridge_lock(p_bridge):
          p_bridge.discovered_peripherals[bridge.bd_addr] = {
              'bd_addr': bridge.bd_addr,
              'rssi': -45,
              'discriminator': 0,
          }
          p_bridge.connected_handles[p_handle] = bridge.bd_addr
        self._acquire_peripheral_gatt_sockets(p_cid, bridge.bd_addr)
      self._export_device_gatt_tree(cid, peer_addr)
      objs = self._build_managed_objects_dict()
      # The Device1 object already exists; only announce its GATT children.
      self._emit_gatt_tree_added(object_path, objs, include_device_path=False)
      self._emit_all(
          object_path,
          'org.freedesktop.DBus.Properties',
          'PropertiesChanged',
          GLib.Variant(
              '(sa{sv}as)',
              (
                  'org.bluez.Device1',
                  {
                      'Connected': GLib.Variant('b', True),
                      'ServicesResolved': GLib.Variant('b', True),
                  },
                  [],
              ),
          ),
      )
      invocation.return_value(None)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      invocation.return_dbus_error('org.bluez.Error.Failed', str(exc))

  def _on_peripheral_disconnected(
      self, controller_id: str, handle: int, peer_addr: str
  ) -> None:
    """Cleans up peripheral GATT state and emits Device1 Connected=False."""
    del handle
    if not getattr(self, '_running', True):
      return
    with self._state_lock():
      is_registered = controller_id in getattr(self, '_registered_apps', ())
    if is_registered:
      self._close_peripheral_fds(controller_id)
    if not peer_addr:
      return
    periph_dev = f'/org/bluez/{controller_id}/dev_{peer_addr.replace(":", "_")}'
    try:
      from gi.repository import GLib  # pylint: disable=g-import-not-at-top

      self._emit_all(
          periph_dev,
          'org.freedesktop.DBus.Properties',
          'PropertiesChanged',
          GLib.Variant(
              '(sa{sv}as)',
              (
                  'org.bluez.Device1',
                  {'Connected': GLib.Variant('b', False)},
                  [],
              ),
          ),
      )
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug(
          'Peripheral disconnect signal emit notice for %s: %s',
          periph_dev,
          exc,
      )

  def _close_peripheral_fds(self, p_cid: str) -> None:
    """Closes and removes open C1/C2 FDs and D-Bus notify state for p_cid."""
    self._stop_c1_writer(p_cid)
    fds_to_close = []
    with self._state_lock():
      epochs = self._get_peripheral_session_epochs()
      epochs[p_cid] = epochs.get(p_cid, 0) + 1
      self._get_c1_written_set().discard(p_cid)
      self._get_c1_method_mode_set().discard(p_cid)
      for fd_map in (self._peripheral_c1_fds, self._peripheral_c2_fds):
        fd = fd_map.pop(p_cid, None)
        if fd is not None:
          fds_to_close.append(fd)
    self._stop_peripheral_c2_ind_worker(p_cid)
    for fd in fds_to_close:
      self._shutdown_and_close_fd(fd)

  @staticmethod
  def _disconnect_bridge_handles(
      bridge: VirtualBluezAdapterBridge, peer_addr: Optional[str] = None
  ) -> bool:
    """Sends HCI Disconnect (0x0406) for a bridge's handles to peer_addr.

    With peer_addr=None every handle is disconnected. Disconnected handles
    are removed from connected_handles together with their cached GATT
    discovery, so a reconnect re-runs discovery. Returns True if a matching
    connection remains live because its generation advanced while unlocked.
    """
    with bridge._lock:  # pylint: disable=protected-access
      # Remember each handle's generation: it may be reused while unlocked.
      # pylint: disable=protected-access
      gens = bridge._active_conn_generations
      handles = [
          (h, gens.get(h))
          for h, addr in bridge.connected_handles.items()
          if peer_addr is None or str(addr).upper() == peer_addr.upper()
      ]
    if bridge.h4_client is not None:
      for handle, _ in handles:
        try:
          bridge.h4_client.send_command(
              0x0406, struct.pack('<HB', handle, 0x13), timeout=1.0
          )
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.debug(
              'Failed sending HCI Disconnect for handle 0x%04X: %s',
              handle,
              exc,
          )
    with bridge._lock:  # pylint: disable=protected-access
      for handle, gen in handles:
        if gens.get(handle) != gen:
          continue  # Reused or already removed while unlocked.
        bridge.connected_handles.pop(handle, None)
        bridge.discovered_gatt.pop(handle, None)
      return any(
          peer_addr is None or str(addr).upper() == peer_addr.upper()
          for addr in bridge.connected_handles.values()
      )

  def _disconnect_device(
      self,
      bridge: VirtualBluezAdapterBridge,
      object_path: str,
      invocation,
  ) -> None:
    """Disconnects an LE peripheral and closes acquired GATT FDs."""
    from gi.repository import GLib  # pylint: disable=g-import-not-at-top

    parts = object_path.split('/')
    dev_part = parts[4] if len(parts) > 4 else parts[-1]
    peer_addr = dev_part.replace('dev_', '').replace('_', ':')
    if self._disconnect_bridge_handles(bridge, peer_addr):
      if invocation is not None:
        invocation.return_value(None)
      return
    with self._state_lock():
      is_registered_app = bridge.controller_id in getattr(
          self, '_registered_apps', ()
      )
    with self._bridge_lock(bridge):
      has_conns = bool(bridge.connected_handles)
    if is_registered_app and not has_conns:
      self._close_peripheral_fds(bridge.controller_id)
    disconnected_props = GLib.Variant(
        '(sa{sv}as)',
        ('org.bluez.Device1', {'Connected': GLib.Variant('b', False)}, []),
    )
    for p_cid, p_bridge in self._snapshot_adapter_bridges():
      if p_bridge.bd_addr.upper() != peer_addr.upper():
        continue
      if not self._disconnect_bridge_handles(p_bridge, bridge.bd_addr):
        self._close_peripheral_fds(p_cid)
        periph_dev = (
            f'/org/bluez/{p_cid}/dev_{bridge.bd_addr.replace(":", "_")}'
        )
        self._emit_all(
            periph_dev,
            'org.freedesktop.DBus.Properties',
            'PropertiesChanged',
            disconnected_props,
        )
    self._emit_all(
        object_path,
        'org.freedesktop.DBus.Properties',
        'PropertiesChanged',
        disconnected_props,
    )
    if invocation is not None:
      invocation.return_value(None)

  def _handle_gatt_char_method(
      self,
      bridge: Optional[VirtualBluezAdapterBridge],
      method_name: str,
      parameters,
      invocation,
  ) -> None:
    """Handles org.bluez.GattCharacteristic1 D-Bus method calls."""
    from gi.repository import GLib  # pylint: disable=g-import-not-at-top

    if method_name == 'WriteValue' and bridge is not None:
      val_bytes = bytes(parameters.unpack()[0])

      def _write_worker():
        try:
          with self._bridge_lock(bridge):
            handle = next(iter(bridge.connected_handles.keys()), None)
          if handle is not None:
            bridge.write_request(handle, val_bytes)
          invocation.return_value(None)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.warning('WriteValue failed for %s: %s', bridge.bd_addr, exc)
          invocation.return_dbus_error('org.bluez.Error.Failed', str(exc))

      if self._on_glib_mainloop_thread():
        threading.Thread(target=_write_worker, daemon=True).start()
      else:
        _write_worker()
      return
    if method_name == 'ReadValue':
      invocation.return_value(GLib.Variant('(ay)', ([],)))
      return
    if method_name == 'StartNotify' and bridge is not None:
      logger.info('StartNotify called for %s', bridge.bd_addr)
      invocation.return_value(None)
      with self._bridge_lock(bridge):
        peer_addr = next(iter(bridge.connected_handles.values()), None)
      if peer_addr is not None:
        threading.Thread(
            target=self._notify_peripheral_c2_subscribers,
            args=(bridge, peer_addr),
            daemon=True,
        ).start()
      return
    invocation.return_value(None)
