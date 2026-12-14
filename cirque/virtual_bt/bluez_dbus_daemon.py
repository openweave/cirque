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
"""Userspace BlueZ org.bluez D-Bus service daemon (not bluetoothd).

Backed by TCP VirtualBluetoothServer and H4 bridges.
"""

import argparse
import json
import logging
import os
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Dict, Optional, Sequence, Tuple

from cirque.virtual_bt.bluez_gatt_helpers import (
    BLUEZ_INTROSPECT_XML,
    build_dbus_bus_conf_xml,
    clear_bridge_unconnected_discoveries,
    extract_peripheral_char_paths,
    handle_bluez_adapter_method,
    query_advertisement_discriminator,
    query_advertisement_service_data,
    query_app_managed_objects,
)
from cirque.virtual_bt.bluez_gatt_mixin import BluezGattPeripheralMixin
from cirque.virtual_bt.client import VirtualBtControlClient
from cirque.virtual_bt.docker_hci_bridge import (
    DockerVirtualBtManager,
    VirtualBluezAdapterBridge,
    validate_controller_id,
)
from cirque.virtual_bt.server import VirtualBluetoothServer

logger = logging.getLogger('VirtualBtBluezDbus')


def _extract_unix_socket_path(dbus_address: str) -> Optional[str]:
  """Extracts the path component from a `unix:path=...` D-Bus address."""
  addr = dbus_address.strip()
  if not addr.startswith('unix:'):
    return None
  for part in addr[len('unix:') :].split(','):
    if part.startswith('path='):
      path = part[len('path=') :].strip()
      return path or None
  return None


class BluezDbusVirtualService(BluezGattPeripheralMixin):
  """Exposes /org/bluez/hci* on D-Bus backed by H4-over-TCP bridges.

  Honest userspace BlueZ-compatible service stand-in, not official bluetoothd.
  """

  def __init__(self, docker_manager: DockerVirtualBtManager):
    self.docker_manager = docker_manager
    self.dbus_dir = docker_manager.dbus_dir
    self.socket_path = os.path.join(self.dbus_dir, 'system_bus_socket')
    self.bus_address = f'unix:path={self.socket_path}'
    self._dbus_proc: Optional[subprocess.Popen] = None
    self._running = False
    self._thread: Optional[threading.Thread] = None
    self._loop = None
    self._conn = None
    self._conns: Dict[str, object] = {}
    self._owner_id: int = 0
    self._owner_ids: list[int] = []
    self._reg_ids: list[int] = []
    self._exported_paths: set[str] = set()
    self._exported_paths_by_conn: Dict[int, set[str]] = {}
    self._lock = threading.RLock()
    self._registered_apps: Dict[str, Tuple[str, str]] = {}
    self._registered_app_conns: Dict[str, object] = {}
    self._registered_advs: Dict[str, Tuple[str, str]] = {}
    self._peripheral_char_paths: Dict[str, Dict[str, str]] = {}
    self._peripheral_c1_fds: Dict[str, int] = {}
    self._peripheral_c2_fds: Dict[str, int] = {}
    self._c1_written_controllers: set[str] = set()
    self._discovered_dev_paths: set[str] = set()

  def _ensure_dedicated_dbus_daemon(self) -> bool:
    """Starts a permissive dbus-daemon in /tmp/cirque_virtual_bt/dbus."""
    # Reap a daemon left by an earlier start() that did not finish, so it is
    # not orphaned when self._dbus_proc is reassigned below.
    self._stop_dbus_proc()
    os.makedirs(self.dbus_dir, exist_ok=True)
    if os.path.exists(self.socket_path):
      try:
        os.unlink(self.socket_path)
      except OSError as exc:
        logger.debug('Could not unlink old socket %s: %s', self.socket_path, exc)
    dbus_bin = shutil.which('dbus-daemon')
    if not dbus_bin:
      return False
    conf_path = os.path.join(self.dbus_dir, 'bus.conf')
    with open(conf_path, 'w', encoding='utf-8') as f:
      f.write(build_dbus_bus_conf_xml(self.socket_path))
    self._dbus_proc = subprocess.Popen(
        [dbus_bin, f'--config-file={conf_path}', '--nofork', '--nopidfile'],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
      deadline = time.time() + 3.0
      while time.time() < deadline:
        try:
          st = os.lstat(self.socket_path)
        except OSError:
          st = None
        if st is not None and stat.S_ISSOCK(st.st_mode):
          try:
            os.chmod(self.socket_path, 0o666)
          except OSError as exc:
            logger.debug(
                'Could not chmod socket %s: %s', self.socket_path, exc
            )
          return True
        time.sleep(0.02)
    except BaseException:
      self._stop_dbus_proc()
      raise
    # The daemon never created its socket; do not leave it running.
    self._stop_dbus_proc()
    return False

  def _stop_dbus_proc(self) -> None:
    """Terminates (or kills) and reaps the dedicated dbus-daemon, if any."""
    proc, self._dbus_proc = self._dbus_proc, None
    if proc is None:
      return
    try:
      proc.terminate()
      proc.wait(timeout=2.0)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug('Terminating D-Bus process failed: %s', exc)
      try:
        proc.kill()
        proc.wait(timeout=2.0)
      except Exception as kill_exc:  # pylint: disable=broad-exception-caught
        logger.debug('Killing D-Bus process failed: %s', kill_exc)

  def _reset_registration(self) -> None:
    """Drops the org.bluez connection and loop of a start() that failed."""
    self._running = False
    loop, self._loop = self._loop, None
    if loop is not None:
      try:
        loop.quit()
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug('Quitting GLib main loop failed: %s', exc)
    self._thread = None
    with self._lock:
      conn, self._conn = self._conn, None
      if conn is not None and self._conns.get('default') is conn:
        del self._conns['default']
        self._exported_paths_by_conn.pop(id(conn), None)

  def start(self, dbus_address: Optional[str] = None) -> bool:
    """Starts the D-Bus service (dedicated daemon or given bus address).

    Returns False when org.bluez cannot be registered. A dedicated
    dbus-daemon that did come up is kept in that case, since containers
    mount its socket; stop() reaps it. If start() raises, everything it
    acquired, including the dbus-daemon, is released.
    """
    if self._running:
      return True
    try:
      return self._start_bluez_service(dbus_address=dbus_address)
    except BaseException:
      self._reset_registration()
      self._stop_dbus_proc()
      raise

  def _start_bluez_service(self, dbus_address: Optional[str] = None) -> bool:
    explicit_addr = (dbus_address or '').strip()
    has_dedicated = (
        False if explicit_addr else self._ensure_dedicated_dbus_daemon()
    )
    if (
        not explicit_addr
        and not has_dedicated
        and not os.path.exists('/var/run/dbus/system_bus_socket')
    ):
      logger.info('No D-Bus socket available; skipping org.bluez registration')
      return False
    try:
      from gi.repository import Gio, GLib  # pylint: disable=g-import-not-at-top
    except ImportError:
      logger.info('PyGObject Gio/GLib not installed; skipping org.bluez bind')
      return False

    try:
      conn_flags = (
          Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
          | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
      )
      if explicit_addr:
        sock_path = _extract_unix_socket_path(explicit_addr)
        if sock_path and not self._wait_for_socket_file(
            sock_path, chmod_socket=False
        ):
          logger.warning('D-Bus socket unavailable at %s', sock_path)
          return False
        self._conn = Gio.DBusConnection.new_for_address_sync(
            explicit_addr, conn_flags, None, None
        )
      elif has_dedicated:
        self._conn = Gio.DBusConnection.new_for_address_sync(
            self.bus_address, conn_flags, None, None
        )
      else:
        self._conn = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)

      self._conns['default'] = self._conn
      self._register_root_on_conn(self._conn)
      self._loop = GLib.MainLoop()
      self._running = True
      self._thread = threading.Thread(
          target=self._loop.run, name='virtual-bt-bluez-dbus', daemon=True
      )
      self._thread.start()
      return True
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.warning('Could not register org.bluez on D-Bus: %s', exc)
      self._reset_registration()
      return False

  def _all_connections(self) -> list:
    with self._lock:
      conns = [c for c in self._conns.values() if c is not None]
      if not conns and self._conn is not None:
        conns = [self._conn]
      return conns

  def _emit_all(
      self, obj_path: str, iface_name: str, sig_name: str, params
  ) -> None:
    for conn in self._all_connections():
      try:
        conn.emit_signal(None, obj_path, iface_name, sig_name, params)
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug('Signal emission failed on connection: %s', exc)

  def _register_root_on_conn(self, conn) -> None:
    from gi.repository import Gio  # pylint: disable=g-import-not-at-top

    exported = self._exported_paths_by_conn.setdefault(id(conn), set())
    if '/' in exported:
      return
    node_info = Gio.DBusNodeInfo.new_for_xml(BLUEZ_INTROSPECT_XML)
    self._reg_ids.append(
        conn.register_object(
            '/',
            node_info.lookup_interface('org.freedesktop.DBus.ObjectManager'),
            self._handle_method_call,
            self._handle_get_property,
            None,
        )
    )
    owner_id = Gio.bus_own_name_on_connection(
        conn,
        'org.bluez',
        Gio.BusNameOwnerFlags.ALLOW_REPLACEMENT | Gio.BusNameOwnerFlags.REPLACE,
        None,
        None,
    )
    if not self._owner_id:
      self._owner_id = owner_id
    self._owner_ids.append(owner_id)
    exported.add('/')

  def _register_adapter_on_conn(self, conn, controller_id: str) -> None:
    from gi.repository import Gio  # pylint: disable=g-import-not-at-top

    exported = self._exported_paths_by_conn.setdefault(id(conn), set())
    obj_path = f'/org/bluez/{controller_id}'
    if obj_path in exported:
      return
    node_info = Gio.DBusNodeInfo.new_for_xml(BLUEZ_INTROSPECT_XML)
    for iface_name in (
        'org.bluez.Adapter1',
        'org.bluez.GattManager1',
        'org.bluez.LEAdvertisingManager1',
    ):
      self._reg_ids.append(
          conn.register_object(
              obj_path,
              node_info.lookup_interface(iface_name),
              self._handle_method_call,
              self._handle_get_property,
              self._handle_set_property,
          )
      )
    exported.add(obj_path)
    self._exported_paths.add(obj_path)

  def _register_device_on_conn(self, conn, dev_path: str) -> None:
    from gi.repository import Gio  # pylint: disable=g-import-not-at-top

    exported = self._exported_paths_by_conn.setdefault(id(conn), set())
    if dev_path in exported:
      return
    node_info = Gio.DBusNodeInfo.new_for_xml(BLUEZ_INTROSPECT_XML)
    svc_path = f'{dev_path}/service00'
    for path, iface in (
        (dev_path, 'org.bluez.Device1'),
        (svc_path, 'org.bluez.GattService1'),
        (f'{svc_path}/char00', 'org.bluez.GattCharacteristic1'),
        (f'{svc_path}/char01', 'org.bluez.GattCharacteristic1'),
    ):
      self._reg_ids.append(
          conn.register_object(
              path,
              node_info.lookup_interface(iface),
              self._handle_method_call,
              self._handle_get_property,
              self._handle_set_property,
          )
      )
    exported.add(dev_path)
    self._exported_paths.add(dev_path)

  def _wait_for_socket_file(
      self,
      socket_path: str,
      chmod_socket: bool = False,
      timeout_s: float = 8.0,
  ) -> bool:
    """Waits up to timeout_s for a real Unix domain socket at socket_path."""
    deadline = time.monotonic() + timeout_s
    while True:
      try:
        st = os.lstat(socket_path)
      except FileNotFoundError:
        st = None
      except OSError as exc:
        logger.warning('Cannot stat D-Bus socket %s: %s', socket_path, exc)
        return False
      if st is not None:
        if not stat.S_ISSOCK(st.st_mode):
          logger.warning(
              'Refusing non-socket D-Bus path %s (mode=%#o)',
              socket_path,
              stat.S_IFMT(st.st_mode),
          )
          return False
        if chmod_socket:
          try:
            os.chmod(socket_path, 0o666)
          except OSError as exc:
            logger.debug(
                'Could not chmod container socket %s: %s', socket_path, exc
            )
        return True
      if time.monotonic() >= deadline:
        return False
      time.sleep(0.05)

  def attach_bus_address(
      self,
      controller_id: str,
      dbus_address: str,
      *,
      chmod_socket: bool = False,
  ) -> bool:
    """Attaches org.bluez onto the specified D-Bus address."""
    if not self._running:
      logger.warning(
          'BluezDbusVirtualService not running; cannot attach %s',
          controller_id,
      )
      return False
    sock_path = _extract_unix_socket_path(dbus_address)
    if sock_path and not self._wait_for_socket_file(
        sock_path, chmod_socket=chmod_socket
    ):
      logger.warning(
          'Container D-Bus socket unavailable for %s at %s',
          controller_id,
          sock_path,
      )
      return False
    try:
      from gi.repository import Gio  # pylint: disable=g-import-not-at-top

      conn = Gio.DBusConnection.new_for_address_sync(
          dbus_address,
          Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
          | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
          None,
          None,
      )
      with self._lock:
        self._conns[controller_id] = conn
        self._register_root_on_conn(conn)
        for cid in list(self.docker_manager.adapter_bridges.keys()):
          self._register_adapter_on_conn(conn, cid)
        for path in [p for p in self._exported_paths if '/dev_' in p]:
          self._register_device_on_conn(conn, path)
      return True
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.warning('Attach bus failed (%s): %s', controller_id, exc)
      return False

  def attach_container_bus(self, controller_id: str, socket_path: str) -> bool:
    """Attaches org.bluez onto a container's /run/dbus/system_bus_socket."""
    return self.attach_bus_address(
        controller_id, f'unix:path={socket_path}', chmod_socket=True
    )

  def detach_container_bus(self, controller_id: str) -> None:
    """Detaches and closes the container D-Bus connection for controller_id."""
    with self._lock:
      conn = self._conns.pop(controller_id, None)
      if conn is not None:
        self._exported_paths_by_conn.pop(id(conn), None)
        try:
          conn.close_sync(None)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.debug('Closing connection failed for %s: %s', controller_id, exc)

  def export_adapter(self, controller_id: str) -> None:
    """Exports /org/bluez/hciX interfaces and attaches H4 event callbacks."""
    bridge = self.docker_manager.adapter_bridges.get(controller_id)
    if bridge is not None:
      bridge.on_discovery_callback = (
          lambda addr, info, cid=controller_id: self._on_peripheral_discovered(
              cid, addr, info
          )
      )
      bridge.on_write_callback = (
          lambda data, cid=controller_id: self._on_peripheral_c1_write(
              cid, data
          )
      )
      bridge.on_indication_callback = (
          lambda data, cid=controller_id: self._on_central_c2_indication(
              cid, data
          )
      )
      bridge.on_indication_confirm_callback = (
          lambda cid=controller_id: self._on_peripheral_c2_confirm(cid)
      )
      bridge.on_connection_callback = (
          lambda handle, peer_addr, cid=controller_id: (
              self._acquire_peripheral_gatt_sockets(cid, peer_addr)
          )
      )
      bridge.on_disconnection_callback = (
          lambda handle, peer_addr, cid=controller_id: (
              self._on_peripheral_disconnected(cid, handle, peer_addr)
          )
      )
      bridge.on_cccd_callback = lambda handle, cccd_val, cid=controller_id: (
          self._on_peripheral_cccd_write(cid, handle, cccd_val)
      )
    if not self._running:
      return
    with self._lock:
      for conn in self._all_connections():
        try:
          self._register_adapter_on_conn(conn, controller_id)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.debug('Adapter export skipped for %s: %s', controller_id, exc)

  def _export_device_gatt_tree(self, controller_id: str, peer_addr: str) -> str:
    """Exports Device1, GattService1, and C1/C2 GattCharacteristic1 objects."""
    dev_path = f'/org/bluez/{controller_id}/dev_{peer_addr.replace(":", "_")}'
    if not self._running:
      return dev_path
    with self._lock:
      for conn in self._all_connections():
        try:
          self._register_device_on_conn(conn, dev_path)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.debug('Device export failed for %s: %s', dev_path, exc)
    return dev_path

  def _handle_adapter_method(
      self,
      bridge: Optional[VirtualBluezAdapterBridge],
      method_name: str,
      parameters: object,
      invocation: object,
  ) -> None:
    """Handles org.bluez.Adapter1 D-Bus method calls."""
    if method_name == 'StartDiscovery':
      with self._lock:
        conn_addrs = clear_bridge_unconnected_discoveries(bridge)
        if bridge is None:
          self._discovered_dev_paths.clear()
        else:
          prefix = f'/org/bluez/{bridge.controller_id}/dev_'
          self._discovered_dev_paths = {
              p
              for p in self._discovered_dev_paths
              if not p.startswith(prefix) or (
                  p[len(prefix):].replace('_', ':').upper() in conn_addrs
              )
          }
      if bridge is not None and bridge.h4_client is not None:
        bridge.h4_client.start_scanning(active=True)
      if invocation is not None:
        invocation.return_value(None)
      return
    if method_name == 'RemoveDevice':
      self._remove_adapter_device(
          bridge, parameters.unpack()[0], invocation
      )
      return
    handle_bluez_adapter_method(bridge, method_name, parameters, invocation)

  @staticmethod
  def _resolve_controller_id(object_path: str) -> str:
    """Extracts the controller ID from a /org/bluez/<cid>[/...] D-Bus path."""
    parts = object_path.split('/')
    if len(parts) > 3 and parts[1:3] == ['org', 'bluez'] and parts[3]:
      return parts[3]
    return 'hci0'

  def _register_application_impl(
      self,
      cid: str,
      bridge: Optional[VirtualBluezAdapterBridge],
      connection: object,
      sender: str,
      app_path: str,
      invocation: object,
  ) -> None:
    """Builds the dynamic ATT DB for RegisterApplication and replies on D-Bus."""
    try:
      self._close_peripheral_fds(cid)
      with self._lock:
        self._peripheral_char_paths.pop(cid, None)
        confirm_unsupported = self.__dict__.get('_c2_confirm_unsupported')
        if confirm_unsupported:
          confirm_unsupported.difference_update(
              {k for k in confirm_unsupported if k[0] == cid}
          )
      if bridge is not None:
        objs = query_app_managed_objects(connection, sender, app_path)
        # pylint: disable=g-import-not-at-top
        from cirque.virtual_bt.att_db import (
            build_att_database_from_gatt_objects,
        )

        bridge.set_att_database(build_att_database_from_gatt_objects(objs))
        char_paths = extract_peripheral_char_paths(
            objs,
            bridge.profile.write_char_uuid,
            bridge.profile.indicate_char_uuid,
        )
        with self._lock:
          self._peripheral_char_paths[cid] = char_paths
        logger.info(
            'Built dynamic ATT database for %s from registered app %s'
            ' (%d objects, char_paths=%s)',
            cid,
            app_path,
            len(objs),
            char_paths,
        )
      with self._lock:
        self._registered_apps[cid] = (sender, app_path)
        self._registered_app_conns[cid] = connection
      invocation.return_value(None)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.warning(
          'Failed building dynamic ATT database for %s: %s', cid, exc
      )
      invocation.return_dbus_error('org.bluez.Error.Failed', str(exc))

  def _handle_gatt_manager_method(
      self,
      cid: str,
      bridge: Optional[VirtualBluezAdapterBridge],
      connection: object,
      sender: str,
      method_name: str,
      parameters: object,
      invocation: object,
  ) -> None:
    """Handles org.bluez.GattManager1 D-Bus method calls."""
    if method_name == 'RegisterApplication':
      app_path = parameters.unpack()[0]
      if self._on_glib_mainloop_thread():
        threading.Thread(
            target=self._register_application_impl,
            args=(cid, bridge, connection, sender, app_path, invocation),
            daemon=True,
        ).start()
      else:
        self._register_application_impl(
            cid, bridge, connection, sender, app_path, invocation
        )
      return
    invocation.return_value(None)

  def _handle_adv_manager_method(
      self,
      cid: str,
      bridge: Optional[VirtualBluezAdapterBridge],
      connection: object,
      sender: str,
      method_name: str,
      parameters: object,
      invocation: object,
      *user_data: object,
  ) -> None:
    """Handles org.bluez.LEAdvertisingManager1 D-Bus method calls."""
    del user_data
    if method_name == 'RegisterAdvertisement' and bridge is not None:
      adv_path = parameters.unpack()[0]
      with self._lock:
        self._registered_advs[cid] = (sender, adv_path)

      def _register_adv_worker():
        try:
          raw_svc = query_advertisement_service_data(
              connection, sender, adv_path, bridge.profile
          )
          disc = (
              bridge.profile.discriminator_from_service_data(raw_svc)
              if raw_svc
              else None
          )
          if disc is None:
            disc = query_advertisement_discriminator(
                connection, sender, adv_path, bridge.profile
            )
          adv_kwargs = {}
          if (
              raw_svc
              and bridge.profile.name == 'Matter BTP'
              and len(raw_svc) >= 7
          ):
            vid, pid = struct.unpack('<HH', raw_svc[3:7])
            if vid is not None:
              adv_kwargs['vendor_id'] = vid
            if pid is not None:
              adv_kwargs['product_id'] = pid
            if len(raw_svc) >= 8:
              flags = raw_svc[7]
              adv_kwargs['additional_data'] = bool(flags & 0x01)
              adv_kwargs['extended_announcement'] = bool(flags & 0x02)
          logger.info(
              'RegisterAdvertisement for %s path=%s disc=%s extra=%s',
              cid,
              adv_path,
              disc,
              adv_kwargs,
          )
          bridge.start_profile_advertising(discriminator=disc, **adv_kwargs)
          invocation.return_value(None)
        except Exception as exc:  # pylint: disable=broad-exception-caught
          logger.warning(
              'RegisterAdvertisement failed for %s: %s', cid, exc
          )
          invocation.return_dbus_error('org.bluez.Error.Failed', str(exc))

      threading.Thread(target=_register_adv_worker, daemon=True).start()
      return
    if method_name == 'UnregisterAdvertisement' and bridge is not None:
      bridge.stop_profile_advertising()
    invocation.return_value(None)

  def _handle_method_call(
      self,
      connection: object,
      sender: str,
      object_path: str,
      interface_name: str,
      method_name: str,
      parameters: object,
      invocation: object,
      *user_data: object,
  ) -> None:
    """Dispatches incoming Gio.DBusInterfaceMethodCall invocations."""
    del user_data
    from gi.repository import GLib  # pylint: disable=g-import-not-at-top

    try:
      if (
          interface_name == 'org.freedesktop.DBus.ObjectManager'
          and method_name == 'GetManagedObjects'
      ):
        objs = self._build_managed_objects_dict()
        invocation.return_value(GLib.Variant('(a{oa{sa{sv}}})', (objs,)))
        return
      cid = self._resolve_controller_id(object_path)
      bridge = self.docker_manager.adapter_bridges.get(cid)
      if interface_name == 'org.bluez.Adapter1':
        self._handle_adapter_method(bridge, method_name, parameters, invocation)
      elif interface_name == 'org.bluez.GattManager1':
        self._handle_gatt_manager_method(
            cid, bridge, connection, sender, method_name, parameters, invocation
        )
      elif interface_name == 'org.bluez.LEAdvertisingManager1':
        self._handle_adv_manager_method(
            cid,
            bridge,
            connection,
            sender,
            method_name,
            parameters,
            invocation,
        )
      elif interface_name == 'org.bluez.Device1':
        if method_name == 'Connect' and bridge is not None:
          threading.Thread(
              target=self._connect_device_worker,
              args=(cid, bridge, object_path, invocation),
              daemon=True,
          ).start()
        elif method_name == 'Disconnect' and bridge is not None:
          self._disconnect_device(bridge, object_path, invocation)
        else:
          invocation.return_value(None)
      elif interface_name == 'org.bluez.GattCharacteristic1':
        self._handle_gatt_char_method(
            bridge, method_name, parameters, invocation
        )
      else:
        invocation.return_value(None)
    except Exception as exc:  # pylint: disable=broad-exception-caught
      invocation.return_dbus_error('org.bluez.Error.Failed', str(exc))

  def _handle_get_property(
      self,
      _connection: object,
      _sender: str,
      object_path: str,
      interface_name: str,
      property_name: str,
      *user_data: object,
  ) -> object:
    del _connection, _sender, user_data
    objs = self._build_managed_objects_dict()
    return objs.get(object_path, {}).get(interface_name, {}).get(property_name)

  def _handle_set_property(
      self,
      _connection: object,
      _sender: str,
      object_path: str,
      interface_name: str,
      property_name: str,
      value: object,
      *user_data: object,
  ) -> bool:
    del (
        _connection,
        _sender,
        object_path,
        interface_name,
        property_name,
        value,
        user_data,
    )
    return True

  def reset_connections(self) -> None:
    """Closes all acquired peripheral FDs and clears connection tracking."""
    with self._lock:
      with self._c2_notify_lock():
        c2_sub_cids = set(self._get_c2_prop_subs().keys())
      cids = list(
          set(self._peripheral_c1_fds.keys())
          | set(self._peripheral_c2_fds.keys())
          | set(self._get_c1_method_mode_set())
          | c2_sub_cids
      )
      self._discovered_dev_paths.clear()
      self._forget_announced_devices()
    for cid in cids:
      self._close_peripheral_fds(cid)
    bridges = []
    if self.docker_manager is not None:
      with self.docker_manager._lock:  # pylint: disable=protected-access
        bridges = list(self.docker_manager.adapter_bridges.values())
    for bridge in bridges:
      bridge.reset()

  def stop(self) -> None:
    self._running = False
    with self._lock:
      with self._c2_notify_lock():
        c2_sub_cids = set(self._get_c2_prop_subs().keys())
      cids = list(
          set(self._peripheral_c1_fds.keys())
          | set(self._peripheral_c2_fds.keys())
          | set(self._get_c1_method_mode_set())
          | c2_sub_cids
      )
      self._exported_paths_by_conn.clear()
    for cid in cids:
      self._close_peripheral_fds(cid)
    self._stop_all_c1_writers()
    self._forget_announced_devices()
    if self._loop is not None:
      try:
        self._loop.quit()
      except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.debug('Quitting GLib main loop failed: %s', exc)
      self._loop = None
    self._stop_dbus_proc()


def _controller_id_arg(value: str) -> str:
  """Argparse type validator for `--controller-id`."""
  try:
    return validate_controller_id(value)
  except ValueError as exc:
    raise argparse.ArgumentTypeError(str(exc)) from exc


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
  """Parses CLI arguments for the standalone org.bluez D-Bus service."""
  parser = argparse.ArgumentParser(
      description=(
          'Standalone Cirque virtual org.bluez D-Bus daemon backed by'
          ' VirtualBluetoothServer.'
      )
  )
  parser.add_argument(
      '--dbus-address',
      default='',
      help=(
          'Target D-Bus address (defaults to DBUS_SYSTEM_BUS_ADDRESS or'
          ' unix:path=/var/run/dbus/system_bus_socket).'
      ),
  )
  parser.add_argument(
      '--controller-id',
      type=_controller_id_arg,
      default='hci0',
      help='BlueZ adapter controller ID to export (default: hci0).',
  )
  parser.add_argument(
      '--bd-addr',
      default='02:00:00:00:01:01',
      help='Virtual Bluetooth adapter BD_ADDR (default: 02:00:00:00:01:01).',
  )
  parser.add_argument(
      '--bt-host',
      default='127.0.0.1',
      help='VirtualBluetoothServer host (default: 127.0.0.1).',
  )
  parser.add_argument(
      '--bt-control-port',
      type=int,
      default=0,
      help='VirtualBluetoothServer control port (0 starts a local server).',
  )
  parser.add_argument(
      '--bt-hci-port',
      type=int,
      default=0,
      help='VirtualBluetoothServer H4 TCP port (0 starts a local server).',
  )
  parser.add_argument(
      '--bt-phy-port',
      type=int,
      default=0,
      help='VirtualBluetoothServer PHY TCP port (default: 0).',
  )
  parser.add_argument(
      '--runtime-dir',
      default='',
      help='Optional runtime directory for sockets/PTYs.',
  )
  parser.add_argument(
      '--log-level',
      default='INFO',
      help='Python logging level (default: INFO).',
  )
  return parser.parse_args(argv)


def _wait_for_bus_name_owner(
    conn, bus_name: str, timeout_s: float = 3.0
) -> bool:
  """Waits until `bus_name` has an owner on the D-Bus connection."""
  if conn is None:
    return False
  try:
    from gi.repository import GLib  # pylint: disable=g-import-not-at-top
  except ImportError:
    return False
  deadline = time.monotonic() + timeout_s
  while time.monotonic() < deadline:
    try:
      res = conn.call_sync(
          'org.freedesktop.DBus',
          '/org/freedesktop/DBus',
          'org.freedesktop.DBus',
          'NameHasOwner',
          GLib.Variant('(s)', (bus_name,)),
          GLib.VariantType('(b)'),
          0,
          500,
          None,
      )
      if res is not None and bool(res.unpack()[0]):
        return True
    except Exception as exc:  # pylint: disable=broad-exception-caught
      logger.debug('NameHasOwner(%s) check failed: %s', bus_name, exc)
    time.sleep(0.05)
  return False


def main(argv: Optional[Sequence[str]] = None) -> int:
  """CLI entrypoint owning `org.bluez` on the target D-Bus system bus."""
  args = parse_args(argv)
  validate_controller_id(args.controller_id)
  logging.basicConfig(
      level=getattr(logging, str(args.log_level).upper(), logging.INFO),
      format='%(asctime)s %(name)s %(levelname)s %(message)s',
  )
  dbus_addr = (
      args.dbus_address.strip()
      or os.environ.get('DBUS_SYSTEM_BUS_ADDRESS', '').strip()
      or 'unix:path=/var/run/dbus/system_bus_socket'
  )

  temp_runtime_dir = ''
  runtime_dir = args.runtime_dir.strip()
  if not runtime_dir:
    temp_runtime_dir = tempfile.mkdtemp(prefix='cirque_bluez_dbus_')
    runtime_dir = temp_runtime_dir

  local_server: Optional[VirtualBluetoothServer] = None
  manager: Optional[DockerVirtualBtManager] = None
  service: Optional[BluezDbusVirtualService] = None
  stop_event = threading.Event()

  def _handle_signal(_signum, _frame):
    stop_event.set()

  prev_sigint = signal.getsignal(signal.SIGINT)
  prev_sigterm = signal.getsignal(signal.SIGTERM)
  signal.signal(signal.SIGINT, _handle_signal)
  signal.signal(signal.SIGTERM, _handle_signal)

  try:
    bt_host = args.bt_host
    bt_control_port = args.bt_control_port
    bt_hci_port = args.bt_hci_port
    bt_phy_port = args.bt_phy_port

    if bt_control_port <= 0 and bt_hci_port <= 0:
      local_server = VirtualBluetoothServer(
          host='127.0.0.1', control_port=0, hci_port=0, phy_port=0
      )
      bt_control_port, bt_hci_port, bt_phy_port = local_server.start()
      bt_host = '127.0.0.1'
      ctrl_obj = local_server.create_controller(
          controller_id=args.controller_id,
          bd_addr=args.bd_addr,
          dedicated_port=True,
      )
      dedicated_hci_port = ctrl_obj.dedicated_hci_port or bt_hci_port
    elif bt_control_port > 0:
      resp = VirtualBtControlClient(bt_host, bt_control_port).create_controller(
          controller_id=args.controller_id,
          bd_addr=args.bd_addr,
          dedicated_port=True,
      )
      if resp.get('status') != 'ok':
        raise RuntimeError(
            f'VirtualBluetoothServer create_controller failed: {resp!r}'
        )
      ctrl_dict = resp.get('controller') or {}
      dedicated_hci_port = int(
          resp.get('hci_port')
          or (
              ctrl_dict.get('dedicated_hci_port')
              if isinstance(ctrl_dict, dict)
              else 0
          )
          or bt_hci_port
      )
    else:
      dedicated_hci_port = bt_hci_port

    manager = DockerVirtualBtManager(
        host=bt_host,
        control_port=bt_control_port,
        hci_port=bt_hci_port,
        phy_port=bt_phy_port,
        runtime_dir=runtime_dir,
    )
    manager.register_controller(
        args.controller_id, args.bd_addr, dedicated_hci_port
    )
    service = BluezDbusVirtualService(manager)
    if not service.start(dbus_address=dbus_addr):
      logger.error('Failed to start org.bluez service on %s', dbus_addr)
      return 1
    service.export_adapter(args.controller_id)
    # pylint: disable=protected-access
    owned = _wait_for_bus_name_owner(
        service._conn, 'org.bluez', timeout_s=3.0
    )
    # pylint: enable=protected-access
    print(
        json.dumps({
            'status': 'running',
            'bus_name': 'org.bluez',
            'owned': owned,
            'controller_id': args.controller_id,
            'adapter_path': f'/org/bluez/{args.controller_id}',
            'dbus_address': dbus_addr,
            'bt_host': bt_host,
            'bt_control_port': bt_control_port,
            'bt_hci_port': dedicated_hci_port,
        }),
        flush=True,
    )
    while not stop_event.is_set():
      stop_event.wait(0.25)
    return 0
  finally:
    signal.signal(signal.SIGINT, prev_sigint)
    signal.signal(signal.SIGTERM, prev_sigterm)
    if service is not None:
      service.stop()
    if manager is not None:
      manager.stop_all()
    if local_server is not None:
      local_server.stop()
    if temp_runtime_dir:
      shutil.rmtree(temp_runtime_dir, ignore_errors=True)


if __name__ == '__main__':
  sys.exit(main())
