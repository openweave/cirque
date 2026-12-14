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
"""Tests dynamic GATT path lookup and WriteValue/StartNotify fallback."""

import os
import struct
import sys
import threading
import types
import unittest
from unittest import mock

from cirque.protocols.matter import ble_bridge
from cirque.virtual_bt.adapter_bridge import (
    ATT_CID,
    VirtualBluezAdapterBridge,
)
from cirque.virtual_bt.att_db import (
    AttDatabase,
    encode_write_req,
)
from cirque.virtual_bt.bluez_dbus_daemon import BluezDbusVirtualService
from cirque.virtual_bt.bluez_gatt_helpers import (
    acquire_gatt_characteristic_fd,
    extract_peripheral_char_paths,
)
from cirque.virtual_bt.bluez_gatt_mixin import (
    _MAX_C2_IND_QUEUE_SIZE,
    BluezGattPeripheralMixin,
)
from cirque.virtual_bt.client import AclPacket


class _FakeVariant:

  def __init__(self, sig, value):
    self.sig = sig
    self.value = value

  def unpack(self):
    return self.value


class _FakeAttServer:

  def __init__(self):
    self.mtu = 185
    self.cccd_states = {0x0005: 0x0002}


class _FakeBridge:

  def __init__(self):
    self.controller_id = 'hci0'
    self.bd_addr = 'AA:BB:CC:DD:EE:02'
    self.connected_handles = {0x0040: 'AA:BB:CC:DD:EE:01'}
    self.discovered_gatt = {}
    self.att_server = _FakeAttServer()
    self.h4_client = None
    self._lock = threading.RLock()
    self._active_conn_generations = {0x0040: 1}
    self.indications = []
    self.indication_event = threading.Event()

  def send_indication(self, handle, payload):
    self.indications.append((handle, payload))
    self.indication_event.set()


class _FakeDockerManager:

  def __init__(self, bridge):
    self.adapter_bridges = {'hci0': bridge}


class _FakeAppConn:

  def __init__(self, emit_on_start_notify=b''):
    self.events = []
    self.calls = []
    self.signal_cb = None
    self.unsubscribed = []
    self._emit_on_start_notify = emit_on_start_notify

  def signal_subscribe(
      self, sender, iface, member, obj_path, arg0, flags, callback
  ):
    del sender, iface, member, arg0, flags
    self.events.append(('subscribe', obj_path))
    self.signal_cb = callback
    return 42

  def signal_unsubscribe(self, sub_id):
    self.unsubscribed.append(sub_id)

  def call_sync(
      self,
      sender,
      obj_path,
      iface,
      method,
      params,
      reply_type,
      flags,
      timeout,
      cancellable,
  ):
    del sender, iface, reply_type, flags, timeout, cancellable
    self.events.append((method, obj_path))
    self.calls.append((method, obj_path, params.unpack() if params else None))
    if (
        method == 'StartNotify'
        and self._emit_on_start_notify
        and self.signal_cb
    ):
      self.emit_c2(self._emit_on_start_notify)
    return None

  def emit_c2(self, payload: bytes):
    assert self.signal_cb is not None
    self.signal_cb(
        self,
        ':1.99',
        '/org/example/matter/ble/service0/c2',
        'org.freedesktop.DBus.Properties',
        'PropertiesChanged',
        _FakeVariant(
            '(sa{sv}as)',
            ('org.bluez.GattCharacteristic1', {'Value': list(payload)}, []),
        ),
    )


def _install_fake_gi():
  gi_mod = types.ModuleType('gi')
  repo_mod = types.ModuleType('gi.repository')
  glib_mod = types.ModuleType('gi.repository.GLib')
  gio_mod = types.ModuleType('gi.repository.Gio')
  glib_mod.Variant = _FakeVariant
  glib_mod.VariantType = lambda sig: sig
  gio_mod.DBusCallFlags = types.SimpleNamespace(NONE=0)
  gio_mod.DBusSignalFlags = types.SimpleNamespace(NONE=0)
  repo_mod.GLib = glib_mod
  repo_mod.Gio = gio_mod
  gi_mod.repository = repo_mod
  return mock.patch.dict(
      sys.modules,
      {
          'gi': gi_mod,
          'gi.repository': repo_mod,
          'gi.repository.GLib': glib_mod,
          'gi.repository.Gio': gio_mod,
      },
  )


class _MethodFallbackHarness(BluezGattPeripheralMixin):

  def __init__(self, bridge, conn):
    self._running = True
    self.docker_manager = _FakeDockerManager(bridge)
    self._conn = conn
    self._registered_apps = {'hci0': (':1.99', '/org/example/matter/ble')}
    self._registered_app_conns = {'hci0': conn}
    self._peripheral_char_paths = {
        'hci0': {
            'c1': '/org/example/matter/ble/service0/c1',
            'c2': '/org/example/matter/ble/service0/c2',
        }
    }
    self._peripheral_c1_fds = {}
    self._peripheral_c2_fds = {}
    self._c1_written_controllers = set()
    self.emitted_signals = []

  def _emit_all(self, obj_path, iface_name, sig_name, params):
    self.emitted_signals.append((obj_path, iface_name, sig_name, params))


class BluezGattMethodFallbackTest(unittest.TestCase):

  def test_extract_peripheral_char_paths_matches_custom_uuids(self):
    objs = {
        '/org/example/matter/ble/service0': {
            'org.bluez.GattService1': {
                'UUID': ble_bridge.MATTER_SERVICE_UUID_STR,
                'Primary': True,
            }
        },
        '/org/example/matter/ble/service0/c1': {
            'org.bluez.GattCharacteristic1': {
                'UUID': ble_bridge.MATTER_C1_UUID_STR,
                'Flags': ['write'],
            }
        },
        '/org/example/matter/ble/service0/c2': {
            'org.bluez.GattCharacteristic1': {
                'UUID': ble_bridge.MATTER_C2_UUID_STR,
                'Flags': ['indicate'],
            }
        },
    }
    paths = extract_peripheral_char_paths(
        objs,
        ble_bridge.MATTER_C1_UUID_STR,
        ble_bridge.MATTER_C2_UUID_STR,
    )
    self.assertEqual(
        paths,
        {
            'c1': '/org/example/matter/ble/service0/c1',
            'c2': '/org/example/matter/ble/service0/c2',
        },
    )

  def test_write_value_and_serialized_properties_changed_indications(self):
    bridge = _FakeBridge()
    conn = _FakeAppConn(emit_on_start_notify=b'\x65\x6c\x04\x00')
    harness = _MethodFallbackHarness(bridge, conn)
    harness._get_c1_method_mode_set().add('hci0')
    with _install_fake_gi():
      try:
        self.assertTrue(
            harness._call_peripheral_c1_write_value(
                'hci0', 'AA:BB:CC:DD:EE:01', b'\x65\x6c\x04'
            )
        )
        method, path, payload = conn.calls[0]
        self.assertEqual(method, 'WriteValue')
        self.assertEqual(path, '/org/example/matter/ble/service0/c1')
        self.assertEqual(payload[0], [0x65, 0x6C, 0x04])
        self.assertEqual(payload[1]['mtu'].value, 185)

        harness._acquire_peripheral_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
        # Subscription must precede StartNotify so synchronous handshake
        # responses are never dropped.
        self.assertLess(
            conn.events.index(
                ('subscribe', '/org/example/matter/ble/service0/c2')
            ),
            conn.events.index(
                ('StartNotify', '/org/example/matter/ble/service0/c2')
            ),
        )
        self.assertTrue(bridge.indication_event.wait(timeout=2.0))
        self.assertEqual(bridge.indications, [(0x0040, b'\x65\x6c\x04\x00')])

        # Second indication waits until ATT Handle Value Confirmation arrives.
        bridge.indication_event.clear()
        conn.emit_c2(b'\x20\x01\x02')
        self.assertFalse(bridge.indication_event.wait(timeout=0.1))
        self.assertEqual(len(bridge.indications), 1)
        harness._on_peripheral_c2_confirm('hci0')
        self.assertTrue(bridge.indication_event.wait(timeout=2.0))
        self.assertEqual(
            bridge.indications,
            [(0x0040, b'\x65\x6c\x04\x00'), (0x0040, b'\x20\x01\x02')],
        )
      finally:
        harness._close_peripheral_fds('hci0')
    self.assertEqual(conn.unsubscribed, [42])

  def test_concurrent_start_notify_subscribes_and_notifies_once(self):
    bridge = _FakeBridge()
    sub_entered = threading.Event()
    sub_release = threading.Event()
    sub_lock = threading.Lock()
    sub_count = [0]

    class _SlowSubscribeConn(_FakeAppConn):

      def signal_subscribe(
          self, sender, iface, member, obj_path, arg0, flags, callback
      ):
        with sub_lock:
          sub_count[0] += 1
          my_id = 100 + sub_count[0]
        sub_entered.set()
        sub_release.wait(timeout=5.0)
        super().signal_subscribe(
            sender, iface, member, obj_path, arg0, flags, callback
        )
        return my_id

    conn = _SlowSubscribeConn()
    harness = _MethodFallbackHarness(bridge, conn)
    barrier = threading.Barrier(4)
    errors = []

    def _worker():
      try:
        barrier.wait(timeout=5.0)
        harness._start_peripheral_c2_notify_method(
            'hci0', conn, ':1.99', '/org/example/matter/ble/service0/c2'
        )
      except Exception as exc:  # pylint: disable=broad-exception-caught
        errors.append(exc)

    with _install_fake_gi():
      threads = [threading.Thread(target=_worker) for _ in range(4)]
      for t in threads:
        t.start()
      try:
        self.assertTrue(sub_entered.wait(timeout=2.0))
        sub_release.set()
        for t in threads:
          t.join(timeout=5.0)
        self.assertEqual(errors, [])
        self.assertEqual(sub_count[0], 1)
        start_calls = [c for c in conn.calls if c[0] == 'StartNotify']
        self.assertEqual(len(start_calls), 1)
        pump_threads = [
            t for t in threading.enumerate() if t.name == 'BluezC2Ind-hci0'
        ]
        self.assertEqual(len(pump_threads), 1)
      finally:
        harness._close_peripheral_fds('hci0')
    self.assertEqual(conn.unsubscribed, [101])

  def test_stop_c2_ind_worker_drops_queued_frames_immediately(self):
    bridge = _FakeBridge()
    conn = _FakeAppConn(emit_on_start_notify=b'\x01')
    harness = _MethodFallbackHarness(bridge, conn)
    with _install_fake_gi():
      harness._start_peripheral_c2_notify_method(
          'hci0', conn, ':1.99', '/org/example/matter/ble/service0/c2'
      )
      self.assertTrue(bridge.indication_event.wait(timeout=2.0))
      bridge.indication_event.clear()
      conn.emit_c2(b'\x02')
      conn.emit_c2(b'\x03')
      conn.emit_c2(b'\x04')
      harness._stop_peripheral_c2_ind_worker('hci0')
      self.assertFalse(bridge.indication_event.wait(timeout=0.1))
    self.assertEqual(bridge.indications, [(0x0040, b'\x01')])

  def test_method_fallback_only_latches_on_unknown_method_or_not_supported(
      self,
  ):
    bridge = _FakeBridge()
    conn = _FakeAppConn()
    harness = _MethodFallbackHarness(bridge, conn)
    harness._export_device_gatt_tree = lambda cid, addr: (
        f'/org/bluez/{cid}/dev_{addr.replace(":", "_")}'
    )
    harness._build_managed_objects_dict = lambda: {}

    class _ErrConn:

      def __init__(self, msg):
        self.msg = msg
        self.attempts = 0

      def call_with_unix_fd_list_sync(self, *_args):
        self.attempts += 1
        raise RuntimeError(self.msg)

    with _install_fake_gi():
      not_sup_conn = _ErrConn('org.bluez.Error.NotSupported')
      errs = []
      self.assertIsNone(
          acquire_gatt_characteristic_fd(
              not_sup_conn,
              ':1.99',
              '/org/example/matter/ble/service0/c2',
              'AcquireNotify',
              '/org/bluez/hci0/dev_AA',
              error_out=errs,
          )
      )
      self.assertEqual(not_sup_conn.attempts, 1)
      self.assertEqual(errs, ['org.bluez.Error.NotSupported'])

      def _transient_fail(*_args, error_out=None):
        if error_out is not None:
          error_out.append('GDBus.Error:org.freedesktop.DBus.Error.Timeout')
        return None

      with mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.acquire_gatt_characteristic_fd',
          side_effect=_transient_fail,
      ):
        harness._acquire_peripheral_gatt_sockets('hci0', 'AA:BB:CC:DD:EE:01')
        self.assertNotIn('hci0', harness._get_c1_method_mode_set())
        harness._acquire_peripheral_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
        self.assertEqual(conn.calls, [])

      def _unknown_method(*_args, error_out=None):
        if error_out is not None:
          error_out.append(
              'GDBus.Error:org.freedesktop.DBus.Error.UnknownMethod'
          )
        return None

      with mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.acquire_gatt_characteristic_fd',
          side_effect=_unknown_method,
      ):
        harness._acquire_peripheral_gatt_sockets('hci0', 'AA:BB:CC:DD:EE:01')
        self.assertIn('hci0', harness._get_c1_method_mode_set())

      harness._get_c1_method_mode_set().clear()

      def _not_supported(*_args, error_out=None):
        if error_out is not None:
          error_out.append('GDBus.Error:org.bluez.Error.NotSupported')
        return None

      try:
        with mock.patch(
            'cirque.virtual_bt.bluez_gatt_mixin.acquire_gatt_characteristic_fd',
            side_effect=_not_supported,
        ):
          harness._acquire_peripheral_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
        self.assertEqual([c[0] for c in conn.calls], ['StartNotify'])
      finally:
        harness._close_peripheral_fds('hci0')

  def test_peripheral_disconnect_cleans_up_c2_state_for_attempt_2(self):
    bridge = _FakeBridge()
    conn = _FakeAppConn(emit_on_start_notify=b'\x65\x6c\x04\x00')
    harness = _MethodFallbackHarness(bridge, conn)
    harness._get_c1_method_mode_set().add('hci0')
    with _install_fake_gi():
      try:
        # Attempt 1 acquires C2 notify subscription.
        harness._acquire_peripheral_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
        self.assertEqual(
            [c[0] for c in conn.calls if c[0] == 'StartNotify'],
            ['StartNotify'],
        )
        # Peripheral calls Device1.Disconnect for a remote HCI central
        # (not listed in adapter_bridges). Must clear peripheral notify state.
        harness._disconnect_device(
            bridge, '/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01', None
        )
        self.assertEqual(conn.unsubscribed, [42])
        self.assertNotIn('hci0', harness._get_c2_prop_subs())
        self.assertNotIn('hci0', harness._get_c1_method_mode_set())
        # Attempt 2 reconnects and invokes StartNotify cleanly again.
        bridge.connected_handles[0x0041] = 'AA:BB:CC:DD:EE:09'
        harness._get_c1_method_mode_set().add('hci0')
        harness._acquire_peripheral_c2_notify('hci0', 'AA:BB:CC:DD:EE:09')
        self.assertEqual(
            [c[0] for c in conn.calls if c[0] == 'StartNotify'],
            ['StartNotify', 'StartNotify'],
        )
      finally:
        harness._close_peripheral_fds('hci0')

  def test_h4_peripheral_disconnected_cleans_state_and_emits_signal(self):
    bridge = _FakeBridge()
    conn = _FakeAppConn()
    harness = _MethodFallbackHarness(bridge, conn)
    harness._get_c1_method_mode_set().add('hci0')
    with _install_fake_gi():
      harness._acquire_peripheral_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
      self.assertIn('hci0', harness._get_c2_prop_subs())
      bridge.connected_handles.clear()
      harness._on_peripheral_disconnected('hci0', 0x0040, 'AA:BB:CC:DD:EE:01')
      self.assertNotIn('hci0', harness._get_c2_prop_subs())
      self.assertEqual(conn.unsubscribed, [42])
      self.assertEqual(len(harness.emitted_signals), 1)
      obj_path, iface, sig, variant = harness.emitted_signals[0]
      self.assertEqual(obj_path, '/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01')
      self.assertEqual(iface, 'org.freedesktop.DBus.Properties')
      self.assertEqual(sig, 'PropertiesChanged')
      self.assertEqual(variant.unpack()[0], 'org.bluez.Device1')
      self.assertFalse(variant.unpack()[1]['Connected'].value)

  def test_start_notify_exception_does_not_clobber_newer_c2_session(self):
    bridge = _FakeBridge()
    first_entered = threading.Event()
    first_release = threading.Event()

    class _RacingStartNotifyConn(_FakeAppConn):

      def __init__(self):
        super().__init__()
        self._notify_calls = 0

      def call_sync(
          self,
          sender,
          obj_path,
          iface,
          method,
          params,
          reply_type,
          flags,
          timeout,
          cancellable,
      ):
        if method == 'StartNotify':
          self._notify_calls += 1
          if self._notify_calls == 1:
            first_entered.set()
            first_release.wait(timeout=5.0)
            raise RuntimeError('stale attempt StartNotify failed')
        return super().call_sync(
            sender,
            obj_path,
            iface,
            method,
            params,
            reply_type,
            flags,
            timeout,
            cancellable,
        )

    conn = _RacingStartNotifyConn()
    harness = _MethodFallbackHarness(bridge, conn)
    with _install_fake_gi():
      try:
        t1 = threading.Thread(
            target=harness._start_peripheral_c2_notify_method,
            args=(
                'hci0',
                conn,
                ':1.99',
                '/org/example/matter/ble/service0/c2',
            ),
            daemon=True,
        )
        t1.start()
        self.assertTrue(first_entered.wait(timeout=2.0))
        # Session 1 disconnects and Session 2 starts before Session 1's
        # StartNotify exception unwinds.
        harness._stop_peripheral_c2_ind_worker('hci0')
        harness._start_peripheral_c2_notify_method(
            'hci0', conn, ':1.99', '/org/example/matter/ble/service0/c2'
        )
        session2_state = harness._get_c2_ind_state().get('hci0')
        self.assertIsNotNone(session2_state)
        first_release.set()
        t1.join(timeout=2.0)
        # Session 2 must remain intact after Session 1's late exception.
        self.assertIs(harness._get_c2_ind_state().get('hci0'), session2_state)
        self.assertIn('hci0', harness._get_c2_prop_subs())
      finally:
        harness._close_peripheral_fds('hci0')

  def test_adapter_bridge_sync_dispatches_disconnect_before_reconnect(self):
    bridge = VirtualBluezAdapterBridge(
        controller_id='hci0',
        bd_addr='AA:BB:CC:00:00:01',
        host='127.0.0.1',
        dedicated_hci_port=0,
    )

    class _FakeH4:

      def __init__(self):
        self._cv = threading.Condition()
        self._adv_reports = []
        self._connections = {}
        self._conn_generation_seq = 0
        self._acl_packets = []

    h4 = _FakeH4()
    bridge.h4_client = h4
    events = []
    bridge.on_connection_callback = lambda h, addr: events.append(
        ('conn', h, addr)
    )
    bridge.on_disconnection_callback = lambda h, addr: events.append(
        ('disc', h, addr)
    )

    # Attempt 1 connect.
    h4._conn_generation_seq = 1
    h4._connections = {
        0x0040: {'peer_bd_addr': '11:22:33:44:55:01', 'generation': 1}
    }
    bridge._sync_from_h4_client()
    self.assertEqual(events, [('conn', 0x0040, '11:22:33:44:55:01')])

    # Attempt 1 disconnect -> fires on_disconnection_callback.
    events.clear()
    h4._connections = {}
    bridge._sync_from_h4_client()
    self.assertEqual(events, [('disc', 0x0040, '11:22:33:44:55:01')])

    # Attempt 2 connect, then same-tick handle replacement (disconnect+reconnect
    # within one poll cycle) fires disconnect BEFORE reconnect.
    events.clear()
    h4._conn_generation_seq = 2
    h4._connections = {
        0x0040: {'peer_bd_addr': '11:22:33:44:55:02', 'generation': 2}
    }
    bridge._sync_from_h4_client()
    self.assertEqual(events, [('conn', 0x0040, '11:22:33:44:55:02')])

    events.clear()
    h4._conn_generation_seq = 3
    h4._connections = {
        0x0040: {'peer_bd_addr': '11:22:33:44:55:03', 'generation': 3}
    }
    bridge._sync_from_h4_client()
    self.assertEqual(
        events,
        [
            ('disc', 0x0040, '11:22:33:44:55:02'),
            ('conn', 0x0040, '11:22:33:44:55:03'),
        ],
    )

  def test_adapter_bridge_disconnect_and_same_tick_acl_run_outside_locks(self):
    bridge = VirtualBluezAdapterBridge(
        controller_id='hci0',
        bd_addr='AA:BB:CC:00:00:01',
        host='127.0.0.1',
        dedicated_hci_port=0,
    )
    db = AttDatabase(start_handle=1)
    svc_h = db.add_primary_service(ble_bridge.MATTER_SERVICE_UUID_STR)
    _, val_h = db.add_characteristic(
        svc_h, ble_bridge.MATTER_C1_UUID_STR, properties=0x08
    )
    bridge.set_att_database(db)

    def _assert_locks_free(label: str) -> None:
      acquired = threading.Event()

      def _probe():
        if bridge._sync_lock.acquire(blocking=False):
          try:
            if bridge._lock.acquire(blocking=False):
              try:
                acquired.set()
              finally:
                bridge._lock.release()
          finally:
            bridge._sync_lock.release()

      t = threading.Thread(target=_probe, daemon=True)
      t.start()
      t.join(timeout=1.0)
      self.assertTrue(acquired.is_set(), f'Bridge locks held during {label}')

    class _FakeH4:

      def __init__(self):
        self._cv = threading.Condition()
        self._adv_reports = []
        self._connections = {
            0x0040: {'peer_bd_addr': '11:22:33:44:55:01', 'generation': 1}
        }
        self._conn_generation_seq = 1
        self._acl_packets = []

      def send_acl_l2cap(self, handle, cid, pdu, expected_generation=None):
        del handle, cid, pdu, expected_generation
        return True

    h4 = _FakeH4()
    bridge.h4_client = h4
    bridge._sync_from_h4_client()

    events = []
    bridge.on_disconnection_callback = lambda h, addr: (
        _assert_locks_free('on_disconnection_callback'),
        events.append(('disc', h, addr)),
    )
    bridge.on_connection_callback = lambda h, addr: (
        _assert_locks_free('on_connection_callback'),
        events.append(('conn', h, addr)),
    )
    bridge.on_write_callback = lambda data: (
        _assert_locks_free('on_write_callback'),
        events.append(('write', data)),
    )

    # Same-tick handle replacement + ATT Write Request must dispatch
    # disconnect -> connect -> write, all outside bridge locks.
    h4._conn_generation_seq = 2
    h4._connections = {
        0x0040: {'peer_bd_addr': '11:22:33:44:55:02', 'generation': 2}
    }
    h4._acl_packets = [(0x0040, ATT_CID, encode_write_req(val_h, b'btp'))]
    bridge._sync_from_h4_client()
    self.assertEqual(
        events,
        [
            ('disc', 0x0040, '11:22:33:44:55:01'),
            ('conn', 0x0040, '11:22:33:44:55:02'),
            ('write', b'btp'),
        ],
    )

  def test_register_advertisement_forwards_matter_vid_and_pid(self):
    mgr = types.SimpleNamespace(
        dbus_dir='/nonexistent', adapter_bridges={}, _lock=threading.RLock()
    )
    svc = BluezDbusVirtualService(mgr)
    bridge = mock.MagicMock()
    bridge.profile = ble_bridge.MATTER_BLE_PROFILE
    done = threading.Event()
    errors = []

    class _Inv:

      def return_value(self, _val):
        done.set()

      def return_dbus_error(self, name, msg):
        errors.append((name, msg))
        done.set()

    # Matter 0xFFF6 Service Data: op=0, disc=0x0ABC, vid=0x1234, pid=0x5678.
    raw_svc = struct.pack('<BHHHB', 0x00, 0x0ABC, 0x1234, 0x5678, 0x00)
    params = types.SimpleNamespace(unpack=lambda: ('/org/example/adv0', {}))
    with mock.patch(
        'cirque.virtual_bt.bluez_dbus_daemon.query_advertisement_service_data',
        return_value=raw_svc,
    ):
      svc._handle_adv_manager_method(
          'hci0', bridge, None, ':1.5', 'RegisterAdvertisement', params, _Inv()
      )
    self.assertTrue(done.wait(timeout=2.0))
    self.assertEqual(errors, [])
    bridge.start_profile_advertising.assert_called_once_with(
        discriminator=0x0ABC,
        vendor_id=0x1234,
        product_id=0x5678,
        additional_data=False,
        extended_announcement=False,
    )

  def test_register_advertisement_forwards_zero_vid_pid_and_matter_flags(self):
    mgr = types.SimpleNamespace(
        dbus_dir='/nonexistent', adapter_bridges={}, _lock=threading.RLock()
    )
    svc = BluezDbusVirtualService(mgr)
    bridge = mock.MagicMock()
    bridge.profile = ble_bridge.MATTER_BLE_PROFILE
    done = threading.Event()
    errors = []

    class _Inv:

      def return_value(self, _val):
        done.set()

      def return_dbus_error(self, name, msg):
        errors.append((name, msg))
        done.set()

    # Matter 0xFFF6 Service Data with vid=0, pid=0, additional_data + ext flags.
    raw_svc = struct.pack('<BHHHB', 0x00, 0x0F00, 0x0000, 0x0000, 0x03)
    params = types.SimpleNamespace(unpack=lambda: ('/org/example/adv1', {}))
    with mock.patch(
        'cirque.virtual_bt.bluez_dbus_daemon.query_advertisement_service_data',
        return_value=raw_svc,
    ):
      svc._handle_adv_manager_method(
          'hci0', bridge, None, ':1.5', 'RegisterAdvertisement', params, _Inv()
      )
    self.assertTrue(done.wait(timeout=2.0))
    self.assertEqual(errors, [])
    bridge.start_profile_advertising.assert_called_once_with(
        discriminator=0x0F00,
        vendor_id=0,
        product_id=0,
        additional_data=True,
        extended_announcement=True,
    )

  def test_adapter_bridge_gen1_write_fires_before_disconnect_and_no_reorder(
      self,
  ):
    bridge = VirtualBluezAdapterBridge(
        controller_id='hci0',
        bd_addr='AA:BB:CC:00:00:01',
        host='127.0.0.1',
        dedicated_hci_port=0,
    )
    db = AttDatabase(start_handle=1)
    svc_h = db.add_primary_service(ble_bridge.MATTER_SERVICE_UUID_STR)
    _, val_h = db.add_characteristic(
        svc_h, ble_bridge.MATTER_C1_UUID_STR, properties=0x08
    )
    bridge.set_att_database(db)

    class _FakeH4:

      def __init__(self):
        self._cv = threading.Condition()
        self._adv_reports = []
        self._connections = {
            0x0040: {'peer_bd_addr': '11:22:33:44:55:01', 'generation': 1}
        }
        self._conn_generation_seq = 1
        self._acl_packets = []

      def send_acl_l2cap(self, handle, cid, pdu, expected_generation=None):
        del handle, cid, pdu, expected_generation
        return True

    h4 = _FakeH4()
    bridge.h4_client = h4
    bridge._sync_from_h4_client()

    events = []
    bridge.on_disconnection_callback = lambda h, addr: events.append(
        ('disc', h, addr)
    )
    bridge.on_connection_callback = lambda h, addr: events.append(
        ('conn', h, addr)
    )
    bridge.on_write_callback = lambda data: events.append(('write', data))

    # Scenario 6a: same-tick disconnect + trailing Gen-1 write must fire
    # write BEFORE disconnect.
    h4._connections = {}
    h4._acl_packets = [
        AclPacket(
            (0x0040, ATT_CID, encode_write_req(val_h, b'gen1_final')),
            generation=1,
        )
    ]
    bridge._sync_from_h4_client()
    self.assertEqual(
        events,
        [('write', b'gen1_final'), ('disc', 0x0040, '11:22:33:44:55:01')],
    )

    # Scenario 6b: concurrent _sync_from_h4_client during on_connection_callback
    # must preserve strict FIFO write order (pkt1_first before pkt2_second).
    events.clear()
    h4._conn_generation_seq = 2
    h4._connections = {
        0x0040: {'peer_bd_addr': '11:22:33:44:55:01', 'generation': 2}
    }
    bridge._sync_from_h4_client()
    events.clear()

    in_on_conn = threading.Event()
    resume_on_conn = threading.Event()

    def _slow_on_conn(h, addr):
      events.append(('conn', h, addr))
      in_on_conn.set()
      resume_on_conn.wait(timeout=2.0)

    bridge.on_connection_callback = _slow_on_conn
    h4._conn_generation_seq = 3
    h4._connections = {
        0x0040: {'peer_bd_addr': '11:22:33:44:55:02', 'generation': 3}
    }
    h4._acl_packets = [
        AclPacket(
            (0x0040, ATT_CID, encode_write_req(val_h, b'pkt1_first')),
            generation=3,
        )
    ]
    t1 = threading.Thread(target=bridge._sync_from_h4_client, daemon=True)
    t1.start()
    self.assertTrue(in_on_conn.wait(timeout=2.0))
    h4._acl_packets = [
        AclPacket(
            (0x0040, ATT_CID, encode_write_req(val_h, b'pkt2_second')),
            generation=3,
        )
    ]
    bridge._sync_from_h4_client()
    resume_on_conn.set()
    t1.join(timeout=2.0)
    self.assertFalse(t1.is_alive())
    write_order = [e[1] for e in events if e[0] == 'write']
    self.assertEqual(write_order, [b'pkt1_first', b'pkt2_second'])

  def test_deferred_c2_notify_and_rpc_races_do_not_resurrect_after_disconnect(
      self,
  ):
    bridge = _FakeBridge()
    conn = _FakeAppConn()
    harness = _MethodFallbackHarness(bridge, conn)
    harness._get_c1_method_mode_set().add('hci0')
    with _install_fake_gi():
      # 1. Deferred notify canceled when disconnect bumps session epoch.
      sleep_entered = threading.Event()
      sleep_release = threading.Event()
      spawned = []
      real_thread = threading.Thread

      def _capture_thread(*args, **kwargs):
        t = real_thread(*args, **kwargs)
        spawned.append(t)
        return t

      def _latched_sleep(_sec):
        sleep_entered.set()
        sleep_release.wait(timeout=2.0)

      with mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.threading.Thread',
          side_effect=_capture_thread,
      ), mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.time.sleep',
          side_effect=_latched_sleep,
      ), mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.acquire_gatt_characteristic_fd',
          side_effect=lambda *_a, error_out=None: (
              error_out.append('org.bluez.Error.NotSupported')
              if error_out is not None
              else None
          )
          or None,
      ):
        harness._maybe_schedule_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
        self.assertTrue(sleep_entered.wait(timeout=2.0))
        bridge.connected_handles.clear()
        harness._on_peripheral_disconnected('hci0', 0x0040, 'AA:BB:CC:DD:EE:01')
        sleep_release.set()
        for t in spawned:
          t.join(timeout=2.0)
      self.assertNotIn('hci0', harness._get_c2_prop_subs())
      self.assertEqual(conn.calls, [])

      # 2. Epoch changes while AcquireNotify is in flight -> FD closed.
      bridge.connected_handles[0x0041] = 'AA:BB:CC:DD:EE:01'
      r_fd, w_fd = os.pipe()
      self.addCleanup(os.close, r_fd)

      def _acquire_then_disconnect(*_args, **_kwargs):
        bridge.connected_handles.clear()
        harness._close_peripheral_fds('hci0')
        return w_fd

      with mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.acquire_gatt_characteristic_fd',
          side_effect=_acquire_then_disconnect,
      ):
        harness._acquire_peripheral_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
      self.assertNotIn('hci0', harness._peripheral_c2_fds)
      # w_fd must have been closed immediately by stale-epoch cleanup.
      with self.assertRaises(OSError):
        os.fstat(w_fd)

      # 3. Disconnect during signal_subscribe -> unsubscribed, no StartNotify.
      bridge.connected_handles[0x0042] = 'AA:BB:CC:DD:EE:01'

      class _DisconnectDuringSubConn(_FakeAppConn):

        def signal_subscribe(
            self, sender, iface, member, obj_path, arg0, flags, callback
        ):
          sub_id = super().signal_subscribe(
              sender, iface, member, obj_path, arg0, flags, callback
          )
          bridge.connected_handles.clear()
          harness._close_peripheral_fds('hci0')
          return sub_id

      sub_conn = _DisconnectDuringSubConn()
      harness._start_peripheral_c2_notify_method(
          'hci0', sub_conn, ':1.99', '/org/example/matter/ble/service0/c2'
      )
      self.assertEqual(sub_conn.unsubscribed, [42])
      self.assertEqual(sub_conn.calls, [])
      self.assertNotIn('hci0', harness._get_c2_prop_subs())

  def test_trailing_c1_after_disconnect_does_not_prime_next_session_cccd(self):
    bridge = _FakeBridge()
    conn = _FakeAppConn()
    harness = _MethodFallbackHarness(bridge, conn)
    spawned = []
    real_thread = threading.Thread

    def _capture_thread(*args, **kwargs):
      t = real_thread(*args, **kwargs)
      spawned.append(t)
      return t

    def _not_supported(*_args, error_out=None):
      if error_out is not None:
        error_out.append('org.bluez.Error.NotSupported')
      return None

    with _install_fake_gi():
      with mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.threading.Thread',
          side_effect=_capture_thread,
      ), mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.time.sleep',
          return_value=None,
      ), mock.patch(
          'cirque.virtual_bt.bluez_gatt_mixin.acquire_gatt_characteristic_fd',
          side_effect=_not_supported,
      ) as acquire_mock:
        try:
          # Session 1 disconnects before a trailing C1 write finishes.
          bridge.connected_handles.clear()
          harness._on_peripheral_disconnected(
              'hci0', 0x0040, 'AA:BB:CC:DD:EE:01'
          )
          harness._maybe_schedule_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
          self.assertNotIn('hci0', harness._get_c1_written_set())
          self.assertEqual(spawned, [])
          self.assertEqual(acquire_mock.call_count, 0)
          self.assertEqual(conn.calls, [])

          # Unregistered controller (bridge missing) must not record C1 either.
          harness._maybe_schedule_c2_notify('hci9', 'AA:BB:CC:DD:EE:01')
          self.assertNotIn('hci9', harness._get_c1_written_set())
          self.assertEqual(spawned, [])

          # Session 2 reconnects and writes CCCD with zero Session 2 C1 writes:
          # must not prematurely trigger AcquireNotify or StartNotify.
          bridge.connected_handles[0x0041] = 'AA:BB:CC:DD:EE:01'
          harness._on_peripheral_cccd_write('hci0', 0x0005, 0x0002)
          for t in list(spawned):
            t.join(timeout=2.0)
          self.assertEqual(spawned, [])
          self.assertEqual(acquire_mock.call_count, 0)
          self.assertEqual(conn.calls, [])

          # Positive control: a Session 2 C1 write while connected records C1
          # and triggers notify acquisition once CCCD is enabled.
          harness._maybe_schedule_c2_notify('hci0', 'AA:BB:CC:DD:EE:01')
          self.assertIn('hci0', harness._get_c1_written_set())
          self.assertGreaterEqual(len(spawned), 1)
          deferred_thread = spawned[0]
          deferred_thread.join(timeout=2.0)
          self.assertFalse(deferred_thread.is_alive())
          self.assertEqual(acquire_mock.call_count, 1)
          self.assertEqual([c[0] for c in conn.calls], ['StartNotify'])
        finally:
          harness._close_peripheral_fds('hci0')
          for t in list(spawned):
            t.join(timeout=2.0)

  def test_method_mode_confirm_and_stop_notify_with_unsupported_caching(self):
    bridge = _FakeBridge()
    conn = _FakeAppConn(emit_on_start_notify=b'\x01\x02')
    harness = _MethodFallbackHarness(bridge, conn)
    with _install_fake_gi():
      harness._start_peripheral_c2_notify_method(
          'hci0', conn, ':1.99', '/org/example/matter/ble/service0/c2'
      )
      self.assertTrue(bridge.indication_event.wait(timeout=2.0))
      conn.calls.clear()
      bridge.indication_event.clear()
      conn.emit_c2(b'\x03\x04')
      harness._on_peripheral_c2_confirm('hci0')
      self.assertTrue(bridge.indication_event.wait(timeout=2.0))
      self.assertEqual(
          [(m, p) for m, p, _ in conn.calls],
          [('Confirm', '/org/example/matter/ble/service0/c2')],
      )
      harness._close_peripheral_fds('hci0')
      self.assertIn(
          ('StopNotify', '/org/example/matter/ble/service0/c2'),
          [(m, p) for m, p, _ in conn.calls],
      )

      # UnknownMethod on Confirm is cached so subsequent confirms don't spam.
      confirm_attempts = [0]

      class _UnsupportedConfirmConn(_FakeAppConn):

        def call_sync(
            self,
            sender,
            obj_path,
            iface,
            method,
            params,
            reply_type,
            flags,
            timeout,
            cancellable,
        ):
          if method == 'Confirm':
            confirm_attempts[0] += 1
            raise RuntimeError('org.freedesktop.DBus.Error.UnknownMethod')
          return super().call_sync(
              sender,
              obj_path,
              iface,
              method,
              params,
              reply_type,
              flags,
              timeout,
              cancellable,
          )

      conn2 = _UnsupportedConfirmConn()
      harness2 = _MethodFallbackHarness(bridge, conn2)
      try:
        harness2._start_peripheral_c2_notify_method(
            'hci0', conn2, ':1.99', '/org/example/matter/ble/service0/c2'
        )
        harness2._on_peripheral_c2_confirm('hci0')
        harness2._on_peripheral_c2_confirm('hci0')
        self.assertEqual(confirm_attempts[0], 1)
      finally:
        harness2._close_peripheral_fds('hci0')

  def test_c2_props_malformed_value_bounded_queue_and_base_exc_rollback(self):
    bridge = _FakeBridge()
    conn = _FakeAppConn(emit_on_start_notify=b'\x01')
    harness = _MethodFallbackHarness(bridge, conn)
    with _install_fake_gi():
      try:
        harness._start_peripheral_c2_notify_method(
            'hci0', conn, ':1.99', '/org/example/matter/ble/service0/c2'
        )
        self.assertTrue(bridge.indication_event.wait(timeout=2.0))
        # Malformed Value (int and out-of-range byte) must not raise.
        for bad_val in (12345, [999]):
          conn.signal_cb(
              conn,
              ':1.99',
              '/org/example/matter/ble/service0/c2',
              'org.freedesktop.DBus.Properties',
              'PropertiesChanged',
              _FakeVariant(
                  '(sa{sv}as)',
                  ('org.bluez.GattCharacteristic1', {'Value': bad_val}, []),
              ),
          )
        # Flood past bounded queue maxsize without confirming; stop must not
        # deadlock on the full queue.
        for i in range(_MAX_C2_IND_QUEUE_SIZE + 20):
          conn.emit_c2(bytes([i % 256]))
        ind_q = harness._get_c2_ind_state()['hci0'][0]
        self.assertLessEqual(ind_q.qsize(), _MAX_C2_IND_QUEUE_SIZE)
      finally:
        harness._close_peripheral_fds('hci0')
      self.assertNotIn('hci0', harness._get_c2_prop_subs())

      # BaseException during signal_subscribe clears _C2_SUB_PENDING & reraises.
      class _Abort(BaseException):
        pass

      class _SubAbortConn(_FakeAppConn):

        def signal_subscribe(self, *_args):
          raise _Abort('sub abort')

      with self.assertRaises(_Abort):
        harness._start_peripheral_c2_notify_method(
            'hci0',
            _SubAbortConn(),
            ':1.99',
            '/org/example/matter/ble/service0/c2',
        )
      self.assertNotIn('hci0', harness._get_c2_prop_subs())
      self.assertNotIn('hci0', harness._get_c2_ind_state())

      # BaseException during StartNotify rolls back subscription & reraises.
      class _StartAbortConn(_FakeAppConn):

        def call_sync(self, *_args):
          raise _Abort('start abort')

      abort_conn = _StartAbortConn()
      with self.assertRaises(_Abort):
        harness._start_peripheral_c2_notify_method(
            'hci0', abort_conn, ':1.99', '/org/example/matter/ble/service0/c2'
        )
      self.assertEqual(abort_conn.unsubscribed, [42])
      self.assertNotIn('hci0', harness._get_c2_prop_subs())
      self.assertNotIn('hci0', harness._get_c2_ind_state())

  def test_matter_ble_adv_payload_includes_service_uuid_and_service_data(self):
    adv = ble_bridge.build_matter_ble_adv_payload(
        discriminator=3840, vendor_id=0xFFF1, product_id=0x8000
    )
    self.assertEqual(len(adv), 19)
    self.assertLessEqual(len(adv), 31)
    # AD Type 0x01 Flags + AD Type 0x03 Complete 16-bit UUID 0xFFF6 + AD Type
    # 0x16 16-bit Service Data 0xFFF6 (matching Linux BlueZ LEAdvertisement1).
    self.assertTrue(adv.startswith(bytes([0x02, 0x01, 0x06])))
    self.assertIn(bytes([0x03, 0x03, 0xF6, 0xFF]), adv)
    svc_data = ble_bridge.parse_matter_ble_service_data(adv)
    self.assertIsNotNone(svc_data)
    self.assertEqual(
        ble_bridge.matter_discriminator_from_service_data(svc_data), 3840
    )


if __name__ == '__main__':
  unittest.main()
