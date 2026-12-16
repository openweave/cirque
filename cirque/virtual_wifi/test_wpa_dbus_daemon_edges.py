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
"""Unit tests for wpa_dbus_daemon scan filter, SaveConfig, and D-Bus guards."""

import copy
import json
import os
import pickle
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from cirque.virtual_wifi import wpa_dbus_daemon
from cirque.virtual_wifi.docker_wifi_bridge import DockerVirtualWiFiManager
from cirque.virtual_wifi.server import VirtualWiFiServer
from cirque.virtual_wifi.wpa_dbus_daemon import (
    WPA_IFACE_PATH,
    _WpaStationState,
    WpaSupplicantDbusService,
)
from gi.repository import Gio, GLib


class TestWpaDbusDaemonEdges(unittest.TestCase):
  """Hermetic tests covering scan filter parsing in WpaSupplicantDbusService."""

  def setUp(self):
    super().setUp()
    self.temp_dir = tempfile.TemporaryDirectory()
    self.server = VirtualWiFiServer(host='127.0.0.1')
    self.server.register_ap(ssid='TargetSSID', psk='Passphrase123', ap_id='ap1')
    self.server.register_ap(ssid='OtherSSID', psk='Passphrase123', ap_id='ap2')
    self.docker_manager = DockerVirtualWiFiManager(
        server=self.server, runtime_dir=self.temp_dir.name
    )
    self.service = WpaSupplicantDbusService(docker_manager=self.docker_manager)

  def tearDown(self):
    self.service.stop()
    self.docker_manager.stop_all()
    self.temp_dir.cleanup()
    super().tearDown()

  def test_handle_scan_method_with_ssid_filter_list(self):
    """Verifies that Scan({SSIDs: [...]}) parses filter_ssids and filters."""
    mock_conn = mock.MagicMock()
    mock_invocation = mock.MagicMock()
    station_id = 'sta_scan_test'
    st = self.service._get_or_create_station_dict(station_id)

    # GLib.Variant for a{sv} containing 'SSIDs': ['TargetSSID']
    scan_args = GLib.Variant(
        '(a{sv})',
        ({'SSIDs': GLib.Variant('as', ['TargetSSID'])},)
    )

    with (
        mock.patch.object(self.service, '_export_obj'),
        mock.patch.object(
            self.service, '_emit_iface_props_changed'
        ) as mock_emit,
    ):

      self.service._handle_scan_method(
          conn=mock_conn,
          station_id=station_id,
          st=st,
          invocation=mock_invocation,
          params=scan_args,
      )
      self.assertTrue(st.scanning)
      mock_invocation.return_value.assert_called_once()
      mock_emit.assert_called_once()
      # Verify BSSs in station state only contain TargetSSID
      self.assertEqual(len(st.bss_paths), 1)
      bpath = st.bss_paths[0]
      self.assertEqual(st.bsss[bpath]['ssid'], 'TargetSSID')

  def test_handle_scan_method_with_malformed_args_logs_debug(self):
    """Verifies that invalid params trigger the exception handler gracefully."""
    mock_conn = mock.MagicMock()
    mock_invocation = mock.MagicMock()
    station_id = 'sta_scan_test2'
    st = self.service._get_or_create_station_dict(station_id)

    # Broken params where unpack() raises an exception
    broken_params = mock.MagicMock()
    broken_params.unpack.side_effect = ValueError('Corrupted variant')

    with mock.patch.object(self.service, '_export_obj'):
      with mock.patch.object(self.service, '_emit_iface_props_changed'):
        self.service._handle_scan_method(
            conn=mock_conn,
            station_id=station_id,
            st=st,
            invocation=mock_invocation,
            params=broken_params,
        )
        self.assertTrue(st.scanning)
        mock_invocation.return_value.assert_called_once()
        # On filter parse error, all APs are returned (TargetSSID, OtherSSID)
        self.assertEqual(len(st.bss_paths), 2)


class _RecordingInvocation:
  """Zero-mock D-Bus invocation double recording replies and errors."""

  def __init__(self):
    self.values = []
    self.errors = []

  def return_value(self, val):
    self.values.append(val)

  def return_dbus_error(self, name, message):
    self.errors.append((name, message))


class TestWpaDbusDaemonSaveConfigAndErrorGuard(unittest.TestCase):
  """Zero-mock regression tests for SaveConfig and D-Bus exception guards."""

  def setUp(self):
    super().setUp()
    self.temp_dir = tempfile.mkdtemp(prefix='vwifi_edges_')
    self.server = VirtualWiFiServer(host='127.0.0.1')
    self.server.register_ap(ssid='HomeSSID', psk='HomePass123', ap_id='ap1')
    self.docker_manager = DockerVirtualWiFiManager(
        server=self.server, runtime_dir=self.temp_dir
    )
    self.service = WpaSupplicantDbusService(docker_manager=self.docker_manager)

  def tearDown(self):
    self.service.stop()
    self.docker_manager.stop_all()
    self.server.stop()
    shutil.rmtree(self.temp_dir, ignore_errors=True)
    super().tearDown()

  def _start_real_dbus(self):
    dbus_dir = self.docker_manager.get_container_dbus_dir('wifi0')
    bus_sock = os.path.join(dbus_dir, 'system_bus_socket')
    proc = subprocess.Popen([
        'dbus-daemon',
        '--session',
        f'--address=unix:path={bus_sock}',
        '--nofork',
        '--nopidfile',
    ])
    return bus_sock, proc

  def test_save_config_after_add_network_with_glib_variant_and_real_dbus(self):
    """Verifies D-Bus SaveConfig & SAVE_CONFIG snapshot plain Python dicts."""
    iface = 'fi.w1.wpa_supplicant1.Interface'
    bus_sock, proc = self._start_real_dbus()
    client = None
    try:
      self.assertTrue(
          self.service.attach_container_bus('wifi0', bus_sock, timeout_s=3.0)
      )
      flags = (
          Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
          | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
      )
      client = Gio.DBusConnection.new_for_address_sync(
          f'unix:path={bus_sock}', flags, None, None
      )

      add_res = client.call_sync(
          'fi.w1.wpa_supplicant1',
          WPA_IFACE_PATH,
          iface,
          'AddNetwork',
          GLib.Variant(
              '(a{sv})',
              ({
                  'ssid': GLib.Variant('s', 'HomeSSID'),
                  'psk': GLib.Variant('s', 'HomePass123'),
                  'bssid': GLib.Variant('s', '02:00:00:00:01:01'),
              },),
          ),
          GLib.VariantType('(o)'),
          Gio.DBusCallFlags.NONE,
          3000,
          None,
      )
      net_path = add_res.unpack()[0]
      st = self.service._get_or_create_station_dict('wifi0')
      self.assertIsInstance(
          st.networks[net_path]['properties']['ssid'], GLib.Variant
      )

      save_res = client.call_sync(
          'fi.w1.wpa_supplicant1',
          WPA_IFACE_PATH,
          iface,
          'SaveConfig',
          GLib.Variant('()', ()),
          GLib.VariantType('()'),
          Gio.DBusCallFlags.NONE,
          3000,
          None,
      )
      self.assertEqual(save_res.unpack(), ())
      dbus_saved = list(st.saved_networks)
      self.assertEqual(len(dbus_saved), 1)
      self.assertEqual(dbus_saved[0]['ssid'], 'HomeSSID')
      self.assertEqual(dbus_saved[0]['psk'], 'HomePass123')
      self.assertEqual(dbus_saved[0]['bssid'], '02:00:00:00:01:01')
      self.assertIs(dbus_saved[0]['enabled'], True)
      self.assertNotIn('properties', dbus_saved[0])

      # Must survive deepcopy, pickle, and json serialization cleanly.
      self.assertEqual(copy.deepcopy(dbus_saved), dbus_saved)
      self.assertEqual(pickle.loads(pickle.dumps(dbus_saved)), dbus_saved)
      self.assertEqual(json.loads(json.dumps(dbus_saved)), dbus_saved)

      # ctrl_iface SAVE_CONFIG reuses the same snapshot helper and ignores
      # stale paths absent from st.networks.
      self.assertEqual(
          self.service._handle_ctrl_command(
              'wifi0', 'SET_NETWORK 0 key_mgmt WPA-PSK'
          ),
          'OK\n',
      )
      st.network_paths.append(f'{WPA_IFACE_PATH}/Networks/999')
      st.saved_networks = []
      self.assertEqual(
          self.service._handle_ctrl_command('wifi0', 'SAVE_CONFIG'), 'OK\n'
      )
      expected = dict(dbus_saved[0], key_mgmt='WPA-PSK')
      self.assertEqual(st.saved_networks, [expected])
    finally:
      if client is not None:
        client.close_sync(None)
      self.service.stop()
      proc.terminate()
      proc.wait(timeout=3)

  def test_unhandled_exception_returns_dbus_error_over_real_bus(self):
    """Verifies unhandled method errors send return_dbus_error over D-Bus."""
    iface = 'fi.w1.wpa_supplicant1.Interface'
    bus_sock, proc = self._start_real_dbus()
    client = None
    try:
      self.assertTrue(
          self.service.attach_container_bus('wifi0', bus_sock, timeout_s=3.0)
      )
      flags = (
          Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
          | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
      )
      client = Gio.DBusConnection.new_for_address_sync(
          f'unix:path={bus_sock}', flags, None, None
      )

      # Corrupt _snapshot_saved_networks on this instance to trigger a handler
      # error after D-Bus method dispatch begins.
      def _boom(*_args, **_kwargs):
        raise RuntimeError('simulated dbus handler failure')

      self.service._snapshot_saved_networks = _boom
      with self.assertRaises(GLib.Error) as ctx:
        client.call_sync(
            'fi.w1.wpa_supplicant1',
            WPA_IFACE_PATH,
            iface,
            'SaveConfig',
            GLib.Variant('()', ()),
            GLib.VariantType('()'),
            Gio.DBusCallFlags.NONE,
            3000,
            None,
        )
      self.assertIn('org.freedesktop.DBus.Error.Failed', ctx.exception.message)
      self.assertIn('simulated dbus handler failure', ctx.exception.message)
    finally:
      if client is not None:
        client.close_sync(None)
      self.service.stop()
      proc.terminate()
      proc.wait(timeout=3)

  def test_post_reply_exception_does_not_double_reply(self):
    """Verifies exceptions after return_value do not call return_dbus_error."""
    iface = 'fi.w1.wpa_supplicant1.Interface'
    inv = _RecordingInvocation()

    def _post_reply_boom(*_args, **_kwargs):
      raise RuntimeError('post-reply failure')

    self.service._schedule_scan_done = _post_reply_boom
    with self.assertLogs('VirtualWiFiWpaDbus', level='ERROR') as logs:
      self.service._handle_method_call(
          None,
          ':1.1',
          WPA_IFACE_PATH,
          iface,
          'Scan',
          GLib.Variant('(a{sv})', ({},)),
          inv,
      )
    self.assertEqual(len(inv.values), 1)
    self.assertEqual(inv.errors, [])
    self.assertTrue(any('post-reply failure' in msg for msg in logs.output))

    # Also verify pre-reply exception calls return_dbus_error exactly once.
    inv2 = _RecordingInvocation()
    self.service._handle_method_call(
        None,
        ':1.1',
        WPA_IFACE_PATH,
        iface,
        'SelectNetwork',
        GLib.Variant('()', ()),
        inv2,
    )
    self.assertEqual(inv2.values, [])
    self.assertEqual(len(inv2.errors), 1)
    self.assertEqual(inv2.errors[0][0], 'org.freedesktop.DBus.Error.Failed')

  def test_property_handler_exception_guards(self):
    """Verifies GetProperty and SetProperty handlers guard exceptions."""
    st = self.service._get_or_create_station_dict('wifi0')
    bpath = f'{WPA_IFACE_PATH}/BSSs/0'
    st.bsss[bpath] = {'ssid': 'EmptyBssidAP', 'bssid': ''}
    bssid_var = self.service._handle_get_property(
        None, ':1.1', bpath, 'fi.w1.wpa_supplicant1.BSS', 'BSSID'
    )
    self.assertIsNotNone(bssid_var)
    self.assertEqual(list(bssid_var.unpack()), [])

    def _prop_boom(*_args, **_kwargs):
      raise RuntimeError('property getter boom')

    self.service._get_interface_property = _prop_boom
    with self.assertLogs('VirtualWiFiWpaDbus', level='ERROR'):
      self.assertIsNone(
          self.service._handle_get_property(
              None,
              ':1.1',
              WPA_IFACE_PATH,
              'fi.w1.wpa_supplicant1.Interface',
              'State',
          )
      )

    net_path = f'{WPA_IFACE_PATH}/Networks/0'
    st.networks[net_path] = {'ssid': 'Test', 'enabled': True}
    with self.assertLogs('VirtualWiFiWpaDbus', level='ERROR'):
      ok = self.service._handle_set_property(
          None,
          ':1.1',
          net_path,
          'fi.w1.wpa_supplicant1.Network',
          'Enabled',
          object(),
      )
    self.assertFalse(ok)
    self.assertTrue(st.networks[net_path]['enabled'])

  def test_bssid_validation_and_utf8_ssid_property_encoding(self):
    """Verifies malformed BSSIDs return [] safely and UTF-8 SSIDs encode properly."""
    st = self.service._get_or_create_station_dict('wifi0')
    for idx, bad_bssid in enumerate(
        ('', 'zz:zz:zz:zz:zz:zz', '02:00:00', '100:00:00:00:00:00', '02::00:00:01:01')
    ):
      bpath = f'{WPA_IFACE_PATH}/BSSs/{100 + idx}'
      st.bsss[bpath] = {'ssid': 'Café-日本語', 'bssid': bad_bssid}
      bssid_var = self.service._handle_get_property(
          None, ':1.1', bpath, 'fi.w1.wpa_supplicant1.BSS', 'BSSID'
      )
      self.assertIsNotNone(bssid_var)
      self.assertEqual(list(bssid_var.unpack()), [])
      ssid_var = self.service._handle_get_property(
          None, ':1.1', bpath, 'fi.w1.wpa_supplicant1.BSS', 'SSID'
      )
      self.assertEqual(
          list(ssid_var.unpack()), list('Café-日本語'.encode('utf-8'))
      )

  def test_stop_closes_all_gio_connections_and_joins_thread_cleanly(self):
    """Verifies real Gio.DBusConnection closure on re-attach and stop() + thread join."""
    bus_sock, proc = self._start_real_dbus()
    try:
      self.assertTrue(
          self.service.attach_container_bus('wifi0', bus_sock, timeout_s=3.0)
      )
      conn1 = self.service._conns['wifi0']
      self.assertIsInstance(conn1, Gio.DBusConnection)
      self.assertFalse(conn1.is_closed())

      # Re-attaching the same station closes conn1 instead of leaking it.
      self.assertTrue(
          self.service.attach_container_bus('wifi0', bus_sock, timeout_s=3.0)
      )
      conn2 = self.service._conns['wifi0']
      self.assertIsNot(conn1, conn2)
      self.assertTrue(conn1.is_closed())
      self.assertFalse(conn2.is_closed())

      loop_thread = self.service._thread
      self.assertIsNotNone(loop_thread)
      self.service.stop()
      self.assertTrue(conn2.is_closed())
      self.assertEqual(self.service._conns, {})
      self.assertFalse(loop_thread.is_alive())

      # Rapid start() followed immediately by stop() joins thread cleanly.
      self.assertTrue(self.service.start())
      rapid_thread = self.service._thread
      self.service.stop()
      self.assertFalse(rapid_thread.is_alive())
    finally:
      self.service.stop()
      proc.terminate()
      proc.wait(timeout=3)

  def test_start_and_attach_gracefully_noop_when_glib_or_gio_unavailable(self):
    """Verifies start() and attach_container_bus() return False without PyGObject."""
    self.service.stop()
    with mock.patch.object(wpa_dbus_daemon, 'GLib', None):
      self.assertFalse(self.service.start())
      self.assertFalse(self.service._running)
      self.assertFalse(
          self.service.attach_container_bus(
              'wifi0', '/nonexistent/dbus.sock', timeout_s=0.1
          )
      )
    with mock.patch.object(wpa_dbus_daemon, 'Gio', None):
      self.assertFalse(
          self.service.attach_container_bus(
              'wifi0', '/nonexistent/dbus.sock', timeout_s=0.1
          )
      )
    # stop() remains safe after no-op start().
    self.service.stop()

  def test_connect_station_to_ap_android_wifi_succeeds_after_manager_register(
      self,
  ):
    """Verifies standalone wpa_dbus_daemon registration connects AndroidWifi."""
    server = VirtualWiFiServer(
        host='127.0.0.1', control_port=0, mgmt_port=0, data_port=0
    )
    server.start()
    try:
      server.register_ap(ssid='AndroidWifi', psk='', ap_id='ap_android')
      manager = DockerVirtualWiFiManager(
          server=server, runtime_dir=self.temp_dir
      )
      try:
        mac, ipv4, _ = manager.register_station(
            'test-sta', idx=0, is_ap=False, mac_addr='02:00:00:00:03:01'
        )
        self.assertEqual(mac, '02:00:00:00:03:01')
        self.assertEqual(ipv4, '10.0.1.10')
        states = []
        res = manager.connect_station_to_ap(
            'test-sta', 'AndroidWifi', '', on_state_change=states.append
        )
        self.assertTrue(res.get('ok'), f'Expected ok=True, got {res}')
        self.assertEqual(res.get('status'), 'completed')
        self.assertIn('completed', states)

        # Also verify _complete_network_selection transitions to completed.
        service = WpaSupplicantDbusService(docker_manager=manager)
        try:
          st = service._get_or_create_station_dict('test-sta')
          net_path = '/fi/w1/wpa_supplicant1/Interfaces/0/Networks/0'
          st['networks'][net_path] = {'ssid': 'AndroidWifi', 'psk': ''}
          mock_conn = mock.MagicMock()
          with (
              mock.patch.object(service, '_export_obj'),
              mock.patch.object(service, '_emit_iface_props_changed'),
          ):
            service._complete_network_selection(
                mock_conn, 'test-sta', st, net_path
            )
          self.assertEqual(st['state'], 'completed')
          self.assertEqual(st['disconnect_reason'], 0)
        finally:
          service.stop()
      finally:
        manager.stop_all()
    finally:
      server.stop()

  def test_connect_station_recovers_server_only_and_rejects_missing(self):
    """Recovers _station_ips from server registry; still rejects unknown IDs."""
    server = VirtualWiFiServer(
        host='127.0.0.1', control_port=0, mgmt_port=0, data_port=0
    )
    server.start()
    try:
      server.register_ap(ssid='AndroidWifi', psk='', ap_id='ap_android')
      server.register_station('server-only-sta', mac_addr='02:00:00:00:03:09')
      manager = DockerVirtualWiFiManager(
          server=server, runtime_dir=self.temp_dir
      )
      try:
        res_ok = manager.connect_station_to_ap(
            'server-only-sta', 'AndroidWifi', ''
        )
        self.assertTrue(res_ok.get('ok'), f'Expected ok=True, got {res_ok}')
        self.assertIn('server-only-sta', manager._station_ips)

        res_missing = manager.connect_station_to_ap(
            'truly-missing-sta', 'AndroidWifi', ''
        )
        self.assertFalse(res_missing.get('ok'))
        self.assertEqual(
            res_missing.get('reason'),
            'station_truly-missing-sta_not_registered',
        )
      finally:
        manager.stop_all()
    finally:
      server.stop()

  def test_wait_for_bus_name_owner_retries_glib_and_oserror_propagates_other(
      self,
  ):
    """Retries transient GLib.Error/OSError; propagates unexpected errors."""
    mock_conn = mock.MagicMock()
    mock_conn.call_sync.side_effect = [
        GLib.Error('bus not ready'),
        OSError('transient socket error'),
        GLib.Variant('(b)', (True,)),
    ]
    with mock.patch.object(wpa_dbus_daemon.time, 'sleep'):
      self.assertTrue(
          wpa_dbus_daemon._wait_for_bus_name_owner(
              mock_conn, 'fi.w1.wpa_supplicant1', timeout_s=1.0
          )
      )
    self.assertEqual(mock_conn.call_sync.call_count, 3)

    bad_conn = mock.MagicMock()
    bad_conn.call_sync.side_effect = RuntimeError('unexpected programming bug')
    with (
        mock.patch.object(wpa_dbus_daemon.time, 'sleep'),
        self.assertRaisesRegex(RuntimeError, 'unexpected programming bug'),
    ):
      wpa_dbus_daemon._wait_for_bus_name_owner(
          bad_conn, 'fi.w1.wpa_supplicant1', timeout_s=1.0
      )

  def test_ap_scan_flags_redacted_psk_sae_and_open_classification(self):
    """Redacted-PSK SAE/WPA3/PSK APs are never misclassified as [ESS] open."""
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='SAE', psk='')
        ),
        '[WPA2-PSK-CCMP][WPA2-PSK+SAE-CCMP][ESS]',
    )
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='WPA3', psk='')
        ),
        '[WPA2-PSK-CCMP][WPA2-PSK+SAE-CCMP][ESS]',
    )
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='WPA2-PSK+SAE', psk='')
        ),
        '[WPA2-PSK-CCMP][WPA2-PSK+SAE-CCMP][ESS]',
    )
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='PSK', psk='')
        ),
        '[WPA2-PSK-CCMP][ESS]',
    )
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='WPA2', psk='')
        ),
        '[WPA2-PSK-CCMP][ESS]',
    )
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='OPEN', psk='ignored')
        ),
        '[ESS]',
    )
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='NONE', psk='')
        ),
        '[ESS]',
    )
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='', psk='')
        ),
        '[ESS]',
    )
    self.assertEqual(
        wpa_dbus_daemon._ap_scan_flags(
            SimpleNamespace(security='', psk='secret')
        ),
        '[WPA2-PSK-CCMP][ESS]',
    )


if __name__ == '__main__':
  unittest.main()
