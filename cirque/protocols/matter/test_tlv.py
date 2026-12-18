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
"""Unit tests for the zero-dependency Matter TLV and IM message decoder."""

import json
import math
import struct
import unittest

from cirque.protocols.matter import session as ms
from cirque.protocols.matter import tlv


# Minimal TLV encoder helpers for constructing spec-conformant test vectors.
def _tag_prefix(tag, etype):
  if tag is None:
    return bytes([etype])
  if isinstance(tag, int):
    return bytes([0x20 | etype, tag])
  kind = tag[0]
  if kind == 'common2':
    return bytes([0x40 | etype]) + struct.pack('<H', tag[1])
  if kind == 'common4':
    return bytes([0x60 | etype]) + struct.pack('<I', tag[1])
  if kind == 'implicit2':
    return bytes([0x80 | etype]) + struct.pack('<H', tag[1])
  if kind == 'implicit4':
    return bytes([0xA0 | etype]) + struct.pack('<I', tag[1])
  if kind == 'fq6':
    return bytes([0xC0 | etype]) + struct.pack('<HHH', tag[1], tag[2], tag[3])
  if kind == 'fq8':
    return bytes([0xE0 | etype]) + struct.pack('<HHI', tag[1], tag[2], tag[3])
  raise ValueError(f'unsupported test tag {tag}')


def _tlv_uint(tag, val, size=1):
  etype = {1: 0x04, 2: 0x05, 4: 0x06, 8: 0x07}[size]
  return _tag_prefix(tag, etype) + val.to_bytes(size, 'little', signed=False)


def _tlv_sint(tag, val, size=1):
  etype = {1: 0x00, 2: 0x01, 4: 0x02, 8: 0x03}[size]
  return _tag_prefix(tag, etype) + val.to_bytes(size, 'little', signed=True)


def _tlv_bool(tag, val):
  return _tag_prefix(tag, 0x09 if val else 0x08)


def _tlv_null(tag):
  return _tag_prefix(tag, 0x14)


def _tlv_str(tag, text):
  raw = text.encode('utf-8')
  return _tag_prefix(tag, 0x0C) + bytes([len(raw)]) + raw


def _tlv_bytes(tag, raw):
  return _tag_prefix(tag, 0x10) + bytes([len(raw)]) + raw


def _tlv_struct(tag, *children):
  return _tag_prefix(tag, 0x15) + b''.join(children) + b'\x18'


def _tlv_array(tag, *children):
  return _tag_prefix(tag, 0x16) + b''.join(children) + b'\x18'


def _tlv_list(tag, *children):
  return _tag_prefix(tag, 0x17) + b''.join(children) + b'\x18'


class TlvReaderTest(unittest.TestCase):

  def test_all_tag_forms_and_scalar_types(self):
    payload = _tlv_struct(
        None,
        _tlv_sint(0, -42, 1),
        _tlv_sint(1, -1000, 2),
        _tlv_uint(2, 0x12345678, 4),
        _tlv_uint(3, 0x0102030405060708, 8),
        _tlv_bool(4, True),
        _tlv_bool(5, False),
        _tlv_null(6),
        _tlv_str(7, 'Matter'),
        _tlv_bytes(8, b'\xde\xad\xbe\xef'),
        _tag_prefix(9, 0x0A) + struct.pack('<f', 1.5),
        _tag_prefix(10, 0x0B) + struct.pack('<d', 3.25),
        _tlv_uint(('common2', 0x0010), 1, 1),
        _tlv_uint(('common4', 0x00010002), 2, 1),
        _tlv_uint(('implicit2', 0x0020), 3, 1),
        _tlv_uint(('implicit4', 0x00020003), 4, 1),
        _tlv_uint(('fq6', 0xFFF1, 0x0001, 0x0005), 5, 1),
        _tlv_uint(('fq8', 0xFFF1, 0x0002, 0x00010006), 6, 1),
        _tlv_array(11, _tlv_uint(None, 10), _tlv_uint(None, 20)),
        _tlv_list(12, _tlv_uint(2, 0), _tlv_uint(3, 0x28)),
    )
    root = tlv.read_tlv(payload)
    self.assertIsInstance(root, tlv.TlvContainer)
    self.assertEqual(root.kind, 'structure')
    self.assertEqual(root.get(0), -42)
    self.assertEqual(root.get(1), -1000)
    self.assertEqual(root.get(2), 0x12345678)
    self.assertEqual(root.get(3), 0x0102030405060708)
    self.assertIs(root.get(4), True)
    self.assertIs(root.get(5), False)
    self.assertIsNone(root.get(6))
    self.assertEqual(root.get(7), 'Matter')
    self.assertEqual(root.get(8), b'\xde\xad\xbe\xef')
    self.assertAlmostEqual(root.get(9), 1.5)
    self.assertAlmostEqual(root.get(10), 3.25)
    self.assertEqual(root.get(('common', 0x0010)), 1)
    self.assertEqual(root.get(('common', 0x00010002)), 2)
    self.assertEqual(root.get(('implicit', 0x0020)), 3)
    self.assertEqual(root.get(('implicit', 0x00020003)), 4)
    self.assertEqual(root.get(('fq', 0xFFF1, 0x0001, 0x0005)), 5)
    self.assertEqual(root.get(('fq', 0xFFF1, 0x0002, 0x00010006)), 6)

    as_json = tlv.tlv_to_json(root)
    encoded = json.dumps(as_json)
    self.assertIn('"Matter"', encoded)
    self.assertIn('"0xdeadbeef"', encoded)
    self.assertEqual(as_json['11'], [10, 20])
    self.assertEqual(as_json['0xFFF1:0x0001:0x5'], 5)

  def test_non_finite_floats_are_json_safe(self):
    payload = _tlv_struct(
        None,
        _tag_prefix(0, 0x0A) + struct.pack('<f', math.nan),
        _tag_prefix(1, 0x0B) + struct.pack('<d', math.inf),
    )
    as_json = tlv.tlv_to_json(tlv.read_tlv(payload))
    json.dumps(as_json, allow_nan=False)

  def test_truncated_and_malformed_inputs_never_raise(self):
    bad_inputs = [
        b'',
        b'\x18',  # Bare end-of-container
        b'\x38',  # Non-anonymous end-of-container
        b'\x15',  # Unterminated structure
        b'\x24',  # Missing context tag byte
        b'\x44\x01',  # Truncated common-2 tag
        b'\xc4\x01\x02\x03',  # Truncated fq-6 tag
        b'\x06\x01\x02',  # Truncated uint32
        b'\x0a\x01\x02',  # Truncated float32
        b'\x0c\x10abc',  # Truncated UTF-8 string
        b'\x1f',  # Unknown element type
        b'\x15' * 40 + b'\x18' * 40,  # Exceeds max nesting depth
    ]
    for raw in bad_inputs:
      self.assertIsNone(tlv.read_tlv(raw), f'expected None for {raw!r}')
      self.assertIsNone(tlv.decode_im_message(0x02, raw))


class ImDecoderTest(unittest.TestCase):

  def _assert_jsonable(self, decoded):
    self.assertIsNotNone(decoded)
    json.dumps(decoded, allow_nan=False)

  def test_status_response_success_and_error(self):
    ok_payload = _tlv_struct(None, _tlv_uint(0, 0x00))
    ok = tlv.decode_im_message(0x01, ok_payload)
    self._assert_jsonable(ok)
    self.assertEqual(ok['message_type'], 'StatusResponse')
    self.assertEqual(ok['status_code'], 0x00)
    self.assertEqual(ok['status_name'], 'SUCCESS')
    self.assertFalse(ok['is_error'])
    self.assertEqual(ok['summary'], 'StatusResponse SUCCESS (0x00)')

    err_payload = _tlv_struct(None, _tlv_uint(0, 0x7E))
    err = tlv.decode_im_message(0x01, err_payload)
    self._assert_jsonable(err)
    self.assertEqual(err['status_code'], 0x7E)
    self.assertEqual(err['status_name'], 'UNSUPPORTED_ACCESS')
    self.assertTrue(err['is_error'])
    self.assertEqual(err['summary'], 'StatusResponse UNSUPPORTED_ACCESS (0x7E)')

  def test_read_request(self):
    attr_path = _tlv_list(
        None, _tlv_uint(2, 0), _tlv_uint(3, 0x0028), _tlv_uint(4, 0x0001)
    )
    payload = _tlv_struct(
        None, _tlv_array(0, attr_path), _tlv_bool(3, True)
    )
    decoded = tlv.decode_im_message(0x02, payload)
    self._assert_jsonable(decoded)
    self.assertEqual(decoded['message_type'], 'ReadRequest')
    self.assertFalse(decoded['is_error'])
    self.assertEqual(
        decoded['summary'], 'Read ep=0 BasicInformation.VendorName'
    )
    self.assertEqual(decoded['paths'][0]['cluster_name'], 'BasicInformation')
    self.assertEqual(decoded['paths'][0]['attribute_name'], 'VendorName')

  def test_subscribe_request_and_response(self):
    attr_path = _tlv_list(
        None, _tlv_uint(2, 1), _tlv_uint(3, 0x0006), _tlv_uint(4, 0x0000)
    )
    req_payload = _tlv_struct(
        None,
        _tlv_bool(0, False),
        _tlv_uint(1, 1, 2),
        _tlv_uint(2, 60, 2),
        _tlv_array(3, attr_path),
    )
    req = tlv.decode_im_message(0x03, req_payload)
    self._assert_jsonable(req)
    self.assertEqual(req['message_type'], 'SubscribeRequest')
    self.assertEqual(req['summary'], 'Subscribe ep=1 OnOff.OnOff (1s..60s)')

    resp_payload = _tlv_struct(
        None, _tlv_uint(0, 0x1234, 4), _tlv_uint(2, 60, 2)
    )
    resp = tlv.decode_im_message(0x04, resp_payload)
    self._assert_jsonable(resp)
    self.assertEqual(resp['message_type'], 'SubscribeResponse')
    self.assertEqual(resp['subscription_id'], 0x1234)
    self.assertEqual(resp['max_interval'], 60)
    self.assertEqual(resp['summary'], 'SubscribeResp sub=0x1234 max=60s')

  def test_report_data_value_and_error(self):
    path = _tlv_list(
        1, _tlv_uint(2, 0), _tlv_uint(3, 0x0028), _tlv_uint(4, 0x0001)
    )
    data_ib = _tlv_struct(1, _tlv_uint(0, 7, 4), path, _tlv_str(2, 'Google'))
    rep = _tlv_struct(None, data_ib)
    payload = _tlv_struct(None, _tlv_array(1, rep))
    decoded = tlv.decode_im_message(0x05, payload)
    self._assert_jsonable(decoded)
    self.assertFalse(decoded['is_error'])
    self.assertEqual(
        decoded['summary'],
        'ReportData ep=0 BasicInformation.VendorName="Google"',
    )

    # Error attribute status report
    err_path = _tlv_list(
        0, _tlv_uint(2, 1), _tlv_uint(3, 0x0006), _tlv_uint(4, 0x9999, 2)
    )
    err_status = _tlv_struct(1, _tlv_uint(0, 0x86))
    err_ib = _tlv_struct(0, err_path, err_status)
    err_payload = _tlv_struct(None, _tlv_array(1, _tlv_struct(None, err_ib)))
    err = tlv.decode_im_message(0x05, err_payload)
    self._assert_jsonable(err)
    self.assertTrue(err['is_error'])
    self.assertEqual(err['status_name'], 'UNSUPPORTED_ATTRIBUTE')
    self.assertIn('UNSUPPORTED_ATTRIBUTE (0x86)', err['summary'])

  def test_write_request_and_response(self):
    path = _tlv_list(
        1, _tlv_uint(2, 1), _tlv_uint(3, 0x0006), _tlv_uint(4, 0x4003, 2)
    )
    data_ib = _tlv_struct(None, path, _tlv_uint(2, 1))
    req = tlv.decode_im_message(
        0x06, _tlv_struct(None, _tlv_array(2, data_ib))
    )
    self._assert_jsonable(req)
    self.assertEqual(req['summary'], 'Write ep=1 OnOff.StartUpOnOff=1')

    resp_path = _tlv_list(
        0, _tlv_uint(2, 1), _tlv_uint(3, 0x0006), _tlv_uint(4, 0x4003, 2)
    )
    st_ib = _tlv_struct(None, resp_path, _tlv_struct(1, _tlv_uint(0, 0x88)))
    resp = tlv.decode_im_message(
        0x07, _tlv_struct(None, _tlv_array(0, st_ib))
    )
    self._assert_jsonable(resp)
    self.assertTrue(resp['is_error'])
    self.assertEqual(resp['status_name'], 'UNSUPPORTED_WRITE')
    self.assertEqual(
        resp['summary'],
        'WriteResp ep=1 OnOff.StartUpOnOff -> UNSUPPORTED_WRITE (0x88)',
    )

  def test_invoke_request_and_response(self):
    cmd_path = _tlv_list(
        0, _tlv_uint(0, 0), _tlv_uint(1, 0x0030), _tlv_uint(2, 0x00)
    )
    cmd_fields = _tlv_struct(1, _tlv_uint(0, 60, 2), _tlv_uint(1, 1))
    cmd_ib = _tlv_struct(None, cmd_path, cmd_fields)
    req = tlv.decode_im_message(
        0x08, _tlv_struct(None, _tlv_array(2, cmd_ib))
    )
    self._assert_jsonable(req)
    self.assertFalse(req['is_error'])
    self.assertEqual(
        req['summary'], 'Invoke ep=0 GeneralCommissioning.ArmFailSafe'
    )

    # InvokeResponse with CommandStatusIB failure
    status_ib = _tlv_struct(1, cmd_path, _tlv_struct(1, _tlv_uint(0, 0x01)))
    resp = tlv.decode_im_message(
        0x09, _tlv_struct(None, _tlv_array(1, _tlv_struct(None, status_ib)))
    )
    self._assert_jsonable(resp)
    self.assertTrue(resp['is_error'])
    self.assertEqual(resp['status_code'], 0x01)
    self.assertEqual(resp['status_name'], 'FAILURE')
    self.assertEqual(
        resp['summary'],
        'InvokeResp ep=0 GeneralCommissioning.ArmFailSafe -> FAILURE (0x01)',
    )

  def test_timed_request(self):
    req = tlv.decode_im_message(
        0x0A, _tlv_struct(None, _tlv_uint(0, 10000, 2))
    )
    self._assert_jsonable(req)
    self.assertEqual(req['timeout_ms'], 10000)
    self.assertEqual(req['summary'], 'TimedRequest timeout=10000ms')
    self.assertFalse(req['is_error'])

  def test_unknown_opcode_returns_none(self):
    self.assertIsNone(
        tlv.decode_im_message(0xFF, _tlv_struct(None, _tlv_uint(0, 1)))
    )

  def test_bool_never_treated_as_int_in_im_decoders(self):
    # StatusResponse with bool True must NOT become status_code=1 (FAILURE).
    st_bool = tlv.decode_im_message(0x01, _tlv_struct(None, _tlv_bool(0, True)))
    self._assert_jsonable(st_bool)
    self.assertIsNone(st_bool['status_code'])
    self.assertFalse(st_bool['is_error'])

    # SubscribeRequest with bool intervals must ignore them as ints.
    sub_bool = tlv.decode_im_message(
        0x03,
        _tlv_struct(None, _tlv_bool(0, True), _tlv_bool(1, True), _tlv_bool(2, False)),
    )
    self._assert_jsonable(sub_bool)
    self.assertNotIn('min_interval_floor', sub_bool)
    self.assertNotIn('max_interval_ceiling', sub_bool)

    # TimedRequest with bool timeout must ignore it.
    timed_bool = tlv.decode_im_message(0x0A, _tlv_struct(None, _tlv_bool(0, True)))
    self._assert_jsonable(timed_bool)
    self.assertNotIn('timeout_ms', timed_bool)

  def test_attribute_path_list_index_sanitization(self):
    bad_paths = [
        _tlv_list(None, _tlv_uint(2, 0), _tlv_uint(3, 0x28), _tlv_uint(4, 1), _tlv_bytes(5, b'\xde\xad')),
        _tlv_list(None, _tlv_uint(2, 0), _tlv_uint(3, 0x28), _tlv_uint(4, 1), _tlv_struct(5, _tlv_uint(0, 1))),
        _tlv_list(None, _tlv_uint(2, 0), _tlv_uint(3, 0x28), _tlv_uint(4, 1), _tag_prefix(5, 0x0A) + struct.pack('<f', math.nan)),
        _tlv_list(None, _tlv_uint(2, 0), _tlv_uint(3, 0x28), _tlv_uint(4, 1), _tlv_bool(5, True)),
    ]
    for bad_path in bad_paths:
      decoded = tlv.decode_im_message(0x02, _tlv_struct(None, _tlv_array(0, bad_path)))
      self._assert_jsonable(decoded)
      self.assertNotIn('list_index', decoded['paths'][0])

    ok_path = _tlv_list(None, _tlv_uint(2, 0), _tlv_uint(3, 0x28), _tlv_uint(4, 1), _tlv_uint(5, 3))
    decoded_ok = tlv.decode_im_message(0x02, _tlv_struct(None, _tlv_array(0, ok_path)))
    self._assert_jsonable(decoded_ok)
    self.assertEqual(decoded_ok['paths'][0]['list_index'], 3)

  def test_status_ib_cluster_status_only(self):
    # WriteResponse with ClusterStatus-only (tag 1 = 0x05, no tag 0).
    resp_path = _tlv_list(0, _tlv_uint(2, 1), _tlv_uint(3, 0x0006), _tlv_uint(4, 0x0000))
    st_ib = _tlv_struct(None, resp_path, _tlv_struct(1, _tlv_uint(1, 0x05)))
    resp = tlv.decode_im_message(0x07, _tlv_struct(None, _tlv_array(0, st_ib)))
    self._assert_jsonable(resp)
    self.assertTrue(resp['is_error'])
    self.assertIsNone(resp['status_code'])
    self.assertEqual(resp['status_name'], 'CLUSTER_STATUS_0x05')
    self.assertEqual(resp['responses'][0]['status']['cluster_status'], 5)
    self.assertIn('CLUSTER_STATUS_0x05', resp['summary'])

    # ClusterStatus = 0 is not an error.
    st_ok = _tlv_struct(None, resp_path, _tlv_struct(1, _tlv_uint(1, 0x00)))
    resp_ok = tlv.decode_im_message(0x07, _tlv_struct(None, _tlv_array(0, st_ok)))
    self._assert_jsonable(resp_ok)
    self.assertFalse(resp_ok['is_error'])

  def test_report_data_event_reports(self):
    ev_path = _tlv_list(0, _tlv_uint(1, 0), _tlv_uint(2, 0x0028), _tlv_uint(3, 0x00))
    ev_data = _tlv_struct(1, ev_path, _tlv_uint(1, 42), _tlv_uint(2, 1), _tlv_struct(6, _tlv_uint(0, 7)))
    payload = _tlv_struct(None, _tlv_array(2, _tlv_struct(None, ev_data)))
    decoded = tlv.decode_im_message(0x05, payload)
    self._assert_jsonable(decoded)
    self.assertFalse(decoded['is_error'])
    self.assertEqual(len(decoded['event_reports']), 1)
    self.assertEqual(decoded['event_reports'][0]['event_number'], 42)
    self.assertEqual(decoded['summary'], 'ReportData Event ep=0 BasicInformation.0x00')

    # EventStatusIB with error
    ev_err = _tlv_struct(0, ev_path, _tlv_struct(1, _tlv_uint(0, 0xC6)))
    err_payload = _tlv_struct(None, _tlv_array(2, _tlv_struct(None, ev_err)))
    err = tlv.decode_im_message(0x05, err_payload)
    self._assert_jsonable(err)
    self.assertTrue(err['is_error'])
    self.assertEqual(err['status_name'], 'UNSUPPORTED_EVENT')
    self.assertIn('UNSUPPORTED_EVENT', err['summary'])

  def test_session_delegates_to_tlv_ssot_and_subscribe_request_tag_3(self):
    self.assertIs(ms.IM_OPCODES, tlv.IM_OPCODES)
    self.assertIs(ms.CLUSTER_NAMES, tlv.CLUSTER_NAMES)
    self.assertIs(ms.COMMAND_NAMES, tlv.COMMAND_NAMES)
    self.assertIs(ms.TlvError, tlv.TlvError)

    attr_path = _tlv_list(None, _tlv_uint(2, 1), _tlv_uint(3, 0x0006), _tlv_uint(4, 0x0000))
    sub_payload = _tlv_struct(
        None,
        _tlv_bool(0, False),
        _tlv_uint(1, 1, 2),
        _tlv_uint(2, 60, 2),
        _tlv_array(3, attr_path),
    )
    desc = ms.describe_message({
        'protocol_id': ms.PROTOCOL_INTERACTION_MODEL,
        'vendor_id': 0,
        'opcode': 0x03,
        'app_payload': sub_payload,
    })
    self.assertEqual(desc['attributes'], [{'endpoint': 1, 'cluster': 0x0006, 'attribute': 0x0000}])
    self.assertEqual(desc['name'], 'SubscribeRequest OnOff(0x06) attr 0x0000')


if __name__ == '__main__':
  unittest.main()
