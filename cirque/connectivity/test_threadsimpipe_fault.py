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
"""Unit tests for ThreadSimPipe fault injection and HDLC stream bounds."""

import threading
import time
import unittest

from cirque.connectivity.rf_channel_simulator import (
    RfChannelSimulator,
    RfFaultRule,
)
from cirque.connectivity.threadsimpipe import (
    MAX_HDLC_BUFFER_BYTES,
    SpinelHdlcRfProxy,
    _SPINEL_CMD_PROP_VALUE_IS,
    _SPINEL_CMD_PROP_VALUE_SET,
    _SPINEL_PROP_STREAM_RAW,
    hdlc_decode_frame,
    hdlc_encode_frame,
)


def _make_spinel_stream_raw(cmd, psdu):
  return (
      bytes([
          0x80,
          cmd,
          _SPINEL_PROP_STREAM_RAW,
          len(psdu) & 0xFF,
          (len(psdu) >> 8) & 0xFF,
      ])
      + psdu
      + b'\x00' * 10
  )


class TestThreadSimPipeFault(unittest.TestCase):

  def setUp(self):
    self.sim = RfChannelSimulator()
    self.sim.config.enabled = True
    self.proxy = SpinelHdlcRfProxy(node_id=1, simulator=self.sim)

  def test_sigma2_blackhole(self):
    self.sim.config.fault_rule = RfFaultRule(
        rule='sigma2_blackhole',
        src_ext='1122334455667788',
        src_short='8c01',
        window_s=2.0,
        psdu_threshold=100,
    )

    psdu = (
        b'\x61\xdc\x00\x22\x22'
        + bytes.fromhex('8877665544332211')
        + bytes.fromhex('8877665544332211')
    )
    frame = _make_spinel_stream_raw(_SPINEL_CMD_PROP_VALUE_SET, psdu)

    self.assertEqual(self.sim.config.fault_rule.trigger_time, 0.0)
    out = self.proxy.transform_host_to_rcp(frame)
    self.assertEqual(out, frame, 'Host->RCP should never be dropped')
    self.assertGreater(self.sim.config.fault_rule.trigger_time, 0.0)

    # Extended address (fcf1=0xdc)
    psdu_large = (
        b'\x61\xdc\x00\x22\x22'
        + bytes.fromhex('8877665544332211')
        + bytes.fromhex('8877665544332211')
        + b'\x00' * 100
    )
    frame_large = _make_spinel_stream_raw(
        _SPINEL_CMD_PROP_VALUE_IS, psdu_large
    )

    out_drop = self.proxy.transform_rcp_to_host(frame_large)
    self.assertIsNone(out_drop)

    psdu_small = (
        b'\x61\xdc\x00\x22\x22'
        + bytes.fromhex('8877665544332211')
        + bytes.fromhex('8877665544332211')
        + b'\x00' * 50
    )
    frame_small = _make_spinel_stream_raw(
        _SPINEL_CMD_PROP_VALUE_IS, psdu_small
    )
    out_small = self.proxy.transform_rcp_to_host(frame_small)
    self.assertIsNotNone(out_small)

    # Short address (fcf1=0x98, dest_mode=2, src_mode=2)
    psdu_short_large = (
        b'\x61\x98\x00\x22\x22'
        + bytes.fromhex('7788')
        + bytes.fromhex('018c')
        + b'\x00' * 100
    )
    frame_short_large = _make_spinel_stream_raw(
        _SPINEL_CMD_PROP_VALUE_IS, psdu_short_large
    )
    out_short_drop = self.proxy.transform_rcp_to_host(frame_short_large)
    self.assertIsNone(out_short_drop)
    self.assertEqual(self.sim.config.fault_rule.dropped_count, 2)

  def test_sigma2_blackhole_negative_windows_and_unarmed(self):
    psdu_large = (
        b'\x61\xdc\x00\x22\x22'
        + bytes.fromhex('8877665544332211')
        + bytes.fromhex('8877665544332211')
        + b'\x00' * 100
    )
    frame_large = _make_spinel_stream_raw(
        _SPINEL_CMD_PROP_VALUE_IS, psdu_large
    )

    # Unarmed rule (trigger_time == 0.0) must not drop even with large window.
    self.sim.config.fault_rule = RfFaultRule(
        rule='sigma2_blackhole',
        src_ext='1122334455667788',
        window_s=1e12,
        psdu_threshold=100,
    )
    self.assertIsNotNone(self.proxy.transform_rcp_to_host(frame_large))

    # Zero or negative window_s must not drop.
    for bad_window in (0.0, -5.0):
      self.sim.config.fault_rule = RfFaultRule(
          rule='sigma2_blackhole',
          src_ext='1122334455667788',
          window_s=bad_window,
          psdu_threshold=100,
          trigger_time=time.time(),
      )
      self.assertIsNotNone(self.proxy.transform_rcp_to_host(frame_large))

    # Expired window must not drop.
    self.sim.config.fault_rule = RfFaultRule(
        rule='sigma2_blackhole',
        src_ext='1122334455667788',
        window_s=1.0,
        psdu_threshold=100,
        trigger_time=time.time() - 5.0,
    )
    self.assertIsNotNone(self.proxy.transform_rcp_to_host(frame_large))

  def test_sigma2_blackhole_ignores_non_matching_source(self):
    self.sim.config.fault_rule = RfFaultRule(
        rule='sigma2_blackhole',
        src_ext='1122334455667788',
        src_short='8c01',
        window_s=5.0,
        psdu_threshold=100,
        trigger_time=time.time(),
    )
    # Different extended source address (aabbccddeeff0011)
    psdu_other_ext = (
        b'\x61\xdc\x00\x22\x22'
        + bytes.fromhex('8877665544332211')
        + bytes.fromhex('1100ffeeddccbbaa')
        + b'\x00' * 100
    )
    frame_other_ext = _make_spinel_stream_raw(
        _SPINEL_CMD_PROP_VALUE_IS, psdu_other_ext
    )
    self.assertIsNotNone(self.proxy.transform_rcp_to_host(frame_other_ext))

    # Different short source address (0x9999)
    psdu_other_short = (
        b'\x61\x98\x00\x22\x22'
        + bytes.fromhex('7788')
        + bytes.fromhex('9999')
        + b'\x00' * 100
    )
    frame_other_short = _make_spinel_stream_raw(
        _SPINEL_CMD_PROP_VALUE_IS, psdu_other_short
    )
    self.assertIsNotNone(self.proxy.transform_rcp_to_host(frame_other_short))
    self.assertEqual(self.sim.config.fault_rule.dropped_count, 0)

  def test_sigma2_blackhole_thread_safe_drop_counter(self):
    self.sim.config.fault_rule = RfFaultRule(
        rule='sigma2_blackhole',
        src_ext='1122334455667788',
        window_s=10.0,
        psdu_threshold=100,
        trigger_time=time.time(),
    )
    psdu_large = (
        b'\x61\xdc\x00\x22\x22'
        + bytes.fromhex('8877665544332211')
        + bytes.fromhex('8877665544332211')
        + b'\x00' * 100
    )
    frame_large = _make_spinel_stream_raw(
        _SPINEL_CMD_PROP_VALUE_IS, psdu_large
    )

    def worker():
      for _ in range(50):
        self.assertIsNone(self.proxy.transform_rcp_to_host(frame_large))

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
      t.start()
    for t in threads:
      t.join()
    self.assertEqual(self.sim.config.fault_rule.dropped_count, 200)

  def test_hdlc_buffer_size_is_capped(self):
    buf = bytearray()
    # Feed unframed non-0x7E bytes well past MAX_HDLC_BUFFER_BYTES.
    chunk = b'A' * 65536
    for _ in range(8):
      out = SpinelHdlcRfProxy._process_stream_chunk(buf, chunk, lambda b: b)
      self.assertEqual(out, b'')
      self.assertLessEqual(len(buf), MAX_HDLC_BUFFER_BYTES)

    # A single oversized unframed chunk clears the buffer immediately.
    oversized = b'B' * (MAX_HDLC_BUFFER_BYTES + 1)
    self.assertEqual(
        SpinelHdlcRfProxy._process_stream_chunk(buf, oversized, lambda b: b),
        b'',
    )
    self.assertEqual(len(buf), 0)

    # Subsequent valid HDLC frame decodes cleanly.
    valid_body = bytes([0x80, 0x06, 0x02, 0x03, 0x04])
    encoded = hdlc_encode_frame(valid_body)
    out = SpinelHdlcRfProxy._process_stream_chunk(buf, encoded, lambda b: b)
    self.assertEqual(out, encoded)
    self.assertEqual(hdlc_decode_frame(out[1:-1]), valid_body)

    # Oversized segment preceding a valid frame in the same chunk is dropped
    # without preventing decoding of the trailing valid frame.
    out2 = SpinelHdlcRfProxy._process_stream_chunk(
        buf, oversized + encoded, lambda b: b
    )
    self.assertEqual(out2, encoded)
    self.assertEqual(len(buf), 0)


if __name__ == '__main__':
  unittest.main()
