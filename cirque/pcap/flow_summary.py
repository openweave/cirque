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
"""Compact Markdown and JSONL flow summary generator for Cirque captures.

Produces byte-bounded summaries (cirque_flow_summary.md and
cirque_flow_summary.jsonl) with 1-based raw-data pointers, clock-skew
alignment, pluggable phase evaluation, first-failure ranking, and ~20-line
anchored log excerpts per side on failing runs.

Pluggable FLOW_PHASES Contract:
A flow plugin may export ``FLOW_PHASES``, an ordered list of dicts with:
  id (str, required): Unique phase identifier.
  label (str, required): Human-readable phase label.
  optional (bool, default False): Missing phase before a reached phase is
      reported as ``'n/a'`` instead of ``'not reached'``.
  after_phase (str | None): Predecessor phase id; requires adjusted_ts >=
      predecessor's first adjusted_ts - 1 ms (unless predecessor is optional
      and has 0 events).
  stages / layers / sublayers (Iterable[str], optional): Declarative filters.
  match (Callable[[FlowEvent, Dict[str, Any]], bool], optional): Custom
      predicate with ctx keys ``events``, ``phase_events``, ``adjusted_ts``,
      and ``clock_offsets_sec``.
  is_complete (Callable[[List[FlowEvent]], bool], optional): If False on a
      failing run, marks the phase ``'stalled'``.

When ``FLOW_PHASES`` is omitted or empty, observed non-crash stages are
grouped chronologically without transport-specific assumptions.
"""

from collections import deque
import json
import math
import os
import re
import statistics
import time
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from cirque.pcap import flow_visualizer as fv

DEFAULT_SUMMARY_MAX_BYTES = 16384
_UNALIGNED_CLOCK_TOLERANCE_SEC = 2.0
_MAX_EXCERPT_LINE_CHARS = 180
_DEFAULT_EXCERPT_RADIUS = 10  # ~21 lines per side
_MAX_MILESTONES = 28
_TEST_LOG_TAIL_BYTES = 256 * 1024

_FLOW_VIZ_OWN_LINE_HINTS = (
    'Dissected ', 'Generated interactive flow visualizer',
    'FlowVisualizer', 'flow_visualizer.py', 'flow_summary.py',
)
_TEST_LOG_ERROR_RE = re.compile(
    r'(?:\b(?:ERROR|CRITICAL)\b|AssertionError|'
    r'Traceback \(most recent call last\)|TimeoutError|FAIL:|(?i:\btimed\s+out\b))'
)
_TEST_LOG_INFO_DEBUG_RE = re.compile(r'\]\s+(?:INFO|DEBUG)\s+')
_PROBE_NAME_RE = re.compile(
    r'(?<![0-9a-zA-Z_])(?:UNSUPPORTED_CLUSTER|UNSUPPORTED_ATTRIBUTE)'
    r'(?![0-9a-zA-Z_])',
    re.I,
)
_PROBE_MATTER_STATUS_RE = re.compile(
    r'(?<![0-9a-zA-Z_])(?:UNSUPPORTED_CLUSTER|UNSUPPORTED_ATTRIBUTE|0xc3|0x86)'
    r'(?![0-9a-zA-Z_])',
    re.I,
)
_PROBE_ERROR_CODE_RE = re.compile(
    r'(?<![0-9a-zA-Z_])(?:UNSUPPORTED_CLUSTER|UNSUPPORTED_ATTRIBUTE|'
    r'0x000005c3|0x00000586)(?![0-9a-zA-Z_])',
    re.I,
)
_HCI_DISCONNECT_TITLES = ('HCI Disconnect', 'HCI Disconnection Complete')


def _finite_float(val: Any, default: float = 0.0) -> float:
  try:
    f = float(val)
    return f if math.isfinite(f) else default
  except (TypeError, ValueError):
    return default


def _format_utc(ts: Optional[float]) -> str:
  if ts is None or not math.isfinite(ts) or ts <= 0:
    return 'n/a'
  sec = int(ts)
  msec = int(round((ts - sec) * 1000.0))
  if msec >= 1000:
    sec += 1
    msec -= 1000
  return time.strftime('%H:%M:%S', time.gmtime(sec)) + f'.{msec:03d}Z'


def _format_rel(ts: Optional[float], base_ts: Optional[float]) -> str:
  if ts is None or base_ts is None or not (math.isfinite(ts) and math.isfinite(base_ts)):
    return 'n/a'
  delta = ts - base_ts
  return f"{'+' if delta >= 0 else ''}{delta:.3f}s"


def _clean_line(raw: str, max_chars: int = _MAX_EXCERPT_LINE_CHARS) -> str:
  text = fv._ANSI_ESCAPE_RE.sub('', raw.replace('\r', '').rstrip('\n'))
  return (text[: max(1, max_chars - 3)] + '...') if len(text) > max_chars else text


def _is_logcat_filename(fname: str) -> bool:
  lower = fname.lower()
  return 'logcat' in lower or 'android_emulator' in lower


def _iter_bounded_lines(path: str) -> Iterator[Tuple[int, str, int]]:
  """Yields (1-based line_no, raw_line, cumulative_bytes) up to log cap."""
  with open(path, 'r', encoding='utf-8', errors='replace', newline='\n') as f:
    bytes_read = 0
    for line_no, raw in enumerate(f, start=1):
      bytes_read += len(raw.encode('utf-8', errors='ignore'))
      if bytes_read > fv._MAX_LOG_FILE_BYTES:
        break
      yield line_no, raw, bytes_read


def _format_duplicate_pointer(dup: str) -> str:
  """Converts internal '<file>#<0-based-index>' duplicate tag to 1-based."""
  if '#' not in dup:
    return dup
  fname, idx_str = dup.rsplit('#', 1)
  if idx_str.isdigit():
    idx_val = int(idx_str)
    return f'{fname}#frame={idx_val + 1}' if fname.endswith('.pcap') else f'{fname}:{idx_val}'
  return dup


def _md_inline(val: Any) -> str:
  return re.sub(r'[\r\n]+', ' ', str(val)).strip()


def _md_cell(val: Any) -> str:
  return _md_inline(val).replace('|', '\\|')


def _single_event_pointers(target: fv.FlowEvent) -> List[Tuple[str, str, str]]:
  d = target.details or {}
  out: List[Tuple[str, str, str]] = []
  lf, ln = d.get('log_file'), d.get('line_number')
  if lf and fv._is_int(ln) and ln > 0:
    out.append(('log', str(lf), f'{lf}:{ln}'))
  pf, idx = d.get('pcap_file'), d.get('packet_index')
  if pf and fv._is_int(idx) and idx >= 0:
    out.append(('pcap', str(pf), f'{pf}#frame={idx + 1}'))
  tf = d.get('trace_file')
  if tf:
    tl = d.get('trace_line')
    if fv._is_int(tl) and tl > 0:
      out.append(('trace', str(tf), f'{tf}:{tl}'))
    else:
      ti = d.get('trace_index')
      if fv._is_int(ti) and ti >= 0:
        out.append(('trace', str(tf), f'{tf}#record={ti + 1}'))
      else:
        out.append(('trace', str(tf), str(tf)))
  return out


def format_event_pointer(
    ev: fv.FlowEvent,
    event_by_id: Optional[Dict[str, fv.FlowEvent]] = None,
    include_joined: bool = True,
) -> str:
  """Formats up to 3 distinct-file 1-based pointers (primary, pcap, other log)."""
  parts: List[str] = []
  seen_files = set()
  has_pcap = False
  for kind, fname, ptr in _single_event_pointers(ev):
    if fname not in seen_files and len(parts) < 3:
      seen_files.add(fname)
      parts.append(ptr)
      has_pcap = has_pcap or (kind == 'pcap')
  if include_joined and event_by_id and len(parts) < 3:
    cands: Dict[str, Tuple[str, str]] = {}
    for peer_id in (ev.details or {}).get('joined_events') or ():
      peer = event_by_id.get(peer_id)
      if peer is None:
        continue
      for kind, fname, ptr in _single_event_pointers(peer):
        if fname in seen_files or kind in cands or (kind == 'pcap' and has_pcap):
          continue
        cands[kind] = (fname, ptr)
    for kind in ('pcap', 'log', 'trace'):
      cand = cands.get(kind)
      if cand and cand[0] not in seen_files and len(parts) < 3:
        seen_files.add(cand[0])
        parts.append(cand[1])
  if not parts:
    dups = (ev.details or {}).get('duplicates') or ()
    if dups:
      parts.append(_format_duplicate_pointer(str(dups[0])))
  return ', '.join(parts) if parts else ev.event_id


def _estimate_clock_offsets(
    events: Sequence[fv.FlowEvent], event_by_id: Dict[str, fv.FlowEvent]
) -> Tuple[Dict[str, float], List[str]]:
  """Estimates median (host_ts - log_ts) per log_file from joined events."""
  deltas_by_log: Dict[str, List[float]] = {}
  all_log_files = set()
  for ev in events:
    d = ev.details or {}
    lf = d.get('log_file')
    if lf:
      all_log_files.add(str(lf))
    if not lf or not d.get('joined_events'):
      continue
    lf_str = str(lf)
    for peer_id in d['joined_events']:
      peer = event_by_id.get(peer_id)
      if peer is None:
        continue
      pd = peer.details or {}
      peer_is_host = bool(pd.get('pcap_file')) or (
          bool(pd.get('log_file'))
          and not _is_logcat_filename(str(pd.get('log_file')))
          and _is_logcat_filename(lf_str)
      )
      if peer_is_host and math.isfinite(peer.timestamp) and math.isfinite(ev.timestamp):
        deltas_by_log.setdefault(lf_str, []).append(peer.timestamp - ev.timestamp)

  offsets = {
      lf: round(float(statistics.median(ds)), 3)
      for lf, ds in sorted(deltas_by_log.items())
      if ds
  }
  unaligned = sorted(
      lf for lf in all_log_files if _is_logcat_filename(lf) and lf not in offsets
  )
  return offsets, unaligned


def _adjusted_timestamp(ev: fv.FlowEvent, clock_offsets: Dict[str, float]) -> float:
  lf = (ev.details or {}).get('log_file')
  return _finite_float(ev.timestamp) + (clock_offsets.get(str(lf), 0.0) if lf else 0.0)


def _is_probe_error(ev: fv.FlowEvent) -> bool:
  d = ev.details or {}
  if d.get('error_severity') == 'fatal' or ev.sublayer == 'CRASH':
    return False
  haystack = ' '.join(str(x or '') for x in (ev.title, ev.summary, d.get('decoded_summary')))
  pid = d.get('matter_protocol_id')
  is_im = (fv._is_int(pid) and pid == 1) or pid in ('1', '0x1', '0x0001')
  is_report = any(k in haystack for k in ('ReportData', 'ReadResponse', 'AttributeReport')) or (is_im and d.get('matter_opcode') in (0x05, '0x05'))
  if not is_report:
    return False
  ms, ec = d.get('matter_status'), d.get('error_code')
  if ms or ec:
    return bool(
        (ms and _PROBE_MATTER_STATUS_RE.search(str(ms)))
        or (ec and _PROBE_ERROR_CODE_RE.search(str(ec)))
    )
  return bool(_PROBE_NAME_RE.search(haystack))


def _matches_phase_spec(
    ev: fv.FlowEvent, spec: Dict[str, Any], ctx: Dict[str, Any]
) -> bool:
  stages, layers, sublayers = spec.get('stages'), spec.get('layers'), spec.get('sublayers')
  match_fn = spec.get('match')
  if not (stages or layers or sublayers or callable(match_fn)):
    return False
  if (stages and ev.stage not in stages) or (layers and ev.layer not in layers):
    return False
  if sublayers and ev.sublayer not in sublayers:
    return False
  if callable(match_fn):
    try:
      return bool(match_fn(ev, ctx))
    except Exception:  # pylint: disable=broad-exception-caught
      return False
  return True


def _build_generic_phases(ordered_events: Sequence[fv.FlowEvent]) -> List[Dict[str, Any]]:
  """Builds chronological stage-based phases when no plugin defines FLOW_PHASES."""
  seen: List[str] = []
  seen_set = set()
  for ev in ordered_events:
    stage = ev.stage or 'GENERAL'
    if stage != 'CRASH' and stage not in seen_set:
      seen_set.add(stage)
      seen.append(stage)
  return [
      {
          'id': re.sub(r'[^a-z0-9]+', '_', st.lower()).strip('_') or 'stage',
          'label': st.replace('_', ' ').title(),
          'optional': False,
          'stages': (st,),
      }
      for st in seen
  ]


def _evaluate_phases(
    ordered_events: Sequence[fv.FlowEvent],
    adjusted_ts: Dict[str, float],
    clock_offsets: Dict[str, float],
    event_by_id: Dict[str, fv.FlowEvent],
    phase_specs: Optional[Sequence[Dict[str, Any]]],
) -> Tuple[List[Dict[str, Any]], Dict[str, List[fv.FlowEvent]], Dict[str, str]]:
  """Assigns events to phases and computes per-phase timing and pointers."""
  specs = list(phase_specs) if phase_specs else _build_generic_phases(ordered_events)
  spec_by_id = {str(s['id']): s for s in specs if 'id' in s}
  phase_events: Dict[str, List[fv.FlowEvent]] = {pid: [] for pid in spec_by_id}
  phase_first_ts: Dict[str, float] = {}
  event_phase: Dict[str, str] = {}
  ctx = {
      'events': ordered_events,
      'phase_events': phase_events,
      'adjusted_ts': adjusted_ts,
      'clock_offsets_sec': clock_offsets,
  }

  for ev in ordered_events:
    if ev.sublayer == 'CRASH' or ev.stage == 'CRASH':
      continue
    ev_ts = adjusted_ts.get(ev.event_id, _finite_float(ev.timestamp))
    for spec in specs:
      pid = str(spec['id'])
      after_id = spec.get('after_phase')
      if after_id and after_id in spec_by_id:
        if after_id in phase_first_ts:
          if ev_ts < phase_first_ts[after_id] - 0.001:
            continue
        elif not spec_by_id[after_id].get('optional', False):
          continue
      if _matches_phase_spec(ev, spec, ctx):
        phase_events[pid].append(ev)
        phase_first_ts.setdefault(pid, ev_ts)
        event_phase.setdefault(ev.event_id, pid)

  last_reached = max(
      (i for i, s in enumerate(specs) if phase_events[str(s['id'])]), default=-1
  )
  phase_records: List[Dict[str, Any]] = []
  for idx, spec in enumerate(specs):
    pid = str(spec['id'])
    evs = phase_events[pid]
    optional = bool(spec.get('optional', False))
    label = str(spec.get('label') or pid)
    if not evs:
      phase_records.append({
          'type': 'phase', 'id': pid, 'label': label, 'optional': optional,
          'status': 'n/a' if (optional and idx < last_reached) else 'not reached',
          'event_count': 0, 'first_ts': None, 'last_ts': None,
          'duration_s': None, 'first_pointer': None, 'last_pointer': None,
      })
      continue
    t0 = adjusted_ts.get(evs[0].event_id, _finite_float(evs[0].timestamp))
    t1 = adjusted_ts.get(evs[-1].event_id, _finite_float(evs[-1].timestamp))
    complete_fn = spec.get('is_complete')
    complete_flag = True
    if callable(complete_fn):
      try:
        complete_flag = bool(complete_fn(evs))
      except Exception:  # pylint: disable=broad-exception-caught
        complete_flag = True
    phase_records.append({
        'type': 'phase', 'id': pid, 'label': label, 'optional': optional,
        'status': 'ok', '_is_complete': complete_flag, 'event_count': len(evs),
        'first_ts': round(t0, 3), 'last_ts': round(t1, 3),
        'duration_s': round(max(0.0, t1 - t0), 3),
        'first_pointer': format_event_pointer(evs[0], event_by_id),
        'last_pointer': format_event_pointer(evs[-1], event_by_id),
    })
  return phase_records, phase_events, event_phase


def _read_test_log_error(test_log_path: Optional[str]) -> Optional[Dict[str, Any]]:
  """Inspects the tail of `--test-log` safely for runner errors/timeouts."""
  if not test_log_path or not fv._is_safe_regular_file(test_log_path):
    return None
  try:
    total_size = os.lstat(test_log_path).st_size
  except OSError:
    return None
  fname = os.path.basename(test_log_path)
  start_offset = max(
      0, min(total_size, fv._MAX_LOG_FILE_BYTES) - _TEST_LOG_TAIL_BYTES
  )
  tail_lines: deque = deque(maxlen=400)
  try:
    for line_no, raw_line, bytes_read in _iter_bounded_lines(test_log_path):
      if bytes_read >= start_offset:
        tail_lines.append((line_no, _clean_line(raw_line, max_chars=220)))
  except OSError:
    return None

  matches = [
      (ln, txt)
      for ln, txt in tail_lines
      if txt
      and not any(h in txt for h in _FLOW_VIZ_OWN_LINE_HINTS)
      and not (
          _TEST_LOG_INFO_DEBUG_RE.search(txt)
          and 'Traceback (most recent call last)' not in txt
          and 'AssertionError' not in txt
      )
      and _TEST_LOG_ERROR_RE.search(txt)
  ]
  if not matches:
    return None
  prio = ('ERROR', 'CRITICAL', 'AssertionError', 'TimeoutError')
  chosen = next(
      (m for m in matches if any(k in m[1] for k in prio) or 'timed out' in m[1].lower()),
      matches[0],
  )
  return {
      'file': fname, 'line_number': chosen[0], 'pointer': f'{fname}:{chosen[0]}',
      'summary': chosen[1],
      'is_timeout': any(k in chosen[1].lower() for k in ('timeout', 'timed out')),
      'lines': [f'{ln}: {txt}' for ln, txt in matches[:5]],
  }


def _attribute_failure_phase(
    ev: fv.FlowEvent,
    phase_records: Sequence[Dict[str, Any]],
    ordered_events: Sequence[fv.FlowEvent],
    event_phase: Dict[str, str],
    adjusted_ts: Dict[str, float],
    unaligned_logs: Sequence[str],
) -> Tuple[Optional[str], bool]:
  """Attributes a failure event to a phase, handling unaligned guest clocks."""
  d = ev.details or {}
  lf = str(d.get('log_file') or '')
  clock_aligned = not (lf and lf in unaligned_logs)
  if ev.event_id in event_phase:
    return event_phase[ev.event_id], clock_aligned

  ev_ts = adjusted_ts.get(ev.event_id, _finite_float(ev.timestamp))
  reached = [p for p in phase_records if p['event_count'] > 0]
  if not reached:
    return None, clock_aligned

  if not clock_aligned:
    candidates = [
        p for p in reached
        if p['first_ts'] is not None
        and p['first_ts'] <= ev_ts + _UNALIGNED_CLOCK_TOLERANCE_SEC
    ]
    if candidates:
      return candidates[-1]['id'], False
    line_no = d.get('line_number')
    if lf and fv._is_int(line_no):
      same_file = [
          event_phase[o.event_id]
          for o in ordered_events
          if (o.details or {}).get('log_file') == lf
          and fv._is_int((o.details or {}).get('line_number'))
          and o.details['line_number'] <= line_no
          and o.event_id in event_phase
      ]
      if same_file:
        return same_file[-1], False
    return reached[-1]['id'], False

  prior = [p for p in reached if p['first_ts'] is not None and p['first_ts'] <= ev_ts + 0.05]
  return (prior[-1]['id'] if prior else reached[0]['id']), True


def _rank_failures(
    ordered_events: Sequence[fv.FlowEvent],
    phase_records: List[Dict[str, Any]],
    event_phase: Dict[str, str],
    adjusted_ts: Dict[str, float],
    event_by_id: Dict[str, fv.FlowEvent],
    unaligned_logs: Sequence[str],
    test_exit_code: Optional[int],
    test_log_path: Optional[str],
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]], Optional[Dict[str, Any]]]:
  """Ranks first failure, non-fatal statuses, and test runner errors."""
  failed_exit = test_exit_code is not None and test_exit_code != 0
  test_runner_error = _read_test_log_error(test_log_path) if failed_exit else None

  fatal_events: List[fv.FlowEvent] = []
  protocol_errors: List[fv.FlowEvent] = []
  probe_errors: List[fv.FlowEvent] = []
  terminal_probe_errors: List[fv.FlowEvent] = []

  reached_ids = [p['id'] for p in phase_records if p['event_count'] > 0]
  phase_idx = {p['id']: i for i, p in enumerate(phase_records)}
  max_reached_idx = max((phase_idx[pid] for pid in reached_ids), default=-1)

  for ev in ordered_events:
    d = ev.details or {}
    is_fatal = d.get('error_severity') == 'fatal' or ev.sublayer == 'CRASH'
    if not (d.get('is_error') or is_fatal):
      continue
    if is_fatal:
      fatal_events.append(ev)
    elif _is_probe_error(ev):
      ev_pid, _ = _attribute_failure_phase(
          ev, phase_records, ordered_events, event_phase, adjusted_ts, unaligned_logs
      )
      ev_pidx = phase_idx.get(ev_pid or '', -1)
      if test_exit_code == 0 or (ev_pidx >= 0 and max_reached_idx > ev_pidx):
        probe_errors.append(ev)
      else:
        terminal_probe_errors.append(ev)
    else:
      protocol_errors.append(ev)

  def _err_code(ev: fv.FlowEvent, fallback: str) -> str:
    d = ev.details or {}
    return str(d.get('error_code') or d.get('matter_status') or fallback)

  non_fatal_statuses: List[Dict[str, Any]] = []
  if test_exit_code == 0:
    for ev in fatal_events + protocol_errors + probe_errors + terminal_probe_errors:
      pid, aligned = _attribute_failure_phase(
          ev, phase_records, ordered_events, event_phase, adjusted_ts, unaligned_logs
      )
      non_fatal_statuses.append({
          'severity': 'observed', 'phase': pid,
          'error_code': _err_code(ev, ev.sublayer),
          'title': ev.title, 'pointer': format_event_pointer(ev, event_by_id),
          'clock_aligned': aligned,
      })
    for p in phase_records:
      p.pop('_is_complete', None)
    return None, non_fatal_statuses, None

  first_failure: Optional[Dict[str, Any]] = None
  top_ev = (fatal_events or protocol_errors or ([] if test_runner_error is not None else terminal_probe_errors) or [None])[0]
  if top_ev is not None:
    top = top_ev
    sev = 'fatal' if fatal_events else 'error'
    pid, aligned = _attribute_failure_phase(
        top, phase_records, ordered_events, event_phase, adjusted_ts, unaligned_logs
    )
    d = top.details or {}
    first_failure = {
        'type': 'failure', 'severity': sev, 'phase': pid,
        'timestamp': round(adjusted_ts.get(top.event_id, _finite_float(top.timestamp)), 3),
        'raw_timestamp': round(_finite_float(top.timestamp), 3),
        'clock_aligned': aligned, 'error_code': _err_code(top, top.sublayer),
        'title': top.title, 'summary': top.summary[:240],
        'pointer': format_event_pointer(top, event_by_id), 'event_id': top.event_id,
    }
    for key in ('log_file', 'pid', 'process', 'fault_addr', 'crash_cause', 'tombstone_line'):
      if d.get(key) not in (None, ''):
        first_failure[key] = d[key]
    if fv._is_int(d.get('line_number')):
      first_failure['line_number'] = d['line_number']
    if d.get('backtrace'):
      first_failure['backtrace'] = list(d['backtrace'])[:8]
    probe_errors.extend(
        terminal_probe_errors[1:] if (not fatal_events and not protocol_errors) else terminal_probe_errors
    )
  elif test_runner_error is not None:
    first_failure = {
        'type': 'failure', 'severity': 'test_runner',
        'phase': reached_ids[-1] if reached_ids else None,
        'timestamp': None, 'raw_timestamp': None, 'clock_aligned': True,
        'error_code': 'TIMEOUT' if test_runner_error['is_timeout'] else 'TEST_RUNNER_ERROR',
        'title': 'Test runner failure', 'summary': test_runner_error['summary'][:240],
        'pointer': test_runner_error['pointer'],
        'log_file': test_runner_error['file'],
        'line_number': test_runner_error['line_number'],
    }
    probe_errors.extend(terminal_probe_errors)

  for ev in probe_errors:
    pid, _ = _attribute_failure_phase(
        ev, phase_records, ordered_events, event_phase, adjusted_ts, unaligned_logs
    )
    non_fatal_statuses.append({
        'severity': 'non_fatal', 'phase': pid,
        'error_code': _err_code(ev, 'PROBE_STATUS'),
        'title': ev.title, 'pointer': format_event_pointer(ev, event_by_id),
    })

  failed_pid = first_failure.get('phase') if first_failure else None
  last_reached_id = reached_ids[-1] if reached_ids else None
  for p in phase_records:
    complete_flag = p.pop('_is_complete', True)
    if p['event_count'] == 0:
      continue
    if failed_pid and p['id'] == failed_pid:
      is_to = (
          first_failure.get('severity') == 'test_runner'
          and first_failure.get('error_code') == 'TIMEOUT'
      )
      p['status'] = 'stalled' if is_to else 'failed'
    elif failed_exit and (
        not complete_flag or (p['id'] == last_reached_id and not failed_pid)
    ):
      p['status'] = 'stalled'

  return first_failure, non_fatal_statuses, test_runner_error


def _select_milestones(
    ordered_events: Sequence[fv.FlowEvent],
    phase_events: Dict[str, List[fv.FlowEvent]],
    first_failure: Optional[Dict[str, Any]],
    adjusted_ts: Dict[str, float],
    event_by_id: Dict[str, fv.FlowEvent],
    max_milestones: int = _MAX_MILESTONES,
) -> List[Dict[str, Any]]:
  """Selects ~20-30 high-signal timeline milestones by event index."""
  if not ordered_events:
    return []

  obj_to_idx = {id(ev): i for i, ev in enumerate(ordered_events)}
  selected: set = set()
  must_keep: set = set()

  for evs in phase_events.values():
    if evs:
      for bound_ev in (evs[0], evs[-1]):
        idx = obj_to_idx.get(id(bound_ev))
        if idx is not None:
          selected.add(idx)
          must_keep.add(idx)

  fail_ev_id = first_failure.get('event_id') if first_failure else None
  for idx, ev in enumerate(ordered_events):
    d = ev.details or {}
    is_fatal = d.get('error_severity') == 'fatal' or ev.sublayer == 'CRASH'
    is_disc = ev.title.startswith(_HCI_DISCONNECT_TITLES)
    if is_fatal or is_disc or (d.get('is_error') and not _is_probe_error(ev)):
      selected.add(idx)
      if is_fatal or is_disc:
        must_keep.add(idx)
    if fail_ev_id and ev.event_id == fail_ev_id:
      must_keep.add(idx)
      selected.add(idx)

      def _wkey(e):
        return (e.layer, e.title, round(adjusted_ts.get(e.event_id, _finite_float(e.timestamp)), 2))
      win_seen = {_wkey(ordered_events[i]) for i in selected}
      for w_idx in range(max(0, idx - 3), min(len(ordered_events), idx + 4)):
        if w_idx in selected:
          continue
        w_key = _wkey(ordered_events[w_idx])
        if w_key not in win_seen:
          win_seen.add(w_key)
          selected.add(w_idx)

  seen_sigs = {
      (ordered_events[i].layer, ordered_events[i].sublayer, ordered_events[i].title)
      for i in selected
  }
  if len(selected) < max_milestones:
    primary: List[int] = []
    secondary: List[int] = []
    for idx, ev in enumerate(ordered_events):
      if idx in selected:
        continue
      d = ev.details or {}
      sig = (ev.layer, ev.sublayer, ev.title)
      if sig in seen_sigs:
        continue
      if (
          d.get('decoded_summary') or d.get('matter_command')
          or d.get('commissioning_step') or ev.layer == 'MATTER'
          or ev.sublayer in ('SecureChannel', 'BTP', 'IM', 'ATT', 'GATT')
      ):
        primary.append(idx)
        seen_sigs.add(sig)
      elif ev.sublayer == 'mDNS':
        secondary.append(idx)
        seen_sigs.add(sig)
    for idx in primary + secondary:
      selected.add(idx)
      if len(selected) >= max_milestones:
        break

  if len(selected) < min(max_milestones, len(ordered_events)):
    sel_keys = {
        (
            ordered_events[i].layer, ordered_events[i].title,
            round(adjusted_ts.get(ordered_events[i].event_id, _finite_float(ordered_events[i].timestamp)), 2),
        )
        for i in selected
    }
    step = max(1, len(ordered_events) // max_milestones)
    for idx in range(0, len(ordered_events), step):
      if idx in selected:
        continue
      ev = ordered_events[idx]
      key = (ev.layer, ev.title, round(adjusted_ts.get(ev.event_id, _finite_float(ev.timestamp)), 2))
      if key in sel_keys:
        continue
      sel_keys.add(key)
      selected.add(idx)
      if len(selected) >= max_milestones:
        break

  picked = sorted(selected)
  if len(picked) > max_milestones:
    def _ms_tier(i: int) -> int:
      ev, d = ordered_events[i], ordered_events[i].details or {}
      if (fail_ev_id and ev.event_id == fail_ev_id) or d.get('error_severity') == 'fatal' or ev.sublayer == 'CRASH':
        return 0
      return 1 if d.get('is_error') else (2 if i in must_keep else 3)
    picked = sorted(sorted(picked, key=_ms_tier)[:max_milestones])

  out: List[Dict[str, Any]] = []
  for idx in picked:
    ev = ordered_events[idx]
    d = ev.details or {}
    adj_ts = round(adjusted_ts.get(ev.event_id, _finite_float(ev.timestamp)), 3)
    raw_ts = round(_finite_float(ev.timestamp), 3)
    rec: Dict[str, Any] = {
        'type': 'event', 'event_id': ev.event_id, 'timestamp': adj_ts,
        'layer': ev.layer, 'sublayer': ev.sublayer, 'stage': ev.stage,
        'src': ev.src, 'dst': ev.dst, 'title': ev.title[:120],
        'pointer': format_event_pointer(ev, event_by_id),
    }
    if raw_ts != adj_ts:
      rec['raw_timestamp'] = raw_ts
    if d.get('decoded_summary'):
      rec['decoded_summary'] = str(d['decoded_summary'])[:140]
    for key in ('is_error', 'error_severity', 'error_code'):
      if d.get(key):
        rec[key] = True if key == 'is_error' else d[key]
    out.append(rec)
  return out


def _select_primary_log_files(
    pcap_dir: Optional[str], first_failure: Optional[Dict[str, Any]]
) -> List[Tuple[str, str, str]]:
  """Selects up to 2 primary side logs (role, fname, path) from `pcap_dir`."""
  if not pcap_dir or not os.path.isdir(pcap_dir):
    return []
  all_names = sorted(f for f in os.listdir(pcap_dir) if f.endswith('.log'))
  name_set = set(all_names)
  skip_suffixes = ('-thread-diag.log', '-emulator.log', '-emulator-state.log')
  candidates: List[Tuple[str, str, str, int]] = []
  for fname in all_names:
    if fname.endswith(skip_suffixes):
      continue
    if fname.endswith('-logcat-full.log') and (
        fname[: -len('-logcat-full.log')] + '-logcat.log'
    ) in name_set:
      continue
    full_path = os.path.join(pcap_dir, fname)
    if not fv._is_safe_regular_file(full_path, base_dir=pcap_dir):
      continue
    try:
      size = os.lstat(full_path).st_size
    except OSError:
      continue
    if size <= 0:
      continue
    lower = fname.lower()
    role = (
        'border_router' if ('threadborderrouter' in lower or 'otbr' in lower)
        else ('controller' if fv._is_controller_name(fname) else 'device')
    )
    candidates.append((role, fname, full_path, size))

  if not candidates:
    return []

  fail_file = (first_failure or {}).get('log_file')
  controllers = [c for c in candidates if c[0] == 'controller']
  devices = [c for c in candidates if c[0] == 'device']
  tbrs = [c for c in candidates if c[0] == 'border_router']

  def _pick_best(group: List[Tuple[str, str, str, int]]) -> Optional[Tuple[str, str, str]]:
    if not group:
      return None
    for item in group:
      if fail_file and item[1] == fail_file:
        return item[:3]
    return max(group, key=lambda item: item[3])[:3]

  selected: List[Tuple[str, str, str]] = []
  seen_files = set()
  for group in (controllers, devices):
    picked = _pick_best(group)
    if picked:
      selected.append(picked)
      seen_files.add(picked[1])

  if len(selected) < 2:
    remaining = sorted(
        (c for c in controllers + devices if c[1] not in seen_files),
        key=lambda c: c[3], reverse=True,
    )
    for item in remaining:
      if len(selected) >= 2:
        break
      label = f'{item[0]}_2' if any(s[0] == item[0] for s in selected) else item[0]
      selected.append((label, item[1], item[2]))
      seen_files.add(item[1])

  tbr = _pick_best(tbrs)
  if tbr and tbr[1] not in seen_files and (
      (fail_file and tbr[1] == fail_file) or len(selected) < 2
  ):
    selected.append(tbr)
  return selected


def _find_anchor_line_for_file(
    fname: str,
    full_path: str,
    first_failure: Optional[Dict[str, Any]],
    ordered_events: Sequence[fv.FlowEvent],
    adjusted_ts: Dict[str, float],
    clock_offsets: Dict[str, float],
    target_ts: Optional[float],
) -> Tuple[int, str]:
  """Determines 1-based anchor line and reason for a side log excerpt."""
  if (
      first_failure
      and first_failure.get('log_file') == fname
      and fv._is_int(first_failure.get('line_number'))
  ):
    return int(first_failure['line_number']), 'failure_line'

  file_events = [
      ev for ev in ordered_events
      if (ev.details or {}).get('log_file') == fname
      and fv._is_int((ev.details or {}).get('line_number'))
  ]
  nearest_event_line: Optional[int] = None
  nearest_event_diff = float('inf')
  if file_events:
    if target_ts is None:
      return int(file_events[-1].details['line_number']), 'last_event'
    nearest = min(
        file_events,
        key=lambda e: abs(adjusted_ts.get(e.event_id, _finite_float(e.timestamp)) - target_ts),
    )
    nearest_event_line = int(nearest.details['line_number'])
    nearest_event_diff = abs(
        adjusted_ts.get(nearest.event_id, _finite_float(nearest.timestamp)) - target_ts
    )
    if nearest_event_diff <= 2.0:
      return nearest_event_line, 'nearest_event'

  m_epoch = fv._FILENAME_EPOCH_RE.search(fname)
  try:
    fallback_ts = float(m_epoch.group(1)) if m_epoch else float(os.path.getmtime(full_path))
  except OSError:
    fallback_ts = time.time()
  offset = clock_offsets.get(fname, 0.0)
  best_line, best_diff, total_lines = 1, float('inf'), 0
  try:
    for line_no, raw, _ in _iter_bounded_lines(full_path):
      total_lines = line_no
      if target_ts is None:
        continue
      chip_line = fv._match_chip_line(_clean_line(raw, 240), fallback_ts)
      if chip_line:
        diff = abs((chip_line.timestamp + offset) - target_ts)
        if diff < best_diff:
          best_diff, best_line = diff, line_no
  except OSError:
    return (nearest_event_line, 'nearest_event') if nearest_event_line is not None else (1, 'tail')
  if target_ts is not None and math.isfinite(best_diff) and best_diff < nearest_event_diff:
    return best_line, 'nearest_timestamp'
  if nearest_event_line is not None:
    return nearest_event_line, 'nearest_event'
  return max(1, total_lines - _DEFAULT_EXCERPT_RADIUS), 'tail'


def _extract_log_excerpt(
    role: str,
    fname: str,
    full_path: str,
    anchor_line: int,
    anchor_reason: str,
    radius: int = _DEFAULT_EXCERPT_RADIUS,
    max_line_chars: int = _MAX_EXCERPT_LINE_CHARS,
    extra_lines: Optional[Sequence[int]] = None,
) -> Optional[Dict[str, Any]]:
  """Extracts ~20 lines (+-radius) with exact 1-based LF line numbers."""
  start_line = max(1, anchor_line - radius)
  end_line = anchor_line + radius
  extra_set = {ln for ln in (extra_lines or ()) if ln > end_line}
  max_needed = max([end_line] + list(extra_set))

  lines: List[Dict[str, Any]] = []
  try:
    for line_no, raw, _ in _iter_bounded_lines(full_path):
      if line_no > max_needed:
        break
      if start_line <= line_no <= end_line or line_no in extra_set:
        lines.append({'line': line_no, 'text': _clean_line(raw, max_line_chars)})
  except OSError:
    return None
  if not lines:
    return None
  return {
      'type': 'log_excerpt', 'role': role, 'file': fname,
      'anchor_line': anchor_line, 'anchor_reason': anchor_reason,
      'start_line': lines[0]['line'], 'end_line': lines[-1]['line'],
      'lines': lines,
  }


def build_flow_summary_data(
    events: Sequence[fv.FlowEvent],
    pcap_dir: Optional[str] = None,
    phases: Optional[Sequence[Dict[str, Any]]] = None,
    test_exit_code: Optional[int] = None,
    test_log_path: Optional[str] = None,
) -> Dict[str, Any]:
  """Builds structured flow summary data without mutating input FlowEvents."""
  event_by_id = {ev.event_id: ev for ev in events}
  clock_offsets, unaligned_logs = _estimate_clock_offsets(events, event_by_id)
  adjusted_ts = {ev.event_id: _adjusted_timestamp(ev, clock_offsets) for ev in events}
  ordered_events = sorted(
      events,
      key=lambda ev: (adjusted_ts.get(ev.event_id, _finite_float(ev.timestamp)), ev.event_id),
  )
  base_ts = adjusted_ts[ordered_events[0].event_id] if ordered_events else None
  end_ts = adjusted_ts[ordered_events[-1].event_id] if ordered_events else None

  phase_records, phase_events, event_phase = _evaluate_phases(
      ordered_events, adjusted_ts, clock_offsets, event_by_id, phases
  )
  first_failure, non_fatal_statuses, test_runner_error = _rank_failures(
      ordered_events, phase_records, event_phase, adjusted_ts,
      event_by_id, unaligned_logs, test_exit_code, test_log_path,
  )
  milestones = _select_milestones(
      ordered_events, phase_events, first_failure, adjusted_ts, event_by_id
  )

  # Extract ~20-line per-side log excerpts only on failing runs.
  excerpts: List[Dict[str, Any]] = []
  failed_run = bool(first_failure or (test_exit_code is not None and test_exit_code != 0))
  if failed_run:
    target_ts = (
        float(first_failure['timestamp'])
        if (first_failure and first_failure.get('timestamp') is not None)
        else (end_ts if ordered_events else None)
    )
    for role, fname, full_path in _select_primary_log_files(pcap_dir, first_failure):
      anchor_line, reason = _find_anchor_line_for_file(
          fname, full_path, first_failure, ordered_events,
          adjusted_ts, clock_offsets, target_ts,
      )
      extra: List[int] = []
      if (
          first_failure
          and first_failure.get('log_file') == fname
          and fv._is_int(first_failure.get('tombstone_line'))
          and not first_failure.get('backtrace')
      ):
        tb_ln = int(first_failure['tombstone_line'])
        extra = list(range(tb_ln, tb_ln + 12))
      ex = _extract_log_excerpt(role, fname, full_path, anchor_line, reason, extra_lines=extra)
      if ex:
        excerpts.append(ex)

  meta: Dict[str, Any] = {
      'type': 'meta',
      'pcap_dir': os.path.basename(os.path.abspath(pcap_dir)) if pcap_dir else '',
      'total_events': len(ordered_events), 'milestone_count': len(milestones),
      'test_exit_code': test_exit_code,
      'status': 'passed' if test_exit_code == 0 else ('failed' if failed_run else 'ok'),
      'start_ts': round(base_ts, 3) if base_ts is not None else None,
      'end_ts': round(end_ts, 3) if end_ts is not None else None,
      'duration_s': (
          round(max(0.0, end_ts - base_ts), 3)
          if (base_ts is not None and end_ts is not None) else 0.0
      ),
      'clock_offsets_sec': clock_offsets, 'unaligned_log_files': unaligned_logs,
      'truncated': False,
  }
  if non_fatal_statuses:
    meta['non_fatal_status_count'] = len(non_fatal_statuses)
  if test_runner_error:
    meta['test_runner_error'] = test_runner_error['pointer']

  return {
      'meta': meta, 'phases': phase_records, 'first_failure': first_failure,
      'non_fatal_statuses': non_fatal_statuses,
      'test_runner_error': test_runner_error,
      'milestones': milestones, 'log_excerpts': excerpts,
  }


def _render_markdown_body(data: Dict[str, Any], truncated: bool = False) -> str:
  meta = data['meta']
  base_ts = meta.get('start_ts')
  lines: List[str] = ['# Cirque Flow Summary', '']
  bits = [
      f"status={meta.get('status', 'ok')}",
      f"events={meta.get('total_events', 0)}",
      f"duration={meta.get('duration_s', 0.0):.3f}s",
  ]
  if meta.get('test_exit_code') is not None:
    bits.append(f"exit_code={meta['test_exit_code']}")
  if truncated:
    bits.append('truncated=true')
  lines.append('- **Run**: ' + ', '.join(bits))
  has_offset = any(
      v != 0.0 for v in (meta.get('clock_offsets_sec') or {}).values()
  )
  if base_ts is not None:
    win_label = 'Window (UTC adj)' if has_offset else 'Window (UTC)'
    lines.append(
        f"- **{win_label}**: {_format_utc(base_ts)} ->"
        f" {_format_utc(meta['end_ts'])}"
    )
  if meta.get('clock_offsets_sec'):
    offs = ', '.join(
        f'{_md_inline(k)}: {v:+.3f}s'
        for k, v in sorted(meta['clock_offsets_sec'].items())
    )
    lines.append(f'- **Clock offsets (host - log)**: {offs}')
  if meta.get('unaligned_log_files'):
    unaligned = ', '.join(_md_inline(u) for u in meta['unaligned_log_files'])
    lines.append(f'- **Unaligned logcat**: {unaligned}')

  ff = data.get('first_failure')
  lines.extend(['', '## First Failure'])
  if ff is None:
    lines.append('None (test passed or no error detected).')
  else:
    note = '' if ff.get('clock_aligned', True) else ' (clock_aligned=false)'
    lines.append(
        f"- **Severity**: `{_md_inline(ff.get('severity'))}`"
        f" | **Code**: `{_md_inline(ff.get('error_code'))}`"
        f" | **Phase**: `{_md_inline(ff.get('phase') or 'n/a')}`{note}"
    )
    ff_adj_ts = ff.get('timestamp')
    ff_raw_ts = ff.get('raw_timestamp', ff_adj_ts)
    if ff_raw_ts is not None:
      if ff_adj_ts is not None and ff_raw_ts != ff_adj_ts:
        lines.append(
            f"- **Time**: {_format_utc(ff_raw_ts)} (raw) /"
            f" {_format_utc(ff_adj_ts)} (adj, {_format_rel(ff_adj_ts, base_ts)})"
        )
      else:
        lines.append(f"- **Time**: {_format_utc(ff_raw_ts)} ({_format_rel(ff_adj_ts, base_ts)})")
    lines.append(f"- **Pointer**: `{_md_inline(ff.get('pointer'))}`")
    lines.append(f"- **Summary**: {_md_inline(ff.get('summary', ''))}")
    if ff.get('crash_cause'):
      lines.append(f"- **Cause**: {_md_inline(ff['crash_cause'])}")
    if ff.get('backtrace'):
      lines.append('- **Backtrace**:')
      lines.extend(f'  - `{_md_inline(frame)}`' for frame in ff['backtrace'][:8])

  tre = data.get('test_runner_error')
  if tre and (not ff or ff.get('severity') != 'test_runner'):
    lines.extend([
        '', '## Test Runner Error',
        f"- **Pointer**: `{_md_inline(tre['pointer'])}`",
        f"- **Summary**: {_md_inline(tre['summary'])}",
    ])

  phase_utc_hdr = 'Start -> End (UTC adj)' if has_offset else 'Start -> End (UTC)'
  lines.extend([
      '', '## Phases',
      f'| Phase | Status | {phase_utc_hdr} | Duration | Events | First -> Last |',
      '| --- | --- | --- | ---: | ---: | --- |',
  ])
  for p in data.get('phases') or ():
    dur = f"{p['duration_s']:.3f}s" if p.get('duration_s') is not None else '-'
    win = f"{_format_utc(p.get('first_ts'))} -> {_format_utc(p.get('last_ts'))}" if p.get('event_count') else '-'
    fp, lp = p.get('first_pointer'), p.get('last_pointer')
    ptrs = f'`{_md_cell(fp)}` -> `{_md_cell(lp)}`' if (fp and lp and lp != fp) else (f'`{_md_cell(fp)}`' if fp else '-')
    lines.append(f"| {_md_cell(p['label'])} | {p['status']} | {win} | {dur} | {p['event_count']} | {ptrs} |")

  nfs = data.get('non_fatal_statuses') or ()
  if nfs:
    lines.extend(['', '## Non-Fatal / Observed Statuses'])
    for item in nfs[:8]:
      lines.append(
          f"- `{_md_inline(item.get('error_code'))}` ({_md_inline(item.get('phase') or 'n/a')}):"
          f" {_md_inline(item.get('title'))} (`{_md_inline(item.get('pointer'))}`)"
      )

  milestones = data.get('milestones') or ()
  if milestones:
    lines.extend([
        '', '## Key Milestones',
        '| Raw UTC (+s adj) | Layer | Event | Pointer |',
        '| --- | --- | --- | --- |',
    ])
    for m in milestones:
      t_str = f"{_format_utc(m.get('raw_timestamp', m['timestamp']))} ({_format_rel(m['timestamp'], base_ts)})"
      ev_txt = f"{m['title']} — {m['decoded_summary']}" if m.get('decoded_summary') else m['title']
      lines.append(
          f"| {t_str} | {_md_cell(m['layer'])}/{_md_cell(m['sublayer'])} |"
          f" {_md_cell(ev_txt)} | `{_md_cell(m['pointer'])}` |"
      )

  excerpts = data.get('log_excerpts') or ()
  if excerpts:
    lines.extend(['', '## Anchored Log Excerpts'])
    for ex in excerpts:
      lines.extend([
          '',
          (
              f"### {_md_inline(ex['role'])}: `{_md_inline(ex['file'])}`"
              f" (anchor={ex['anchor_line']},"
              f" {_md_inline(ex['anchor_reason'])})"
          ),
          '```text',
          *(
              f"{e['line']}: {_md_inline(e['text'])}"
              for e in ex.get('lines') or ()
          ),
          '```',
      ])
  return '\n'.join(lines) + '\n'


def _trim_summary_for_budget(
    data: Dict[str, Any], render_fn, max_bytes: int
) -> Tuple[str, bool]:
  """Deterministically trims summary sections until UTF-8 bytes <= max_bytes."""
  rendered = render_fn(data, False)
  if len(rendered.encode('utf-8')) <= max_bytes:
    return rendered, False

  working = {
      'meta': {**data['meta'], 'truncated': True},
      'phases': list(data['phases']),
      'first_failure': dict(data['first_failure']) if data.get('first_failure') else None,
      'non_fatal_statuses': list(data.get('non_fatal_statuses') or ()),
      'test_runner_error': dict(data['test_runner_error']) if data.get('test_runner_error') else None,
      'milestones': list(data.get('milestones') or ()),
      'log_excerpts': [
          {**ex, 'lines': [dict(ln) for ln in ex.get('lines') or ()]}
          for ex in (data.get('log_excerpts') or ())
      ],
  }

  # Stage 1: Shrink excerpt line lengths, then reduce lines per side.
  def _fits() -> Optional[str]:
    out = render_fn(working, True)
    return out if len(out.encode('utf-8')) <= max_bytes else None

  for line_cap in (120, 80):
    for ex in working['log_excerpts']:
      for ln in ex['lines']:
        if len(ln['text']) > line_cap:
          ln['text'] = ln['text'][: line_cap - 3] + '...'
    hit = _fits()
    if hit is not None:
      return hit, True

  for keep_lines in (14, 10, 6, 3, 0):
    for ex in working['log_excerpts']:
      if keep_lines == 0:
        ex['lines'] = []
      elif len(ex['lines']) > keep_lines:
        anchor = ex.get('anchor_line', 0)
        by_dist = sorted(ex['lines'], key=lambda item: abs(item['line'] - anchor))
        ex['lines'] = sorted(by_dist[:keep_lines], key=lambda item: item['line'])
        ex['start_line'] = ex['lines'][0]['line']
        ex['end_line'] = ex['lines'][-1]['line']
    if keep_lines == 0:
      working['log_excerpts'] = []
    hit = _fits()
    if hit is not None:
      return hit, True

  # Stage 2: Trim non-fatal statuses and milestones (keep failure/fatal first,
  # selecting by index and restoring chronological order).
  working['non_fatal_statuses'] = working['non_fatal_statuses'][:3]
  hit = _fits()
  if hit is not None:
    return hit, True

  fail_ev_id = (working['first_failure'] or {}).get('event_id')
  for keep_m in (16, 10, 6, 3, 0):
    if len(working['milestones']) > keep_m:
      if keep_m == 0:
        working['milestones'] = []
      else:
        def _trim_tier(i: int) -> int:
          m = working['milestones'][i]
          if (fail_ev_id and m.get('event_id') == fail_ev_id) or m.get('error_severity') == 'fatal':
            return 0
          return 1 if m.get('is_error') else 2
        kept_idx = sorted(sorted(range(len(working['milestones'])), key=_trim_tier)[:keep_m])
        working['milestones'] = [working['milestones'][i] for i in kept_idx]
    working['meta']['milestone_count'] = len(working['milestones'])
    hit = _fits()
    if hit is not None:
      return hit, True

  # Stage 3: Trim backtrace / non-fatal statuses if still over tiny budget.
  working['non_fatal_statuses'] = []
  if working['first_failure'] and working['first_failure'].get('backtrace'):
    for bt_cap in (3, 0):
      working['first_failure']['backtrace'] = working['first_failure']['backtrace'][:bt_cap]
      hit = _fits()
      if hit is not None:
        return hit, True
  rendered = render_fn(working, True)
  if len(rendered.encode('utf-8')) <= max_bytes:
    return rendered, True

  # Stage 4: Drop trailing lines safely on LF boundaries (avoid splitlines()
  # splitting on Unicode line separators such as U+2028/U+2029).
  raw_lines = rendered[:-1].split('\n') if rendered.endswith('\n') else rendered.split('\n')
  out_lines: List[str] = []
  used_bytes = 0
  for line in raw_lines:
    encoded = (line + '\n').encode('utf-8')
    if used_bytes + len(encoded) > max_bytes:
      break
    out_lines.append(line)
    used_bytes += len(encoded)
  return ('\n'.join(out_lines) + ('\n' if out_lines else '')), True


def _compact_jsonl_record(rec: Dict[str, Any]) -> Dict[str, Any]:
  out = {k: v for k, v in rec.items() if k != 'event_id'}
  if out.get('raw_timestamp') == out.get('timestamp'):
    out.pop('raw_timestamp', None)
  return out


def _render_jsonl_body(data: Dict[str, Any], truncated: bool = False) -> str:
  milestones = data.get('milestones') or ()
  meta = dict(data['meta'])
  meta['truncated'] = bool(truncated or meta.get('truncated', False))
  meta['milestone_count'] = len(milestones)

  nfs = data.get('non_fatal_statuses') or ()
  if nfs:
    meta['non_fatal_statuses'] = [
        {k: item.get(k) for k in ('error_code', 'phase', 'title', 'pointer')}
        for item in nfs[:8]
    ]
  else:
    meta.pop('non_fatal_statuses', None)

  tre = data.get('test_runner_error')
  if tre:
    meta['test_runner_error'] = {
        'pointer': tre['pointer'],
        'summary': tre['summary'][:160],
    }

  records: List[Dict[str, Any]] = [meta]
  if data.get('first_failure') is not None:
    records.append(_compact_jsonl_record(data['first_failure']))
  records.extend(data.get('phases') or ())
  records.extend(_compact_jsonl_record(m) for m in milestones)
  records.extend(data.get('log_excerpts') or ())
  return (
      '\n'.join(
          json.dumps(rec, allow_nan=False, separators=(',', ':')) for rec in records
      )
      + '\n'
  )


def render_flow_summary_markdown(
    data: Dict[str, Any], max_bytes: int = DEFAULT_SUMMARY_MAX_BYTES
) -> Tuple[str, bool]:
  """Renders compact Markdown capped strictly to `max_bytes` UTF-8 bytes."""
  if max_bytes <= 0:
    raise ValueError('max_bytes must be positive')
  return _trim_summary_for_budget(data, _render_markdown_body, max_bytes)


def render_flow_summary_jsonl(
    data: Dict[str, Any], max_bytes: int = DEFAULT_SUMMARY_MAX_BYTES
) -> Tuple[str, bool]:
  """Renders compact JSONL capped strictly to `max_bytes` UTF-8 bytes."""
  if max_bytes <= 0:
    raise ValueError('max_bytes must be positive')
  text, truncated = _trim_summary_for_budget(data, _render_jsonl_body, max_bytes)
  if not text and max_bytes >= 2:
    fallback = json.dumps({'type': 'meta', 'truncated': True}, allow_nan=False, separators=(',', ':'))
    if len((fallback + '\n').encode('utf-8')) <= max_bytes:
      text = fallback + '\n'
  return text, truncated


def write_flow_summary(
    events: Sequence[fv.FlowEvent],
    pcap_dir: Optional[str] = None,
    md_path: Optional[str] = None,
    jsonl_path: Optional[str] = None,
    phases: Optional[Sequence[Dict[str, Any]]] = None,
    test_exit_code: Optional[int] = None,
    test_log_path: Optional[str] = None,
    max_bytes: int = DEFAULT_SUMMARY_MAX_BYTES,
) -> Dict[str, Any]:
  """Writes compact Markdown and/or JSONL flow summary files."""
  if max_bytes <= 0:
    raise ValueError('max_bytes must be positive')

  data = build_flow_summary_data(
      events, pcap_dir=pcap_dir, phases=phases,
      test_exit_code=test_exit_code, test_log_path=test_log_path,
  )
  result: Dict[str, Any] = {
      'data': data, 'md_bytes': 0, 'jsonl_bytes': 0,
      'md_truncated': False, 'jsonl_truncated': False,
  }
  for key, path, render_fn in (
      ('md', md_path, render_flow_summary_markdown),
      ('jsonl', jsonl_path, render_flow_summary_jsonl),
  ):
    if path:
      text, trunc = render_fn(data, max_bytes=max_bytes)
      os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
      with open(path, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
      result[f'{key}_bytes'] = len(text.encode('utf-8'))
      result[f'{key}_truncated'] = trunc
  return result
