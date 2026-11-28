from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, Iterable, List


def file_size_bytes(path: str | Path) -> int:
    path = Path(path)
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    total = 0
    for child in path.rglob('*'):
        if child.is_file():
            total += child.stat().st_size
    return total


def bytes_to_mebibytes(value: int | float) -> float:
    return float(value) / (1024.0 * 1024.0)


def failure_stage_from_report(report: Dict[str, Any]) -> str:
    if report.get('accepted'):
        return 'accepted'
    if not report.get('integrity', {}).get('ok', False):
        return 'integrity'
    if not report.get('trace_integrity', {}).get('ok', False):
        return 'trace_integrity'
    if not report.get('completeness', {}).get('ok', False):
        return 'completeness'
    if not report.get('compliance', {}).get('ok', False):
        return 'compliance'
    if not report.get('replay', {}).get('ok', False):
        return 'replay'
    return 'unknown'


def failure_reasons_from_report(report: Dict[str, Any]) -> List[str]:
    reasons: List[str] = []
    for section in ('integrity', 'trace_integrity', 'completeness', 'compliance', 'replay'):
        payload = report.get(section, {})
        if isinstance(payload.get('issues'), list):
            reasons.extend(str(x) for x in payload.get('issues', []))
        reason = payload.get('reason')
        if reason and reason != 'ok':
            reasons.append(str(reason))
    # preserve order and uniqueness
    seen = set()
    ordered = []
    for reason in reasons:
        if reason not in seen:
            ordered.append(reason)
            seen.add(reason)
    return ordered


def write_json(path: str | Path, data: Dict[str, Any] | List[Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding='utf-8')


def latex_escape(value: Any) -> str:
    text = str(value)
    replacements = {
        '\\': r'\\textbackslash{}',
        '&': r'\&',
        '%': r'\%',
        '$': r'\$',
        '#': r'\#',
        '_': r'\_',
        '{': r'\{',
        '}': r'\}',
        '~': r'\textasciitilde{}',
        '^': r'\textasciicircum{}',
    }
    out = []
    for ch in text:
        out.append(replacements.get(ch, ch))
    return ''.join(out)


def percentile(values: Iterable[float], q: float) -> float:
    vals = sorted(float(v) for v in values)
    if not vals:
        return float('nan')
    if len(vals) == 1:
        return vals[0]
    pos = (len(vals) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return vals[lo]
    frac = pos - lo
    return vals[lo] * (1.0 - frac) + vals[hi] * frac
