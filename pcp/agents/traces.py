from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List


def write_agent_trace(path: Path, events: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8') as fh:
        for idx, event in enumerate(events, start=1):
            payload = dict(event)
            payload.setdefault('index', idx)
            payload.setdefault('timestamp_utc', time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
            fh.write(json.dumps(payload, sort_keys=True) + '\n')


def controlled_agent_events(agent_mode: str, benchmark: str, subject_id: str, source_package: str) -> List[Dict[str, Any]]:
    return [
        {
            'agent_mode': agent_mode,
            'event': 'start',
            'benchmark': benchmark,
            'subject_id': subject_id,
            'source_package': source_package,
        },
        {
            'agent_mode': agent_mode,
            'event': 'inspect_failure_context',
            'description': 'Agent inspects benchmark failure/test context and candidate repair target.',
        },
        {
            'agent_mode': agent_mode,
            'event': 'propose_patch',
            'description': 'Agent proposes or materializes a candidate repair patch according to the controlled mode.',
        },
        {
            'agent_mode': agent_mode,
            'event': 'run_tests',
            'description': 'Agent records command/test evidence before PCP packaging and verification.',
        },
        {
            'agent_mode': agent_mode,
            'event': 'pcp_package_and_verify',
            'description': 'PCP package is verified under the package policy.',
        },
    ]
