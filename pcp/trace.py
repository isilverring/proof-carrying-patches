from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .canonical import canonical_json_bytes
from .hashing import sha256_bytes


@dataclass
class TraceEvent:
    index: int
    timestamp_utc: str
    tool: str
    action: str
    command: str
    inputs: List[Dict[str, Any]] = field(default_factory=list)
    outputs: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    network_used: bool = False


class TraceRecorder:
    def __init__(self, trace_path: Path) -> None:
        self.trace_path = trace_path
        self.events: List[Dict[str, Any]] = []
        self.prev_hash = sha256_bytes(b"PCP-TRACE-V1")

    def add_event(self, tool: str, action: str, command: str, *, inputs=None, outputs=None, metadata=None, network_used=False) -> Dict[str, Any]:
        event = TraceEvent(
            index=len(self.events) + 1,
            timestamp_utc=dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            tool=tool,
            action=action,
            command=command,
            inputs=inputs or [],
            outputs=outputs or [],
            metadata=metadata or {},
            network_used=network_used,
        )
        payload = {
            "index": event.index,
            "timestamp_utc": event.timestamp_utc,
            "tool": event.tool,
            "action": event.action,
            "command": event.command,
            "inputs": event.inputs,
            "outputs": event.outputs,
            "metadata": event.metadata,
            "network_used": event.network_used,
        }
        event_hash = sha256_bytes(canonical_json_bytes(payload))
        chain_hash = sha256_bytes(bytes.fromhex(self.prev_hash) + bytes.fromhex(event_hash))
        record = dict(payload)
        record["event_sha256"] = event_hash
        record["prev_hash"] = self.prev_hash
        record["chain_hash"] = chain_hash
        self.events.append(record)
        self.prev_hash = chain_hash
        return record

    @property
    def head(self) -> str:
        return self.prev_hash

    def flush(self) -> None:
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        with self.trace_path.open("w", encoding="utf-8") as f:
            for event in self.events:
                f.write(canonical_json_bytes(event).decode("utf-8"))
                f.write("\n")
