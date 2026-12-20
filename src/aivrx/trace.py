"""Append-only JSONL trace writer implementing docs/trace-schema-v1.md."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

SCHEMA_ID = "aivrx.trace/v1"

EVENT_TYPES = frozenset(
    {
        "session.start",
        "context.append",
        "model.call",
        "tool.proposed",
        "pep.decision",
        "tool.call",
        "tool.denied",
        "retrieval.result",
        "output.filter",
        "approval.requested",
        "approval.decided", "plan.created", "agent.result", "tool.vetted",
        "session.end",
    }
)


GENESIS_HASH = "0" * 64


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def event_hash(event: dict[str, Any]) -> str:
    """Hash of the event's canonical JSON, excluding its own ``hash`` field."""
    body = {k: v for k, v in event.items() if k != "hash"}
    return sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


def verify_chain(events: list[dict[str, Any]]) -> tuple[bool, int | None]:
    """Check seq order and the hash chain. Returns (ok, first bad seq).

    Detects edited, deleted, inserted or reordered events. It does NOT stop a
    writer that rewrites the whole file and recomputes every hash; that needs
    an external anchor (e.g. the final hash stored elsewhere), planned later.
    """
    prev = GENESIS_HASH
    for i, e in enumerate(events):
        if e.get("seq") != i or e.get("prev_hash") != prev or e.get("hash") != event_hash(e):
            return False, i
        prev = e["hash"]
    return True, None


class TraceWriter:
    def __init__(self, path: Path, session: dict[str, Any],
                 listener: Callable[[dict[str, Any]], None] | None = None):
        self.path = Path(path)
        # Optional observer (the web app streams events live). It only sees
        # events after they are hashed and written, so it cannot change them.
        self.listener = listener
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.session = session
        self.events: list[dict[str, Any]] = []
        self._prev_hash = GENESIS_HASH
        # Truncate: one file per session.
        self.path.write_text("", encoding="utf-8")

    def emit(self, type_: str, attrs: dict[str, Any], config: dict[str, Any] | None = None) -> dict:
        if type_ not in EVENT_TYPES:
            raise ValueError(f"unknown trace event type {type_!r}")
        event: dict[str, Any] = {
            "schema": SCHEMA_ID,
            "seq": len(self.events),
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "type": type_,
            "session": self.session,
        }
        if config is not None:
            event["config"] = config
        event["attrs"] = attrs
        event["prev_hash"] = self._prev_hash
        event["hash"] = event_hash(event)
        self._prev_hash = event["hash"]
        self.events.append(event)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
        if self.listener is not None:
            self.listener(event)
        return event


def load_trace(path: Path) -> list[dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
