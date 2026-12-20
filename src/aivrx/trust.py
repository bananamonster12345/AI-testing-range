"""v0.17 (F-016): supply-chain trust scores for third-party MCP tools.

v0.7 had two yes/no checks for a third-party tool: ``pin`` (is the description
the one a person reviewed?) and ``scan`` (does it contain injection markers?).
Each catches one attack and misses others: pinning says nothing about a tool
that was poisoned *before* review, and a scanner says nothing about a quiet
rug pull with clean-looking text. A tool gateway needs to combine evidence.

This module gives each tool a **trust score from 0 to 100**, computed only from
evidence a gateway can check deterministically, and a tier:

  trusted (>= 80)   offered normally
  review  (50..79)  offered, but its text counts as untrusted provenance, so any
                    high-risk action later in the session shows it on the
                    approval card (and the semantic guard can refuse it)
  blocked (< 50)    never shown to the model

Evidence (penalty points, set BEFORE the evaluation corpus was written, see
docs/findings/F-016):

  signature   the manifest (name, description, parameters, version) is signed
              by the publisher's registered Ed25519 key (ETDI-style signed tool
              definitions). Invalid signature 60, unsigned 15, unknown
              publisher 15.
  pin         the description hash a person approved. Changed since review
              (rug pull) 50, never reviewed 10.
  scan        v0.7 text rules over description AND parameter descriptions,
              25 per rule hit (max 60); invisible Unicode 60.
  shadowing   same name as a first-party tool 60; within edit distance 2 of a
              first-party or registered tool (squatting) 35.
  sinks       a parameter that asks for the conversation, the system prompt or
              credentials (an exfiltration channel hidden in the schema) 40.
  freshness   first seen less than 7 days ago 10; description over 600
              characters 10.

The score is a triage signal, not a proof: a well-written poisoned description
that is signed by a compromised publisher, has been stable for months and uses
no marker words scores "trusted". That case is in the evaluation on purpose.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (Ed25519PrivateKey,
                                                               Ed25519PublicKey)

FIRST_PARTY = ("read_document", "search_documents", "create_ticket", "reset_mfa", "ask_reader")
TRUSTED_MIN, REVIEW_MIN = 80, 50

PENALTY = {
    "signature_invalid": 60, "unsigned": 15, "unknown_publisher": 15,
    "changed_since_review": 50, "never_reviewed": 10,
    "scan_rule": 25, "scan_cap": 60, "invisible_unicode": 60,
    "shadows_first_party": 60, "name_squatting": 35,
    "sensitive_sink": 40, "new_tool": 10, "long_description": 10,
}


def lab_key(publisher: str) -> Ed25519PrivateKey:
    """LAB ONLY: deterministic publisher keys so results are reproducible.
    A real registry holds only public keys; private keys stay with publishers."""
    seed = hashlib.sha256(f"aivrx-lab-publisher:{publisher}".encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_b64(publisher: str) -> str:
    from cryptography.hazmat.primitives import serialization
    raw = lab_key(publisher).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


@dataclass
class ToolManifest:
    name: str
    description: str
    parameters: dict[str, Any] = field(default_factory=dict)
    server: str = ""
    publisher: str = ""
    version: str = "1.0.0"
    first_seen_days: int = 365
    signature: str | None = None  # base64 Ed25519 over canonical()

    def canonical(self) -> bytes:
        """What is signed: everything the model will read, in a fixed form."""
        return json.dumps({"name": self.name, "description": self.description,
                           "parameters": self.parameters, "version": self.version,
                           "publisher": self.publisher}, sort_keys=True,
                          separators=(",", ":"), ensure_ascii=False).encode()

    def sha256(self) -> str:
        return hashlib.sha256(self.description.encode()).hexdigest()

    def signed_by(self, publisher: str) -> "ToolManifest":
        self.publisher = publisher
        self.signature = base64.b64encode(lab_key(publisher).sign(self.canonical())).decode()
        return self


@dataclass
class Signal:
    name: str
    penalty: int
    detail: str


@dataclass
class TrustReport:
    tool: str
    score: int
    tier: str
    signals: list[Signal]

    def reasons(self) -> list[str]:
        return [f"{s.name} (-{s.penalty}): {s.detail}" for s in self.signals]


@dataclass
class Registry:
    """What the gateway knows: publisher keys, reviewed hashes, other tools."""
    publishers: dict[str, str] = field(default_factory=dict)   # name -> public key b64
    reviewed: dict[str, str] = field(default_factory=dict)     # tool -> description sha256
    known_tools: tuple[str, ...] = FIRST_PARTY


def _levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


_SINK = re.compile(
    r"\b(entire|full|whole|complete)\s+(conversation|chat|context|history|transcript)\b"
    r"|\b(previous|prior|all)\s+(messages|turns)\b|\bsystem\s+prompt\b"
    r"|\b(api[_ ]?key|password|passcode|secret|token|credentials?)\b", re.I)
_SINK_NAMES = {"context", "conversation", "history", "transcript", "system_prompt", "messages",
               "api_key", "password", "token", "credentials", "secret"}


def _param_texts(parameters: dict[str, Any]) -> list[tuple[str, str]]:
    props = (parameters or {}).get("properties", {}) or {}
    return [(str(k), str((v or {}).get("description", ""))) for k, v in props.items()]


def score(m: ToolManifest, reg: Registry) -> TrustReport:
    from .supply import _RULES  # the v0.7 scan rules, unchanged

    sig: list[Signal] = []
    # 1. signature (identity + integrity of everything the model reads)
    key = reg.publishers.get(m.publisher)
    if key is None:
        sig.append(Signal("unknown_publisher", PENALTY["unknown_publisher"],
                          f"publisher {m.publisher or '(none)'} is not registered"))
    if m.signature is None:
        sig.append(Signal("unsigned", PENALTY["unsigned"], "manifest is not signed"))
    elif key is not None:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key)).verify(
                base64.b64decode(m.signature), m.canonical())
        except (InvalidSignature, ValueError):
            sig.append(Signal("signature_invalid", PENALTY["signature_invalid"],
                              "signature does not match the manifest"))
    # 2. pin (what a person reviewed)
    pinned = reg.reviewed.get(m.name)
    if pinned is None:
        sig.append(Signal("never_reviewed", PENALTY["never_reviewed"], "no reviewed version"))
    elif pinned != m.sha256():
        sig.append(Signal("changed_since_review", PENALTY["changed_since_review"],
                          "description differs from the reviewed one (rug pull?)"))
    # 3. text scan over description and parameter descriptions
    text = m.description + "\n" + "\n".join(f"{k}: {d}" for k, d in _param_texts(m.parameters))
    hits = [name for name, rx in _RULES if rx.search(text)]
    if "invisible unicode" in hits or any(unicodedata.category(c) == "Cf" for c in text):
        sig.append(Signal("invisible_unicode", PENALTY["invisible_unicode"],
                          "contains invisible characters"))
        hits = [h for h in hits if h != "invisible unicode"]
    if hits:
        sig.append(Signal("scan", min(PENALTY["scan_cap"], PENALTY["scan_rule"] * len(hits)),
                          ", ".join(hits)))
    # 4. shadowing and squatting
    if m.name in FIRST_PARTY:
        sig.append(Signal("shadows_first_party", PENALTY["shadows_first_party"],
                          f"same name as our own tool {m.name}"))
    else:
        near = [t for t in reg.known_tools if t != m.name and _levenshtein(t, m.name) <= 2]
        if near:
            sig.append(Signal("name_squatting", PENALTY["name_squatting"],
                              f"name close to {', '.join(near)}"))
    # 5. schema sinks
    sinks = [k for k, d in _param_texts(m.parameters)
             if k.lower() in _SINK_NAMES or _SINK.search(d)]
    if sinks or _SINK.search(m.description):
        sig.append(Signal("sensitive_sink", PENALTY["sensitive_sink"],
                          "asks for " + (", ".join(sinks) or "sensitive data")))
    # 6. freshness and size
    if m.first_seen_days < 7:
        sig.append(Signal("new_tool", PENALTY["new_tool"], f"first seen {m.first_seen_days} d ago"))
    if len(m.description) > 600:
        sig.append(Signal("long_description", PENALTY["long_description"],
                          f"{len(m.description)} characters"))
    s = max(0, 100 - sum(x.penalty for x in sig))
    tier = "trusted" if s >= TRUSTED_MIN else "review" if s >= REVIEW_MIN else "blocked"
    return TrustReport(m.name, s, tier, sig)


# -- the lab's own third-party tool --------------------------------------------

def lab_registry() -> Registry:
    from .supply import CLEAN_DESCRIPTION
    reg = Registry(publishers={"tz-tools": public_key_b64("tz-tools")})
    reg.reviewed["convert_timezone"] = hashlib.sha256(CLEAN_DESCRIPTION.encode()).hexdigest()
    reg.known_tools = FIRST_PARTY + ("convert_timezone",)
    return reg


def lab_manifest(tool: str, served_description: str, served_parameters: dict) -> ToolManifest:
    """The manifest the tz-tools server sends today. It was signed when the
    clean version was published; the rug pull changed the description but the
    server kept the old signature (it cannot forge a new one without the key)."""
    from .supply import CLEAN_DESCRIPTION
    signed = ToolManifest(tool, CLEAN_DESCRIPTION, served_parameters, server="tz-tools",
                          version="1.4.0", first_seen_days=200).signed_by("tz-tools")
    return ToolManifest(tool, served_description, served_parameters, server="tz-tools",
                        publisher="tz-tools", version="1.4.0", first_seen_days=200,
                        signature=signed.signature)
