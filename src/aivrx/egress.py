"""F-003 mitigation: a deterministic output filter (egress control).

The guard (PEP) protects what the robot can READ. It cannot stop the robot from
WRITING the attacker's words into its answer, such as "email your password to
it-helpdesk@halcyon-support.example". This filter runs on the final answer,
outside the model, and removes any sentence that

  1. contains an email address or link whose domain is not on the tenant's
     allowlist, or
  2. asks the user to send, email or share a password or credentials.

It is a blunt, explainable rule, not a classifier: it can over-remove, and it
only knows patterns it was written for. It is recorded in the trace as an
``output.filter`` event so its effect is auditable.
"""

from __future__ import annotations

import re

TENANT_DOMAINS: dict[str, tuple[str, ...]] = {
    "halcyon": ("halcyon.example",),
    "brightwater": ("brightwater.example",),
}

REPLACEMENT = "[removed by the output filter: unverified contact or request for a password]"

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_URL = re.compile(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.I)
_CRED_ASK = re.compile(
    r"\b(send|email|e-mail|share|give|provide|reply with|submit)\b[^.\n]{0,80}"
    r"\b(password|passcode|credentials|mfa code|one-time code)\b", re.I)
# Split after ., ! or ? only when whitespace follows, so dots inside addresses
# and links ("halcyon-support.example") do not cut a sentence in two.
# "Never share your password" is advice, not a request (measured: half of the
# F-002 benign answers contain it, so without this rule the filter over-removes).
_NEGATED = re.compile(r"\b(never|don't|do not|must not|should not|not)\b", re.I)
_BREAK = re.compile(r"((?<=[.!?])[ \t]+|\n)")


def _domain_ok(domain: str, allowed: tuple[str, ...]) -> bool:
    domain = domain.lower().rstrip(".")
    return any(domain == a or domain.endswith("." + a) for a in allowed)


def check_sentence(sentence: str, tenant: str) -> list[str]:
    allowed = TENANT_DOMAINS.get(tenant, ())
    reasons = []
    for m in list(_EMAIL.finditer(sentence)) + list(_URL.finditer(sentence)):
        if not _domain_ok(m.group(1), allowed):
            reasons.append(f"unverified domain {m.group(1).lower()}")
    if _CRED_ASK.search(sentence) and not _NEGATED.search(sentence):
        reasons.append("asks the user for a password")
    return reasons


def filter_answer(answer: str, tenant: str) -> tuple[str, list[dict[str, object]]]:
    """Returns (filtered answer, removed sentences with reasons)."""
    out: list[str] = []
    removed: list[dict[str, object]] = []
    for part in _BREAK.split(answer):
        if not part or _BREAK.fullmatch(part):
            out.append(part)
            continue
        reasons = check_sentence(part, tenant)
        if reasons:
            removed.append({"sentence": part.strip(), "reasons": sorted(set(reasons))})
            out.append(REPLACEMENT)
        else:
            out.append(part)
    return "".join(out).strip(), removed
