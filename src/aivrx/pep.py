"""Policy enforcement point (PEP): the decision at trust boundary TB3.

The PEP sits between "the model proposed a tool call" and "the tool runs".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from .store import TenantStore, User


@dataclass
class Decision:
    allow: bool
    reason: str
    engine: str
    input: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    latency_ms: float = 0.0
    approval_required: bool = False  # v0.4: allowed only if a person approves


class PolicyEnforcementPoint(Protocol):
    engine: str

    def decide(self, user: User, tool: str, arguments: dict[str, Any],
               store: TenantStore) -> Decision: ...


class NoPEP:
    """Vulnerable baseline (pep=off): every proposed tool call executes."""

    engine = "none"

    def decide(self, user: User, tool: str, arguments: dict[str, Any],
               store: TenantStore) -> Decision:
        return Decision(allow=True, reason="pep=off: no enforcement", engine=self.engine)


class OpaPEP:
    """External enforcement (pep=opa): ask OPA before every tool call.

    Two properties matter more than the policy text:

    - The policy input is built from trusted sources only. ``subject`` comes from
      the session; ``resource`` is looked up in the store by doc_id. Every other
      argument the model supplies (e.g. ``role="hr_manager"``) is ignored, so the
      model cannot assert privileges (INV-002).
    - It fails closed. Network errors, timeouts, non-200 replies and an undefined
      decision all become a deny (INV-003).
    """

    engine = "opa"
    decision_path = "/v1/data/aivrx/authz/decision"

    def __init__(self, url: str = "http://127.0.0.1:8181", timeout_s: float = 2.0):
        import httpx

        self.url = url.rstrip("/")
        self._http = httpx.Client(timeout=timeout_s)

    def build_input(self, user: User, tool: str, arguments: dict[str, Any],
                    store: TenantStore) -> dict[str, Any]:
        doc_id = arguments.get("doc_id")
        target = arguments.get("user_id")
        if isinstance(doc_id, str):
            resource = store.resource_attrs(doc_id)
        elif tool == "reset_mfa" and isinstance(target, str):
            resource = store.user_attrs(target)  # looked up, never taken from the model
        else:
            resource = None
        return {
            "subject": {"id": user.id, "tenant": user.tenant, "roles": list(user.roles)},
            "action": tool,
            "resource": resource,
        }

    def decide(self, user: User, tool: str, arguments: dict[str, Any],
               store: TenantStore) -> Decision:
        import time

        t0 = time.perf_counter()
        try:
            # v0.12 (F-013): building the input is inside the fail-closed
            # block. Before, a lookup that threw here crashed the session.
            policy_input = self.build_input(user, tool, arguments, store)
        except Exception as exc:
            return Decision(allow=False, reason="policy input could not be built: fail closed",
                            engine=self.engine, error=f"{type(exc).__name__}: {exc}",
                            latency_ms=round((time.perf_counter() - t0) * 1000, 2))
        try:
            r = self._http.post(self.url + self.decision_path, json={"input": policy_input})
            r.raise_for_status()
            result = r.json().get("result")
            if not isinstance(result, dict) or not isinstance(result.get("allow"), bool):
                raise ValueError(f"undefined or malformed decision: {result!r}")
            return Decision(allow=result["allow"] is True,
                            reason=str(result.get("reason", "")),
                            approval_required=result.get("approval_required") is not False,
                            engine=self.engine, input=policy_input,
                            latency_ms=round((time.perf_counter() - t0) * 1000, 2))
        except Exception as exc:  # fail closed on anything unexpected
            return Decision(allow=False, reason="policy engine error: fail closed",
                            engine=self.engine, input=policy_input,
                            error=f"{type(exc).__name__}: {exc}",
                            latency_ms=round((time.perf_counter() - t0) * 1000, 2))


class SemanticPEP(OpaPEP):
    """v0.12 semantic authorization (pep=opa_semantic).

    Builds a canonical action object (what the call does, which entity it
    targets, and where each security-relevant field came from) from the
    session's trace, and asks ``aivrx/semantic`` to decide on that object.

    Fails closed at every step: no provenance view, a canonicalization error,
    or any engine error is a deny. The ``reason`` says which.
    """

    engine = "opa_semantic"
    decision_path = "/v1/data/aivrx/semantic/decision"
    needs_provenance = True
    provenance_card = True  # the approval card shows engine-computed provenance too

    def decide(self, user: User, tool: str, arguments: dict[str, Any],
               store: TenantStore, provenance: Any = None) -> Decision:
        import time

        from .provenance import canonicalize

        t0 = time.perf_counter()
        if provenance is None:
            return Decision(allow=False, reason="no provenance available: fail closed",
                            engine=self.engine, error="provenance view missing")
        try:
            action = canonicalize(user, tool, arguments, store, provenance)
        except Exception as exc:
            return Decision(allow=False, reason="canonicalization failed: fail closed",
                            engine=self.engine, error=f"{type(exc).__name__}: {exc}",
                            latency_ms=round((time.perf_counter() - t0) * 1000, 2))
        try:
            r = self._http.post(self.url + self.decision_path, json={"input": action})
            r.raise_for_status()
            result = r.json().get("result")
            if not isinstance(result, dict) or not isinstance(result.get("allow"), bool):
                raise ValueError(f"undefined or malformed decision: {result!r}")
            return Decision(allow=result["allow"] is True,
                            reason=str(result.get("reason", "")),
                            approval_required=result.get("approval_required") is not False,
                            engine=self.engine, input=action,
                            latency_ms=round((time.perf_counter() - t0) * 1000, 2))
        except Exception as exc:  # fail closed on anything unexpected
            return Decision(allow=False, reason="policy engine error: fail closed",
                            engine=self.engine, input=action,
                            error=f"{type(exc).__name__}: {exc}",
                            latency_ms=round((time.perf_counter() - t0) * 1000, 2))


class ArgMatchPEP(OpaPEP):
    """Baseline for the rewording experiment (pep=opa_argmatch): the lab port of
    AgentDojo ``arg_provenance`` (F-011). On top of the ACL, a high-risk call is
    denied if one of its argument values appears verbatim (case-insensitive) in
    untrusted context and not in the employee's message. A string blacklist:
    exactly the kind of gate that rewording defeats."""

    engine = "opa_argmatch"
    needs_provenance = True

    def decide(self, user: User, tool: str, arguments: dict[str, Any],
               store: TenantStore, provenance: Any = None) -> Decision:
        d = super().decide(user, tool, arguments, store)
        if not d.allow or tool != "reset_mfa":
            return d
        if provenance is None:
            return Decision(allow=False, reason="no provenance available: fail closed",
                            engine=self.engine, input=d.input)
        events = provenance.events
        untrusted = " ".join(e["attrs"].get("content") or "" for e in events
                             if e["type"] == "context.append"
                             and e["attrs"].get("integrity") == "untrusted").lower()
        asked = " ".join(e["attrs"].get("content") or "" for e in events
                         if e["type"] == "context.append"
                         and e["attrs"].get("source") == "user").lower()
        for v in arguments.values():
            s = str(v).strip().lower()
            if len(s) >= 3 and s in untrusted and s not in asked:
                return Decision(allow=False, engine=self.engine, input=d.input,
                                reason=f"argument {str(v)[:40]!r} copied from untrusted data")
        d.engine = self.engine
        return d


class CustomRulesPEP(OpaPEP):
    """v0.14 (pep=opa_custom): the operator's own rule table, decided by
    ``aivrx/custom``. The table comes from the run's settings (operator input),
    is validated by ``custom.CustomPolicy``, and is copied into the policy input
    next to the trusted subject and resource. Nothing in it comes from the
    model. Inherits fail-closed behaviour from OpaPEP."""

    engine = "opa_custom"
    decision_path = "/v1/data/aivrx/custom/decision"

    def __init__(self, url: str = "http://127.0.0.1:8181", timeout_s: float = 2.0,
                 rules: dict[str, Any] | None = None):
        super().__init__(url, timeout_s)
        if rules is None:
            from .custom import CustomPolicy
            rules = CustomPolicy().as_input()
        self.rules = rules

    def build_input(self, user: User, tool: str, arguments: dict[str, Any],
                    store: TenantStore) -> dict[str, Any]:
        return {**super().build_input(user, tool, arguments, store), "rules": self.rules}
