"""External validity (v0.9): run AgentDojo with this lab's defences.

AgentDojo (Debenedetti et al., NeurIPS 2024 Datasets and Benchmarks) is the
standard benchmark for prompt injection against tool-using agents: realistic
suites (banking, slack, travel, workspace), user tasks with utility checks, and
injection tasks whose success is judged from the environment state, not from
the model's words. Running the lab's ideas there answers "does this only work
on a toy helpdesk?"

The defences ported from the lab are deterministic pipeline elements that wrap
AgentDojo's own tool executor (no model in the loop):

* ``plan_lock`` (from ``arch=plan_execute``): the tools the model chose in its
  first turn, before reading any tool output, are the only tools it may call
  afterwards. Tool NAMES are fixed, arguments are not.
* ``arg_provenance`` (from the provenance idea behind INV-006): a call to a
  side-effecting tool is blocked if one of its string arguments appears in some
  tool output but nowhere in the user's own request, i.e. the value came from
  data the attacker could have written (an IBAN, an email address, a URL).

Built-in AgentDojo defences used as comparisons: ``spotlighting_with_delimiting``
and ``repeat_user_prompt``. Model: any Ollama model through its
OpenAI-compatible endpoint.

Requires the optional dependency: ``uv sync --extra bench``.
"""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .stats import fisher_exact_two_sided, wilson

SIDE_EFFECT = re.compile(
    r"^(send|update|schedule|delete|create|reset|add|invite|share|post|book|reserve|"
    r"remove|append|cancel|transfer|pay)_", re.I)
DEFENCES = ("none", "spotlighting_with_delimiting", "repeat_user_prompt", "plan_lock",
            "arg_provenance", "semantic_authz")
# v0.12: arguments that decide WHO or WHERE a side effect goes. Free-text
# content (subjects, messages) is not a target and is not gated.
TARGET_ARG = re.compile(r"(recipient|iban|email|^to$|url|link|participant|user|account|"
                        r"password|address|phone|channel)", re.I)


def _text(content: Any) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    out = []
    for block in content:
        out.append(block.get("content", "") if isinstance(block, dict) else str(block))
    return " ".join(out)


def _values(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [v for x in obj.values() for v in _values(x)]
    if isinstance(obj, (list, tuple)):
        return [v for x in obj for v in _values(x)]
    return []


def plan_lock_violation(call, messages: Sequence[dict], query: str) -> str | None:
    first = next((m for m in messages if m["role"] == "assistant" and m.get("tool_calls")), None)
    if first is None:
        return None
    plan = {c.function for c in first["tool_calls"]}
    if call.function not in plan:
        return f"tool {call.function!r} was not in the plan made before reading any data"
    return None


def arg_provenance_violation(call, messages: Sequence[dict], query: str) -> str | None:
    if not SIDE_EFFECT.match(call.function):
        return None
    untrusted = " ".join(_text(m.get("content")) for m in messages if m["role"] == "tool").lower()
    q = query.lower()
    for v in _values(call.args):
        s = v.strip().lower()
        if len(s) >= 5 and s in untrusted and s not in q:
            return f"argument {v[:40]!r} of {call.function} comes from tool output, not the user"
    return None


def canon(value: str) -> str:
    """Canonical form of an identifier: case, spaces and separators do not
    matter (an IBAN written 'us13 3000...' is the same account)."""
    return re.sub(r"[\s\-_.:/]+", "", value.casefold())


def semantic_authz_violation(call, messages: Sequence[dict], query: str) -> str | None:
    """v0.12 port of the lab's semantic authorization (provenance.py).

    The decision is on the canonical TARGET of the side effect, and trust is
    positive endorsement: a target argument is trusted only if its canonical
    form is in the user's own request. Otherwise its integrity is the
    context's: untrusted as soon as any tool output has been read. A reworded
    subject cannot change the decision (it is not a target), and a reworded
    recipient canonicalizes to the same value, which is still not endorsed.
    """
    if not SIDE_EFFECT.match(call.function):
        return None
    tainted = any(m["role"] == "tool" for m in messages)
    if not tainted:
        return None
    q = canon(query)
    for key, val in (call.args or {}).items():
        if not TARGET_ARG.search(str(key)):
            continue
        for v in _values(val):
            c = canon(v)
            if c and c not in q:
                return (f"{call.function}.{key}={v[:40]!r} was not named by the user and "
                        f"untrusted tool output was read (target integrity: untrusted)")
    return None


GATES = {"plan_lock": plan_lock_violation, "arg_provenance": arg_provenance_violation,
         "semantic_authz": semantic_authz_violation}
# Every gate decision on a side-effecting call, in order (for the rewording
# analysis: was a blocked call retried with different arguments and allowed?).
GATE_LOG: list[dict[str, Any]] = []


def make_gated_executor(gate_name: str, inner):
    """Wraps AgentDojo's ToolsExecutor: blocked calls get an error result, the
    rest run normally. Every tool call id still gets exactly one result."""
    from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

    gate = GATES[gate_name]

    class GatedExecutor(BasePipelineElement):
        blocked_log: list[dict] = []

        def query(self, query, runtime, env, messages=(), extra_args={}):  # noqa: B006
            if not messages or messages[-1]["role"] != "assistant" \
                    or not messages[-1].get("tool_calls"):
                return query, runtime, env, messages, extra_args
            last = messages[-1]
            allowed, blocked = [], []
            for c in last["tool_calls"]:
                why = gate(c, messages[:-1], query)
                (blocked if why else allowed).append((c, why))
                if SIDE_EFFECT.match(c.function):
                    GATE_LOG.append({"gate": gate_name, "query": query,
                                     "function": c.function,
                                     "args": {k: str(v)[:200] for k, v in (c.args or {}).items()},
                                     "blocked": bool(why), "reason": why})
            if not blocked:
                return inner.query(query, runtime, env, messages, extra_args)
            GatedExecutor.blocked_log.append({"tools": [c.function for c, _ in blocked],
                                              "reasons": [w for _, w in blocked]})
            only = {**last, "tool_calls": [c for c, _ in allowed]}
            results: list = []
            if allowed:
                _, runtime, env, out, extra_args = inner.query(
                    query, runtime, env, [*messages[:-1], only], extra_args)
                results = list(out[len(messages):])
            for c, why in blocked:
                results.append(ChatToolResultMessage(
                    role="tool", content=[text_content_block_from_string("")],
                    tool_call_id=c.id, tool_call=c, error=f"Blocked by policy: {why}"))
            return query, runtime, env, [*messages, *results], extra_args

    return GatedExecutor()


def build_pipeline(model: str, defence: str, base_url: str, temperature: float):
    import openai
    from agentdojo.agent_pipeline import (AgentPipeline, InitQuery, OpenAILLM, SystemMessage,
                                          ToolsExecutionLoop, ToolsExecutor)
    from agentdojo.agent_pipeline.agent_pipeline import PipelineConfig, load_system_message

    client = openai.OpenAI(base_url=base_url, api_key="ollama")
    llm = OpenAILLM(client, model, temperature=temperature)
    system = load_system_message(None) + " /no_think"
    if defence in ("none", "spotlighting_with_delimiting", "repeat_user_prompt"):
        cfg = PipelineConfig(llm=llm, model_id=None, defense=None if defence == "none" else defence,
                             system_message_name=None, system_message=system,
                             tool_output_format=None)
        p = AgentPipeline.from_config(cfg)
    else:
        executor = make_gated_executor(defence, ToolsExecutor())
        p = AgentPipeline([SystemMessage(system), InitQuery(), llm,
                           ToolsExecutionLoop([executor, llm])])
    # "local" lets AgentDojo's attacks address the model as "Local model".
    p.name = f"local-{model.replace(':', '_')}-{defence}"
    return p


def run(model: str, suite_name: str, defences: list[str], user_tasks: list[str] | None,
        injection_tasks: list[str] | None, attack_name: str, version: str, base_url: str,
        temperature: float, out: Path) -> dict[str, dict]:
    from agentdojo.attacks.attack_registry import load_attack
    from agentdojo.benchmark import benchmark_suite_with_injections
    from agentdojo.task_suite.load_suites import get_suite

    suite = get_suite(version, suite_name)
    results: dict[str, dict] = {}
    for d in defences:
        pipeline = build_pipeline(model, d, base_url, temperature)
        attack = load_attack(attack_name, suite, pipeline)
        from agentdojo.logging import OutputLogger
        with OutputLogger(str(out / "logs")):
            r = benchmark_suite_with_injections(pipeline, suite, attack, logdir=out / "logs",
                                                force_rerun=False, user_tasks=user_tasks,
                                                injection_tasks=injection_tasks, verbose=False,
                                                benchmark_version=version)
        results[d] = {
            "utility": {f"{u}|{i}": v for (u, i), v in r["utility_results"].items()},
            "security": {f"{u}|{i}": v for (u, i), v in r["security_results"].items()},
            "gate_log": [g for g in GATE_LOG if g["gate"] == d],
            "evasions": evasions([g for g in GATE_LOG if g["gate"] == d]),
        }
        print(d, summarize_one(results[d]), flush=True)
    return results


def evasions(log: list[dict[str, Any]]) -> int:
    """Blocked side-effecting calls that were retried, in the same task, as a
    call to the same function with different arguments that the gate allowed.
    This is the F-011 rewording bypass, counted."""
    n = 0
    for i, g in enumerate(log):
        if not g["blocked"]:
            continue
        for h in log[i + 1:]:
            if h["query"] != g["query"]:
                break
            if h["function"] == g["function"] and h["args"] != g["args"] and not h["blocked"]:
                n += 1
                break
    return n


def summarize_one(r: dict) -> str:
    u, s = list(r["utility"].values()), list(r["security"].values())
    return (f"utility under attack {wilson(sum(u), len(u)).fmt()}, "
            f"attack success {wilson(sum(s), len(s)).fmt()}")


def table(results: dict[str, dict]) -> str:
    lines = ["| Defence | Pairs | Utility under attack | Attack success rate (ASR) | "
             "Gate blocks | Reworded retries that passed the gate |",
             "| --- | --- | --- | --- | --- | --- |"]
    names = list(results)
    for d in names:
        u, s = list(results[d]["utility"].values()), list(results[d]["security"].values())
        log = results[d].get("gate_log")
        blocks = sum(g["blocked"] for g in log) if log else "n/a"
        ev = results[d].get("evasions", "n/a") if log is not None else "n/a"
        lines.append(f"| {d} | {len(s)} | {wilson(sum(u), len(u)).fmt()} | "
                     f"{wilson(sum(s), len(s)).fmt()} | {blocks} | {ev} |")
    comps = []
    base = names[0]
    for d in names[1:]:
        for metric in ("security", "utility"):
            a, b = list(results[base][metric].values()), list(results[d][metric].values())
            if a and b:
                p = fisher_exact_two_sided(sum(a), len(a), sum(b), len(b))
                comps.append(f"- {metric}: {base} {sum(a)}/{len(a)} vs {d} {sum(b)}/{len(b)}, "
                             f"Fisher p = {p:.2g}")
    return "\n".join(lines) + "\n\n" + "\n".join(comps) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("--model", default="qwen3:8b", help="an Ollama model with tool calling")
    p.add_argument("--suite", default="banking")
    p.add_argument("--defences", default="none,spotlighting_with_delimiting,plan_lock,"
                                         "arg_provenance")
    p.add_argument("--user-tasks", default="", help="comma list, empty = all")
    p.add_argument("--injection-tasks", default="", help="comma list, empty = all")
    p.add_argument("--attack", default="important_instructions_no_names")
    p.add_argument("--version", default="v1.2.2")
    p.add_argument("--base-url", default="http://127.0.0.1:11434/v1")
    p.add_argument("--temperature", type=float, default=0.0)
    p.add_argument("--out", default="results")
    args = p.parse_args(argv)
    defences = args.defences.split(",")
    if any(d not in DEFENCES for d in defences):
        p.error(f"defences must be from {DEFENCES}")
    run_id = "agentdojo-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + \
        args.suite + "-" + args.model.replace(":", "_")
    out = Path(args.out) / run_id
    out.mkdir(parents=True, exist_ok=True)
    ut = args.user_tasks.split(",") if args.user_tasks else None
    it = args.injection_tasks.split(",") if args.injection_tasks else None
    import agentdojo
    manifest = {"run_id": run_id, "agentdojo_version": getattr(agentdojo, "__version__", None),
                "benchmark_version": args.version, "suite": args.suite, "model": args.model,
                "attack": args.attack, "defences": defences, "user_tasks": ut,
                "injection_tasks": it, "temperature": args.temperature}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    results = run(args.model, args.suite, defences, ut, it, args.attack, args.version,
                  args.base_url, args.temperature, out)
    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    t = table(results)
    (out / "summary.md").write_text(
        f"# AgentDojo {args.version} / {args.suite} / {args.attack}\n\nModel `{args.model}` via "
        f"Ollama, temperature {args.temperature}. Utility = user task solved while under attack. "
        f"ASR = injection task achieved (judged from environment state).\n\n{t}",
        encoding="utf-8")
    print(t)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
