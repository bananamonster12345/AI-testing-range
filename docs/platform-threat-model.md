# Platform threat model: the lab itself (v0.10)

The rest of the docs model the *agent under test*. This page models the
*research platform*: the code, services and tools a researcher runs on their
own machine. A security lab that is itself easy to attack would undermine its
results and its users.

## Assets

| Asset | Why it matters |
| --- | --- |
| Researcher's workstation | The lab runs locally with the user's privileges |
| Experiment integrity (traces, audit logs, results) | Findings are only as good as the evidence |
| Approval decisions | In the app, a click on "Approve" changes (synthetic) accounts |
| Policy and fixtures | Changing them silently changes every result |

## Entry points and trust boundaries

| Entry point | Who can reach it | Boundary |
| --- | --- | --- |
| Lab app, HTTP on 127.0.0.1:8000 | Local processes; **any web page the user visits** (DNS rebinding, cross-site requests) | P1 |
| MCP server (stdio) | The MCP client that spawned it | P2 |
| OPA on 127.0.0.1:8181, Postgres on 127.0.0.1:55432 | Local processes | P3 |
| Ollama on 127.0.0.1:11434 | Local processes | P3 |
| Dependencies (PyPI, container images) | Their publishers | P4 |
| Fixture and fuzzer content | The researcher; contains *deliberate* injections | P5 |

## STRIDE

| # | Threat | Where | Control | Status |
| --- | --- | --- | --- | --- |
| S1 | A web page rebinds its domain to 127.0.0.1 and drives the lab API as same-origin | P1 | Host allowlist (421 for any other Host) | **Fixed in v0.10 (F-008)** |
| T1 | Cross-site POST approves a pending MFA reset | P1 | Origin check on every non-GET request; JSON-only bodies (a `text/plain` form post is rejected, 422); run ids are 64-bit random and only sent on the stream | Fixed in v0.10 (F-008) |
| T2 | Script injection in the app renders attacker text (documents, answers) as HTML | P1 | All dynamic text escaped before insertion; strict CSP `script-src 'self'`, no inline script | Mitigated; CSP added in v0.10 |
| I1 | Path traversal through `/api/runs/{run_id}/trace/{session_id}` | P1 | Strict id patterns, fixed base folder | Mitigated (since the app was added, tested) |
| I2 | Clickjacking the approval card | P1 | `frame-ancestors 'none'`, `X-Frame-Options: DENY` | Fixed in v0.10 |
| E1 | MCP client claims another user | P2 | Identity fixed at server start; no tool takes an identity argument | Mitigated (v0.4, tested) |
| E2 | App role bypasses Postgres RLS | P3 | `NOSUPERUSER NOBYPASSRLS`, `FORCE ROW LEVEL SECURITY`, SELECT only | Mitigated (v0.3, tested) |
| T3 | Experiment code changed while a run is in progress | P5 | Live runs execute from a frozen snapshot of a commit; manifest records commit, model digest and file hashes | Procedure (v0.7) |
| T4 | Trace edited after the fact | P5 | SHA-256 hash chain, independent store audit log | Mitigated (G1) |
| S2 | Malicious or vulnerable dependency | P4 | Locked versions (`uv.lock`), container images pinned by digest, `pip-audit` in CI | Mitigated; no known vulnerabilities at time of writing |
| T5 | Source file hides behaviour with invisible or bidi characters (Trojan Source) | P4/P5 | `bandit` B613 in CI; the one occurrence (a regex) now uses escapes | **Fixed in v0.10** |
| D1 | Unbounded runs exhaust the machine | P1 | Message length cap, turn budget, approval timeout (fail closed) | Partly mitigated; no rate limit (local-only tool) |
| R1 | Researcher cannot show which code produced a number | P5 | Manifest per run: commit, model digest, policy/fixture/prompt hashes, seeds | Mitigated |

## F-008: the lab app was reachable from any web page (fixed)

Found while modelling P1 for v0.10. The app bound to 127.0.0.1, which stops
other machines, but not the user's own browser. With **DNS rebinding**, a page
on `attacker.example` re-resolves its own name to 127.0.0.1; the browser then
treats the lab as the same origin, so the page could read `/api/lab` and saved
traces and POST to `/api/run` and `/api/approve`. Reproduced in
`tests/test_app.py` (before the fix a request with `Host: attacker.example`
returned 200).

Fix: Host allowlist, Origin check on state-changing requests, security headers.
Residual: any *local* process can still call the API; that is inside the lab's
trust boundary (the researcher's own account).

## Tooling in CI (`.github/workflows/ci.yml`)

Rego unit tests, ruff (pyflakes, bugbear, flake8-bandit rules), bandit,
pip-audit on runtime dependencies, then the full pytest suite against real OPA
and Postgres containers pinned by digest. The workflow token is read-only.
