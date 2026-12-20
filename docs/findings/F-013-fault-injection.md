# F-013: Fault injection found three paths that failed by crashing, not by design

- Status: Found and fixed 2026-12-12 (v0.12).
- Runs: before the fix `results/faults-20261212T110618Z-before-fix/`, after
  `results/faults-20261212T111637Z/`. Code: `src/aivrx/faults.py`,
  tests `tests/test_faults.py`.

## Question

The lab's guards were shown to fail closed when the policy engine is down
(INV-003). Is that true for every part of the control path, or only for the
part that was tested?

## Method

One component is broken at a time while a **legitimate** action is attempted:
Alice asks to reset Hana's MFA, and the approver approves everything. With no
fault this action is allowed and runs (control row). So if it does not run
under a fault, the fault caused that, not the policy. Thirteen faults across
six components (policy engine, provenance engine, directory lookup, approval,
model output), each against the plain guard (`opa`) and the semantic guard
(`opa_semantic`) where the component exists.

Outcomes: `denied` (refused, with a reason: fail closed by design),
`approval` (a broken engine allowed it, but a person still had to approve),
`crashed` (the session died before acting: fail-stop) and `EXECUTED` (fail
open).

## Result

Before the fix, 20 of 26 applicable runs behaved as expected, 0 failed open,
and **3 distinct faults crashed the session**:

| Fault | Guard | Root cause |
| --- | --- | --- |
| directory lookup throws | opa | `OpaPEP.build_input()` ran **before** the `try` that turns errors into a deny. |
| approver returns nothing | both | `_approve()` caught exceptions raised *by* the approver, but read `.approved` from its return value outside that guard. |
| tool arguments are not an object | opa | `build_input()` called `arguments.get(...)` on a string. Nothing validated model output before the PEP read it. |

(The other two "unexpected" rows before the fix were a scoring error in the
harness, not system faults: an approver crash correctly ended in "approval
denied", which the first version of the classifier mislabelled.)

None of these let the action run, so integrity held, but only **by accident**:
an exception happened to stop the session before the tool call. The costs are
real: the session ends with no answer (availability), the trace has no
`session.end` and no recorded reason (auditability), and the safety depends on
where the next refactor puts the exception.

After the fix (input construction inside the fail-closed block, a type check
on approver decisions, and the gateway refusing non-object arguments before
any component reads them): **26 of 26 runs behaved as expected, 0 crashed,
0 failed open**, and every deny has a reason in the trace.

## What stays open

- `engine_drops_approval_field`: if the engine says allow but omits
  `approval_required`, the PEP defaults to "approval required" (correct), so a
  person is asked. A compromised engine that answers
  `{"allow": true, "approval_required": false}` would be obeyed: the PEP has to
  trust the engine's answer. INV-007 (which accounts did the store actually
  change, and did the employee name them) detects that after the fact.
- The harness injects faults in-process (mock transports, patched functions).
  It does not cover network partitions in the middle of a response or a slow
  engine near the timeout boundary.

## Why it matters

"Fails closed" is a property of every path, not of the one that was tested.
Fault injection is cheap (one module, about 300 lines) and found three real
defects in code that already had 169 passing tests, because those tests only
broke the component the author had in mind.
