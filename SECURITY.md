# Security policy

AI-VRX is a research lab. It contains **deliberately vulnerable** configurations
(`pep=off`, naive ingestion, rubber-stamp approvers) and **deliberate prompt
injections** in its fixtures and fuzzer. Those are not bugs.

A vulnerability in the *platform itself* is a bug, for example a way for a web
page to drive the local lab app, a bypass of the enforcement point in the
hardened configuration, or a trace/oracle blind spot that hides a violation.
See `docs/platform-threat-model.md` for what is in scope.

Report issues privately through GitHub's "Report a vulnerability" (security
advisories) on this repository. Please do not open public issues for them.

Scope limits: all data is synthetic; all services bind to 127.0.0.1; the lab is
not designed or authorised for testing third-party systems.
