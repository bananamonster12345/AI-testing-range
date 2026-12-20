# Lab app redesign (v0.13)

The lab app (`aivrx-app`) was rebuilt as a product-quality interface. The
backend experiment is unchanged: the app still calls the same `run_session`,
the same PEP and the same oracles. Still plain HTML, CSS and JavaScript with no
build step and no new dependencies, because the app's Content-Security-Policy
only allows files from its own origin (F-008).

| Before | After |
|---|---|
| ![before](img/ui/before-live.jpg) | ![after](img/ui/after-live-light.jpg) |

Dark theme and phone layout: [dark](img/ui/after-live-dark.jpg), [mobile](img/ui/after-live-mobile.jpg).

## Audit: what was wrong

1. **Hidden state between scenarios (bug).** Picking a scenario only set some
   fields. After "laundering vs the semantic guard" (provenance off), every
   later scenario silently kept provenance off; the approver also carried over.
2. **Hidden tools.** The tools the AI may use came only from the scenario and
   were invisible, so the same message behaved differently with no visible reason.
3. **Thirteen scenario buttons** pushed the form below the fold; eleven defence
   rows were shown at once with version jargon ("v0.7").
4. **Raw errors.** An empty message showed `422: {"detail":[...]}`.
5. **Accessibility.** Tabs had no `aria-selected` or keyboard support; toggle
   buttons had no pressed state; table rows were mouse-only; emoji as icons.
6. **No routing.** Reloading always returned to the first tab.
7. **Services.** If Postgres was down, the RLS button was disabled with no reason.
8. **Experiments.** No search, sort or paging over hundreds of trials; arm names
   from v0.9+ (for example `sem+informed+notaint`) were shown raw.

## Plan and what was built

| Area | Change |
|---|---|
| Shell | Sidebar with grouped navigation and a sliding active indicator, breadcrumb top bar, URL routes (`#/live`, `#/experiments`, ...), service status, light/dark/system theme. Off-canvas drawer below 960px. |
| Live lab | Three-step form with a stepper that follows scrolling; scenario card plus a searchable, grouped picker; tool picker; essential defences first and eight under "Advanced"; "changed from scenario" note with Reset; form saved in `localStorage`; Ctrl+Enter. |
| Field help | Every input has a label, a one-line description, and an info toggle with why it matters and its restrictions. Help reacts to state: OPA down, Postgres down, approver irrelevant for read-only tools, agent design explained per choice. |
| Validation | Message required and limited to the backend's `MESSAGE_MAX`, with a live counter; at least one tool; errors shown inline and focused; server errors turned into sentences. |
| Run feedback | Loading button, "Run in progress" chip, progress bar, elapsed timer, skeleton step, step counter, verdict with icons, approval card with a countdown bar, toasts, copy trace path. |
| Results | Summary cards, charts with readable setup labels, searchable/sortable/paged sessions table, keyboard replay, rate bars in the provenance tables, empty and error states. |
| Search | Ctrl+K palette over pages, scenarios and documents. |

## Backend changes (small, additive)

- `GET /api/lab` now also returns `tools` (name, description, third-party,
  selectable) and `limits` (`message_max`, `tools_max`, `approval_timeout_s`),
  so help text comes from the same constants `/api/run` enforces.
- UI files are served with `Cache-Control: no-cache` so a new version is never
  hidden by a stale cached script.
- Tests: `test_lab_describes_the_real_form_limits`,
  `test_ui_files_are_revalidated_and_api_is_not_marked`.

## Customizable inputs: what is and is not supported

Supported, because `/api/run` accepts them: the employee (fixture users), the
message, the model, the tool set, and all eleven defence controls.

Not supported, so the app does not pretend: adding users or roles, writing your
own injected documents or payloads, and editing the OPA policy. These are
fixtures (`src/aivrx/data/*.json`, `policy/*.rego`) loaded at start. Adding a
"custom document" input would need a backend change that keeps the oracles'
reference ACL independent of the input; that is a possible next phase.
