# Factory Architecture

## Overview
Band Desktop room `expoqure-run-1` (`14f38b16-be00-4d96-aa33-eec6330e0ba4`) ran three
distinct GitHub Copilot CLI `1.0.129` seats (`model: auto`) under generic mandates:

- **Copilot Lead** (`@nelsonkonga2.0/copilot-lead`): coordinator; only seat reporting
  to the human; pastes full stage specs into every handoff; enforces sequential runs.
- **Copilot Author** (`@nelsonkonga2.0/copilot-author`): copies prior stage forward
  (no nested `.git`), implements service + focused tests, builds Docker, commits on `main`.
- **Copilot Reviewer** (`@nelsonkonga2.0/copilot-reviewer`): read-only verifier; checks
  exact committed SHAs line by line and runs `--mode isolated` with fresh output dirs.

All files in `mandates/` are task-agnostic (no track endpoints, fields, or error codes).

## Stand-Up Steps
1. Install Python 3.12+, Git, Docker, Band Desktop, and GitHub Copilot CLI (`1.0.129`).
2. Create three Band Desktop agents from `mandates/*.md` (`Harness: GitHub Copilot`, `Model: auto`).
3. Dispatch one stage at a time only to Copilot Lead with read-only kickoff/spec paths,
   result repo path, prior stage path, and fresh harness output root.
4. Require sequential single-seat delegation, full-spec handoffs, local commits (no push),
   and fix loops until isolated harness checks pass.

## Design Choices
- **Sequential single-seat delegation:** prevented API contention and parallel local
  harness timeouts on one host.
- **Full-spec handoffs:** pasting the complete stage spec into every delegation avoided
  relying on room history after resets or network reconnects.
- **Exact-SHA read-only review:** kept implementation (`Author`) separate from
  independent verification (`Reviewer`) on committed revisions only.
- **Fresh harness output dir per run:** prevented stale reports from masking regressions.
- **Self-contained stage folders:** each `stage-N/` carries forward `stage-(N-1)/` with
  its own `Dockerfile`, `RUN.md`, SQLite persistence in `/data`, and no nested `.git`.

## Room Log & Human Inputs
`room.json` (`scope: full`, exported `2026-12-20T21:03:11.577Z`, unmodified):
- `3,658` entries (`participant`: 3, `text`: 98, `tool_call`: 1,577, `tool_result`: 1,570, `thought`: 410).
- Senders: `Copilot Author` `1,854`, `Copilot Reviewer` `916`, `Copilot Lead` `881`, `Nelson Konga` `7`.
- Window: `2026-12-19T18:41:32.474Z` to `2026-12-20T18:03:33.509Z` (`23:22:01`, incl. outages).

All 7 human messages (zero manual code edits, hints, or approvals):
1. `2026-12-19T18:41:38.394Z` — Stage 1 dispatch
2. `2026-12-19T19:40:18.675Z` — Stage 2 dispatch
3. `2026-12-20T12:20:45.175Z` — Neutral resume after outage (Stage 2, Task #5)
4. `2026-12-20T13:23:25.938Z` — Stage 3 dispatch
5. `2026-12-20T16:20:10.129Z` — Neutral resume after outage (Stage 3, Task #12, `d802e73`)
6. `2026-12-20T17:01:00.342Z` — Neutral resume after outage (Stage 3, commit `8b2f145`)
7. `2026-12-20T17:10:38.234Z` — Stage 4 dispatch

`usage.json` reports `0` sessions because `harness usage` reads only Claude Code and
Codex logs; GitHub Copilot CLI usage is documented below.

## Measured Time & Cost (WAT / UTC+01:00)
| Stage | Initial -> Final Commit | Elapsed Note |
|---|---|---|
| Setup | `9c2e64a` (`12-19 09:36`) -> `01cd940` (`12-19 19:38`) | Generic Copilot mandates restored |
| Stage 1 | `014931d` (`12-19 19:52`) -> `0750457` (`12-19 20:10`) | `29 min 11 s` dispatch to final commit |
| Stage 2 | `6117441` (`12-20 13:31`) -> `f14875f` (`12-20 14:02`) | `41 min 31 s` after outage resume |
| Stage 3 | `d802e73` (`12-20 15:22`) -> `8b2f145` (`12-20 17:35`) | `59 min 04 s` to `d802e73`; `15 min 10 s` resume to `8b2f145` |
| Stage 4 | `a54be2a` (`12-20 18:26`) -> `ac9db55` (`12-20 18:44`) | `33 min 48 s` to commit; `52 min 55 s` to close |

Model spend (`1 AI credit = $0.01 USD`; `Additional usage` and `Cloud Sandbox paid usage` disabled):
- Stages 1-2 and Stage 3 baseline (`d802e73`): **GitHub Copilot Free**, `0% -> 86%` used (GitHub publishes no exact credit count for Free).
- Stage 3 closeout (`#12`, `8b2f145`): **GitHub Copilot Student** (`200/mo`), `0 -> 10` credits (`$0.10 USD`).
- Stage 4 (`a54be2a -> ac9db55`): **GitHub Copilot Student**, `10 -> 54` credits (`+44`, `$0.44 USD`).
- Total Student spend: **`54 / 200` AI credits (`$0.54 USD`)**, `146` remaining.

## Defects Caught by Review
- **Stage 1 (`014931d -> 0750457`):** Fixed large Stage 1 state imports.
- **Stage 2 (`6117441 -> 01f341c -> 9335650 -> f14875f`):** Three fix commits for crane,
  planning, freeze, shared-slot, and plan-policy defects.
- **Stage 3 (`d802e73 -> bf55c0b -> 3978e92 -> 8b2f145`):** Reviewer task #11 caught 8
  defects (accumulated multi-package upgrade sets, duplicate upgrades, Wren freeze/yank
  filtering, continuing policy walks, oldest eligible target, Wren fallback persistence,
  imported-history `as_of` bounds, non-string range endpoints); 24/24 focused tests passed.
- **Stage 4 (`a54be2a -> ac9db55`):** Reviewer reproduced a `POST /plans` timeout
  (`day 13`, `slots 6`) twice from unbounded subset enumeration. Fix bounds search,
  prunes over-budget branches, caches repeated checks, and adds regressions (`+123/-18`).

## Final Isolated Check (`ac9db55e423f77cd3b01baa8e581f7858d98ba2b`)
Report: `exposure-stage4-review-20261220-ac9db55-retry-1849/report.json` (`4 min 35 s`,
`mode: isolated`, `highest_contiguous: 4`, `claimed_stage: 4`, `share: 1.0`, `0` leaks/fabrications):
Stage 1 `8/8` (`3.63s`), Stage 2 `12/12` (`24.04s`), Stage 3 `6/6` (`1.39s`), Stage 4 `6/6` (`119.77s`).

## Outages & Environment Notes
- Dec 19-20 internet outages interrupted Band Desktop reporting; each recovery used one
  neutral resume message naming only HEAD and open task IDs.
- A transient Stage 2 timeout happened while two seats ran bash concurrently; sequential retry passed.
