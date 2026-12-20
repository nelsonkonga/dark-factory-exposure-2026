# Dark Factory — Exposure Track (Stages 1–4)

Autonomous multi-agent run in **Band Desktop** (`expoqure-run-1`) for Starfield Buildathon 2026.

- **Participant:** Evrard Nelson Konga Kamdem (`nelsonkonga`)
- **Track:** `exposure` | **Stage reached (shipped checks):** Stage 4 (`ac9db55e423f77cd3b01baa8e581f7858d98ba2b`)
- **Seats (GitHub Copilot CLI `1.0.129`, model `auto`):** `Copilot Lead`, `Copilot Author`, `Copilot Reviewer`

## Layout
- `FACTORY.md`: setup, design choices, costs/time, human-message log, defects caught, outages.
- `mandates/`: generic task-agnostic mandates (`copilot-lead.md`, `copilot-author.md`, `copilot-reviewer.md`).
- `room.json`: unmodified Band export (`3,658` entries, `7` human messages).
- `usage.json`: `harness usage` output (`0` sessions; Copilot spend is in `FACTORY.md`).
- `stage-1/`..`stage-4/`: standalone Docker services (`7,886` lines total: `5,747` `app.py`, `2,139` `test_app.py`).
  Line counts (`app.py` / `test_app.py`): 1 (`852`/`229`), 2 (`1,221`/`397`), 3 (`1,607`/`651`), 4 (`2,067`/`862`).

## Verify (from `starfield-buildathon-2026`)
```sh
python3 -m harness check --track exposure <repo>
python3 -m harness run --track exposure --repo <repo> --all --mode isolated
```

Final isolated run on `ac9db55`: `8/8`, `12/12`, `6/6`, `6/6` (`highest_contiguous: 4`, `share: 1.0`, `0` leaks).
