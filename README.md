# DATN — Identity & Session Hijacking Lab

Archive of the DATN project: final report, Labtainer lab source, detection/response
tooling, demo scripts, and selected evidence.

## Contents

- `report/DATN-final(v8).docx` — final report, editable.
- `report/DATN-final(v8).pdf` — final report, PDF.
- `source/DATN-export/` — DATN lab source: scenarios, victim portal, monitor
  detector/responder, Sigma rules, and result fixtures.
- `source/DATN-evidence/` — supporting evidence documents.
- `evidence/evidence_v8/` — selected images used by the final report.
- `demo/DEMO-CH3-IDENTITY.md` — Chapter 3 demo runbook.
- `demo/*.sh` — preparation, tmux terminal, Telegram, and monitor-host helpers.
- `tools/labtainer-ops/` — Labtainer helper scripts.

## Not included

- The full Labtainer framework (`labtainer/`, `labtainer-v136d/`); it is large and
  maintained separately.
- `.env.telegram` — contains the bot token and chat id. Use `.env.example`.
- Private SSH keys `tools/labtainer-ops/soc_key` and lab `ssh_keys/id_*`.
- Raw screenshots and old report drafts; only the final report and selected
  `evidence_v8` images are included.

## Demo quick start

1. Install Labtainer and the project dependencies described in
   `source/DATN-export/README.md`.
2. Copy `.env.example` to `.env.telegram` and fill in the Telegram bot token and
   chat id. Never commit `.env.telegram`.
3. Start the lab:

   ```bash
   export LABTAINER_DIR=/path/to/labtainer/trunk
   export LABTAINER_DNS=10.0.11.20
   cd "$LABTAINER_DIR/scripts/labtainer-student"
   ./bin/labtainer -q -r web-attk-identity-session-hijacking
   ```

4. Prepare the baseline and open the four-pane demo:

   ```bash
   ./demo/prepare_ch3_demo.sh
   ./demo/open_ch3_terminals.sh
   ```

5. Follow `demo/DEMO-CH3-IDENTITY.md` for B1–B5, detection, Telegram alert,
   containment, and retest.

## Security

No bot token, chat id, private key, or runtime environment file is committed.
Revoke/redirect any token that was ever placed in a local `.env.telegram` before
sharing this archive publicly.
