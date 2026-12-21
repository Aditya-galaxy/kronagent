#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-PolyForm-Noncommercial-1.0.0
# Copyright (c) 2026 Aditya Kumar, trading as Kronagent · https://kronagent.com
# Source-available, not open source. Commercial use requires a licence —
# see LICENSE or contact licensing@kronagent.com
"""
Build the public demo's state: the evaluation corpus, replayed once through
the real pipeline in dry-run.

    GEMINI_API_KEY=... python3 deploy/demo/build_state.py     # model-written triage
    python3 deploy/demo/build_state.py                         # deterministic triage only

Writes deploy/demo/state/: the audit log, the approval queue and the
allowlist, exactly as the pipeline left them. The demo image serves that
read-only and never calls a model, so a public page costs nothing per visit
and holds no API key.

The corpus (samples/eval_dataset.json) is synthetic: every finding is a
realistic sample, not a customer's. Its adversarial cases carry prompt
injections that try to redirect containment; the demo shows them failing.
The signing key the run creates is not copied: the demo shows verdicts, it
does not need to sign anything.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent / "state"
KEEP = ("kronagent_audit.jsonl", "kronagent_approvals.json", "kronagent_allowlist.json")


def main() -> int:
    corpus = json.loads((REPO / "samples" / "eval_dataset.json").read_text())
    with tempfile.TemporaryDirectory(prefix="kronagent-demo-") as tmp:
        state, replay_dir = Path(tmp) / "state", Path(tmp) / "replay"
        state.mkdir()
        replay_dir.mkdir()

        by_provider: dict[str, list] = {}
        for case in corpus:
            by_provider.setdefault(case["provider"], []).append(case["raw_event"])
        replay = []
        for provider, events in by_provider.items():
            path = replay_dir / f"{provider}.json"
            path.write_text(json.dumps(events))
            replay.append((provider, str(path)))

        # Everything the pipeline reads comes from this temporary state
        # directory, never from the developer's own files.
        for var in [v for v in os.environ if v.startswith("KRONAGENT_") and v.endswith("_PATH")]:
            del os.environ[var]
        os.environ.pop("KRONAGENT_SQS_QUEUE_URL", None)
        os.environ.pop("KRONAGENT_SLACK_BOT_TOKEN", None)
        os.environ.update(KRONAGENT_STATE_DIR=str(state), KRONAGENT_DRY_RUN="true",
                          KRONAGENT_KILL_SWITCH="false")

        sys.path.insert(0, str(REPO))
        import run_slice
        from kronagent.audit import AuditLog
        asyncio.run(run_slice.main(replay))

        ok, broken = AuditLog.verify(str(state / "kronagent_audit.jsonl"))
        if not ok:
            print(f"audit chain broken at line {broken}; not writing the demo state")
            return 1
        if OUT.exists():
            shutil.rmtree(OUT)
        OUT.mkdir()
        for name in KEEP:
            if (state / name).exists():
                shutil.copy2(state / name, OUT / name)

    records = AuditLog.read_records(str(OUT / "kronagent_audit.jsonl"))
    model = sum(1 for r in records if r.get("stage") == "triage"
                and not str(r.get("payload", {}).get("justification", "")).startswith("FALLBACK"))
    print(f"wrote {OUT}: {len(records)} audit records, {model} model-written triage verdicts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
