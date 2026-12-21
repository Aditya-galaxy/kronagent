# The live demo

A public, read-only copy of the console on sample findings, so someone can see
Kronagent work before installing anything.

- **What it shows:** the evaluation corpus (`samples/eval_dataset.json`, 41
  synthetic findings across AWS, Kubernetes, Azure, GCP, Cloudflare and
  on-prem) replayed once through the real pipeline in dry-run: triage, the
  policy decisions, the approval queue, and the hash-chained audit log. The
  adversarial cases carry prompt injections that try to redirect containment.
- **What it can't do:** change anything. `KRONAGENT_DEMO=true` refuses every
  request other than a read before any handler runs, so a click is neither
  honoured nor written to the audit log. The banner on the page says so.
- **What it costs:** nothing per visit. The state is built once, with real
  model triage, and baked into the image; the demo never calls a model and
  holds no API key. It scales to zero.

## Rebuild the state

The state is built locally and is not in git: `.gitignore` excludes audit
logs and approval stores everywhere, which is right for real deployments. So
build it before deploying from a fresh checkout.

```bash
GEMINI_API_KEY=... python3 deploy/demo/build_state.py
```

About 40 findings, a few model calls each. Without a key the triage is
deterministic (marked `FALLBACK` in the audit log), which works but shows
less.

## Deploy

The image builds on the released `ghcr.io/aditya-galaxy/kronagent` version
named in the Dockerfile, which must include demo mode (0.2.2 or later).

```bash
gcloud run deploy kronagent-demo --source deploy/demo --project kronagent \
  --region us-central1 --allow-unauthenticated --port 8080 \
  --min-instances 0 --max-instances 2 --memory 512Mi
```
