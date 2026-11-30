---
name: regulatory-change-impact-brief
description: Build a read-only, evidence-backed Article 50 review draft from disclosed company sources and official legal routes.
---

# Regulatory Change Impact Brief

Use this skill to prepare a review-ready draft for Legal and Operations. The workflow does not give legal advice, activate controls, change approved deadlines, close incidents, send official responses, or write to a production calendar.

## Command

Runtime: Python 3.11+ using only the standard library. No credentials are accepted or persisted.

```sh
python3 regulatory-change-impact-brief/scripts/run_review.py \
  --manifest regulatory-change-impact-brief/references/source-manifest.json \
  --output deliverables
```

Every run retrieves each disclosed route, records the actual retrieval time separately from the assigned `2026-08-26` as-of date, preserves unsuccessful attempts, and writes seven snapshots plus the three draft artifacts. A retry receives a new run ID and archives the prior bundle under `deliverables/history/<old-run-id>/`.

## Evidence behavior

The command never treats a link, landing page, login page, anti-bot page, or hash alone as the requested source. It records `retrieved`, `unavailable`, `invalid`, `unverified`, or `stale`, and withholds dependent formal conclusions when a required binding source is not suitable. Missing or contradictory evidence remains unresolved with an owner and reason.

The final package is a draft. Proposed calendar events are `TENTATIVE`; undated actions are omitted from the calendar and explained in the register and brief. Stage 07 validates internal consistency, paths, and hashes; it is not human approval or publication.
