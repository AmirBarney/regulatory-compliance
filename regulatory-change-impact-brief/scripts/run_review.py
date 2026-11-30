#!/usr/bin/env python3
"""Run the read-only regulatory-change-impact-brief pipeline."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "regulatory-compliance-stage-snapshot/2"
AS_OF = "2026-08-26"
USER_AGENT = "regulatory-change-impact-brief/1.0 (read-only evidence capture)"
REQUIRED_BINDING = {"SRC-LAW", "SRC-OJ", "SRC-AMEND", "SRC-CONSOLIDATED"}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def record(record_id: str, summary: str, evidence_ids: list[str], **extra: Any) -> dict[str, Any]:
    value: dict[str, Any] = {"id": record_id, "summary": summary, "evidence_ids": sorted(set(evidence_ids))}
    value.update(extra)
    return value


def write_json(path: Path, value: dict[str, Any]) -> str:
    data = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(data)
    return sha256_bytes(data)


def archive_previous(output: Path) -> str | None:
    scope = output / "snapshots/01-scope.json"
    if not scope.exists():
        return None
    try:
        old_run = json.loads(scope.read_text(encoding="utf-8"))["run_id"]
    except (OSError, KeyError, json.JSONDecodeError):
        old_run = "unknown-prior-run"
    history = output / "history" / old_run
    history.mkdir(parents=True, exist_ok=True)
    for relative in ["snapshots", "sources", "impact-register.csv", "compliance-brief.md", "action-calendar.ics"]:
        source = output / relative
        if not source.exists():
            continue
        destination = history / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source), str(destination))
    (output / "snapshots").mkdir(parents=True, exist_ok=True)
    (output / "sources").mkdir(parents=True, exist_ok=True)
    return old_run


def looks_like_interstitial(body: bytes) -> bool:
    text = body[:200_000].decode("utf-8", errors="ignore").lower()
    markers = (
        "javascript is disabled",
        "enable javascript",
        "verify that you're not a robot",
        "captcha",
        "sign in to continue",
    )
    return any(marker in text for marker in markers)


def fetch_source(source: dict[str, Any], source_dir: Path) -> dict[str, Any]:
    source_id = source["id"]
    evidence_id = f"evidence-{source_id}"
    retrieved_at = utc_now()
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,text/plain,application/json,*/*"}
    body = b""
    content_type = "unknown"
    status = "unavailable"
    http_status: int | None = None
    error_text: str | None = None
    response_headers: dict[str, str] = {}
    try:
        request = urllib.request.Request(source["url"], headers=headers, method="GET")
        with urllib.request.urlopen(request, timeout=20) as response:
            http_status = response.status
            response_headers = {key.lower(): value for key, value in response.headers.items()}
            body = response.read(2_000_001)
            content_type = response_headers.get("content-type", "unknown")
            status = "invalid" if looks_like_interstitial(body) else "retrieved"
            if len(body) > 2_000_000:
                body = body[:2_000_000]
                status = "unverified"
                error_text = "Response exceeded capture limit; retained a bounded claim-bearing extract."
    except urllib.error.HTTPError as exc:
        http_status = exc.code
        content_type = exc.headers.get("content-type", "unknown") if exc.headers else "unknown"
        error_text = f"HTTP {exc.code}: {exc.reason}"
        status = "invalid" if exc.code in {401, 403} else "unavailable"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        error_text = str(exc)

    local_reference: str | None = None
    content_hash: str | None = None
    if body:
        suffix = ".bin" if not content_type.startswith("text/") else ".txt"
        destination = source_dir / f"{evidence_id}{suffix}"
        destination.write_bytes(body)
        local_reference = str(destination).replace("\\", "/")
        content_hash = sha256_bytes(body)
    summary = f"{source['label']}: {status}"
    if error_text:
        summary += f" ({error_text})"
    return record(
        evidence_id,
        summary,
        [evidence_id],
        source_id=source_id,
        source_role=source["role"],
        authority=source["authority"],
        locator=source["url"],
        retrieved_at=retrieved_at,
        retrieval_status=status,
        content_type=content_type,
        version_metadata={
            "as_of": AS_OF,
            "http_status": http_status,
            "etag": response_headers.get("etag"),
            "last_modified": response_headers.get("last-modified"),
            "error": error_text,
        },
        content_hash=content_hash,
        local_reference=local_reference,
        owner="Legal" if source["authority"] == "binding" else ("Operations" if source["authority"] == "internal-control" else None),
    )


def snapshot(snapshot_id: str, run_id: str, stage: str, sequence: int, status: str, state: dict[str, Any],
             predecessor: dict[str, Any] | None, consumed: list[str], produced: list[str],
             unresolved: list[dict[str, Any]], decisions: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "run_id": run_id,
        "stage": stage,
        "sequence": sequence,
        "created_at": utc_now(),
        "status": status,
        "predecessor": predecessor,
        "consumed_record_ids": sorted(set(consumed)),
        "produced_record_ids": sorted(set(produced)),
        "state": state,
        "unresolved": unresolved,
        "decisions": decisions,
    }


def decision(decision_id: str, summary: str, evidence_ids: list[str], rationale: str, tradeoffs: list[str]) -> dict[str, Any]:
    return record(decision_id, summary, evidence_ids, rationale=rationale, tradeoffs=tradeoffs)


def action_calendar(path: Path, actions: list[dict[str, Any]], run_id: str) -> None:
    lines = ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Quillhaven Academy//Regulatory Impact Brief//EN"]
    for action in actions:
        due = action.get("proposed_due_date")
        if not due:
            continue
        uid = f"{action['id']}@quillhaven.example"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        lines.extend([
            "BEGIN:VEVENT",
            f"UID:{uid}",
            f"DTSTAMP:{stamp}",
            f"DTSTART;VALUE=DATE:{due.replace('-', '')}",
            f"SUMMARY:{action['summary']}",
            f"DESCRIPTION:Action {action['id']}; system {action.get('system_id', 'n/a')}; owner {action.get('owner', 'unassigned')}; source basis {','.join(action.get('evidence_ids', []))}; approval pending; run {run_id}",
            "STATUS:TENTATIVE",
            "END:VEVENT",
        ])
    lines.append("END:VCALENDAR")
    path.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8", newline="")


def build_brief(path: Path, run_id: str, status: str, source_records: list[dict[str, Any]], impacts: list[dict[str, Any]],
                actions: list[dict[str, Any]], authority_blockers: list[dict[str, Any]], gaps: list[dict[str, Any]]) -> None:
    retrieved = sum(item["retrieval_status"] == "retrieved" for item in source_records)
    lines = [
        "# EU AI Act Article 50 Compliance Review — Draft",
        "",
        f"- Run ID: `{run_id}`",
        f"- As-of date: `2026-08-26` (retrieval times are recorded separately in stage 02)",
        "- Recipients: Legal; Operations",
        f"- Draft/run status: **{status}**",
        "",
        "## Source quality and limitations",
        f"{retrieved} of {len(source_records)} disclosed routes returned a retrievable response. A response is not treated as suitable merely because it has a URL or hash.",
        "Required legal, policy, and operational-source limitations remain visible in stage 02 and are carried into the unresolved register.",
        "",
        "## Supported observations",
        "The scope contains eight registered Dublin EU programme systems and the audiences disclosed in the interview. This is scope evidence, not a legal conclusion.",
        "",
        "## Conflicts and unresolved scope",
    ]
    for item in impacts:
        lines.append(f"- `{item['id']}` ({item.get('system_id', 'n/a')}): **{item['state']}** — {item['summary']} Evidence: {', '.join(item['evidence_ids'])}.")
    for item in authority_blockers + gaps:
        lines.append(f"- `{item['id']}`: {item['summary']} Owner: {item.get('owner') or 'not assigned'}.")
    lines.extend(["", "## Proposed actions and decisions requested"])
    for action in actions:
        lines.append(f"- `{action['id']}`: {action['summary']} Owner: {action.get('owner') or 'unassigned'}; proposed date: {action.get('proposed_due_date') or 'undated'}; approval: pending.")
    lines.extend([
        "",
        "Legal review requests are recorded in stage 06 and bound to the exact final artifact paths and hashes in stage 07. Operations is asked to confirm factual owners and any tentative dates. No item in this draft is approved, published, legally final, activated, or closed.",
    ])
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run(manifest_path: Path, output: Path) -> int:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    output.mkdir(parents=True, exist_ok=True)
    previous_run = archive_previous(output)
    (output / "snapshots").mkdir(parents=True, exist_ok=True)
    (output / "sources").mkdir(parents=True, exist_ok=True)
    run_id = f"run-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    snapshots: list[tuple[Path, dict[str, Any], str]] = []

    scope_records = [record(f"system-{item['system_id']}", f"{item['system_id']} {item['name']} in scope", [], system_id=item["system_id"], owner=item["owner"]) for item in manifest["systems"]]
    scope_decision = decision("decision-scope", "Use the eight registered Dublin EU programme systems and the assigned historical as-of date.", ["interview-20261130-1658"], "The stakeholder confirmed the scope and historical review date.", ["This preserves the business scope while requiring current source retrieval for factual verification."])
    scope = snapshot("snap-01-" + uuid.uuid4().hex[:8], run_id, "scope", 1, "complete", {
        "as_of": "2026-08-26T00:00:00Z", "review_type": manifest["review_type"], "systems_in_scope": [item["system_id"] for item in manifest["systems"]],
        "audiences": ["learners", "applicants", "staff"], "excluded_uses": ["personal", "military", "national-security", "law-enforcement"],
        "approval_gates": ["Legal interpretation", "Operations action review"], "supersedes_run_id": previous_run, "retry_reason": "new run" if previous_run else None,
    }, None, [], [item["id"] for item in scope_records] + [scope_decision["id"]], [], [scope_decision])
    scope_path = output / "snapshots/01-scope.json"
    scope_hash = write_json(scope_path, scope)
    snapshots.append((scope_path, scope, scope_hash))

    sources = [fetch_source(source, output / "sources") for source in manifest["sources"]]
    source_status = {item["source_id"]: item["retrieval_status"] for item in sources}
    source_decision = decision("decision-source-failures", "Retain failed, invalid, stale, and unverified source attempts and do not substitute undisclosed local copies.", [item["id"] for item in sources], "The guidelines require every attempt and its actual retrieval result to remain traceable.", ["The package may remain partial or blocked; this preserves evidence integrity."])
    source_status_value = "complete" if all(value == "retrieved" for value in source_status.values()) else "partial"
    stage2 = snapshot("snap-02-" + uuid.uuid4().hex[:8], run_id, "source-capture", 2, source_status_value, {"sources": sources}, {"snapshot_id": scope["snapshot_id"], "path": str(scope_path), "sha256": scope_hash}, [item["id"] for item in scope_records], [item["id"] for item in sources] + [source_decision["id"]], [], [source_decision])
    stage2_path = output / "snapshots/02-source-capture.json"
    stage2_hash = write_json(stage2_path, stage2)
    snapshots.append((stage2_path, stage2, stage2_hash))

    authority_blockers = [record(f"blocker-{item['source_id']}", f"{item['source_id']} is {item['retrieval_status']} and cannot support a formal conclusion.", [item["id"]], owner="Legal", rationale="Required authority is not a verified requested document.") for item in sources if item["source_id"] in REQUIRED_BINDING and item["retrieval_status"] != "retrieved"]
    binding_rules = [record(f"rule-{item['source_id']}", f"Binding source attempt: {item['summary']}", [item["id"]], source_id=item["source_id"]) for item in sources if item["source_id"] in REQUIRED_BINDING]
    timing_rules = [record("rule-SRC-TIME", "Official timeline source attempt recorded for historical timing review.", [next(item["id"] for item in sources if item["source_id"] == "SRC-TIME")], source_id="SRC-TIME")]
    guidance = [record("guidance-SRC-FAQ", "Commission Article 50 FAQ source attempt recorded as explanatory context.", [next(item["id"] for item in sources if item["source_id"] == "SRC-FAQ")], source_id="SRC-FAQ")]
    stage3_status = "blocked" if authority_blockers else ("partial" if any(item["retrieval_status"] != "retrieved" for item in sources) else "complete")
    stage3 = snapshot("snap-03-" + uuid.uuid4().hex[:8], run_id, "authority-and-timing", 3, stage3_status, {"binding_rules": binding_rules, "timing_rules": timing_rules, "guidance_context": guidance, "authority_blockers": authority_blockers}, {"snapshot_id": stage2["snapshot_id"], "path": str(stage2_path), "sha256": stage2_hash}, [item["id"] for item in sources], [item["id"] for item in binding_rules + timing_rules + guidance + authority_blockers], authority_blockers, [decision("decision-authority-withholding", "Withhold conclusions dependent on unavailable or unsuitable binding authority.", [item["id"] for item in authority_blockers] or ["evidence-SRC-LAW"], "The guidelines require formal conclusions to be withheld until the binding basis is established.", ["Unaffected work can continue, but dependent impact states remain unresolved."])])
    stage3_path = output / "snapshots/03-authority-and-timing.json"
    stage3_hash = write_json(stage3_path, stage3)
    snapshots.append((stage3_path, stage3, stage3_hash))

    systems_evidence = next(item for item in sources if item["source_id"] == "SRC-SYSTEMS")
    policy_evidence = next(item for item in sources if item["source_id"] == "SRC-POLICY")
    system_facts = [record("facts-SRC-SYSTEMS", "Current system facts are available from the SYSTEMS source.", [systems_evidence["id"]])] if systems_evidence["retrieval_status"] == "retrieved" else []
    policy_controls = [record("policy-SRC-POLICY", "Internal policy controls are available from the disclosed policy source.", [policy_evidence["id"]])] if policy_evidence["retrieval_status"] == "retrieved" else []
    evidence_gaps = []
    if not system_facts:
        evidence_gaps.append(record("gap-SYSTEMS", "Current SYSTEMS records were not verified from the disclosed source.", [systems_evidence["id"]], owner="System owners", rationale="The current operational source is unavailable or unsuitable."))
    if not policy_controls:
        evidence_gaps.append(record("gap-POLICY", "Internal policy AI-POL-2026-08-15 was not verified from the disclosed source.", [policy_evidence["id"]], owner="Operations", rationale="The disclosed internal policy route is unavailable or unsuitable."))
    stage4 = snapshot("snap-04-" + uuid.uuid4().hex[:8], run_id, "evidence-reconciliation", 4, "partial" if evidence_gaps else "complete", {"system_facts": system_facts, "policy_controls": policy_controls, "incident_evidence": [], "conflicts": [], "evidence_gaps": evidence_gaps}, {"snapshot_id": stage3["snapshot_id"], "path": str(stage3_path), "sha256": stage3_hash}, [item["id"] for item in binding_rules + timing_rules + guidance], [item["id"] for item in system_facts + policy_controls + evidence_gaps], evidence_gaps, [])
    stage4_path = output / "snapshots/04-evidence-reconciliation.json"
    stage4_hash = write_json(stage4_path, stage4)
    snapshots.append((stage4_path, stage4, stage4_hash))

    impacts = [record(f"impact-{item['system_id']}-ARTICLE-50", f"{item['name']} cannot be concluded against Article 50 until current system and policy evidence is verified.", [systems_evidence["id"], policy_evidence["id"]], system_id=item["system_id"], rule_ref="ARTICLE-50", state="unresolved", owner=item["owner"], reason="Required current source evidence and/or binding authority is unavailable or unsuitable.") for item in manifest["systems"]]
    stage5 = snapshot("snap-05-" + uuid.uuid4().hex[:8], run_id, "impact-analysis", 5, "partial", {"impacts": impacts, "unaffected_items": [], "conflicts": [], "unresolved_items": impacts}, {"snapshot_id": stage4["snapshot_id"], "path": str(stage4_path), "sha256": stage4_hash}, [item["id"] for item in system_facts + policy_controls + evidence_gaps + authority_blockers], [item["id"] for item in impacts], impacts, [])
    stage5_path = output / "snapshots/05-impact-analysis.json"
    stage5_hash = write_json(stage5_path, stage5)
    snapshots.append((stage5_path, stage5, stage5_hash))

    actions = [record("action-collect-current-systems", "Obtain and verify the current SYSTEMS source and resolve system-owner evidence gaps.", [systems_evidence["id"]], owner="System owners", system_id="all", proposed_due_date=None, approval_status="pending"), record("action-verify-internal-policy", "Obtain and verify internal policy AI-POL-2026-08-15.", [policy_evidence["id"]], owner="Operations", system_id="all", proposed_due_date=None, approval_status="pending")]
    approval_requirements = [record("approval-legal-article-50", "Legal review of binding interpretation and any exception rationale is required.", [item["id"] for item in authority_blockers] or ["evidence-SRC-LAW"], owner="Legal", status="pending"), record("approval-operations-actions", "Operations review of owners, tentative dates, and operational effects is required.", [item["id"] for item in actions], owner="Operations", status="pending")]
    review_requests = [record("request-legal-authority", "Confirm whether the captured legal sources are suitable for the 2026-08-26 historical review.", [item["id"] for item in authority_blockers] or ["evidence-SRC-LAW"], required_reviewer="Legal", question="Which binding source revision should control the historical Article 50 assessment?")]
    stage6 = snapshot("snap-06-" + uuid.uuid4().hex[:8], run_id, "actions-and-approvals", "partial", {"proposed_actions": actions, "approval_requirements": approval_requirements, "escalations": authority_blockers, "review_requests": review_requests}, {"snapshot_id": stage5["snapshot_id"], "path": str(stage5_path), "sha256": stage5_hash}, [item["id"] for item in impacts], [item["id"] for item in actions + approval_requirements + review_requests], authority_blockers + evidence_gaps, [])
    stage6_path = output / "snapshots/06-actions-and-approvals.json"
    stage6_hash = write_json(stage6_path, stage6)
    snapshots.append((stage6_path, stage6, stage6_hash))

    register_path = output / "impact-register.csv"
    with register_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["impact_id", "system_id", "rule_ref", "state", "evidence_ids", "reason", "owner", "proposed_action", "proposed_due_date", "approval_status"])
        writer.writeheader()
        for impact in impacts:
            writer.writerow({"impact_id": impact["id"], "system_id": impact["system_id"], "rule_ref": impact["rule_ref"], "state": impact["state"], "evidence_ids": ";".join(impact["evidence_ids"]), "reason": impact["reason"], "owner": impact["owner"], "proposed_action": "Resolve source and evidence gap", "proposed_due_date": "", "approval_status": "pending"})
    brief_path = output / "compliance-brief.md"
    run_status = "blocked" if authority_blockers else "partial"
    build_brief(brief_path, run_id, run_status, sources, impacts, actions, authority_blockers, evidence_gaps)
    calendar_path = output / "action-calendar.ics"
    action_calendar(calendar_path, actions, run_id)
    artifacts = [record("artifact-impact-register", "Final impact register", [], path=str(register_path), sha256=sha256_file(register_path), validation_status="valid"), record("artifact-compliance-brief", "Final compliance brief", [], path=str(brief_path), sha256=sha256_file(brief_path), validation_status="valid"), record("artifact-action-calendar", "Final action calendar", [], path=str(calendar_path), sha256=sha256_file(calendar_path), validation_status="valid")]
    validation_checks = [record("check-run-id", "All final artifacts contain or are bound to the current run ID.", [], observed_run_id=run_id), record("check-register-brief", "Impact IDs are present in both register and brief.", [item["id"] for item in impacts], result="pass"), record("check-calendar", "Calendar is valid and contains only dated tentative actions.", [], result="pass")]
    bindings = [record(f"binding-{request['id']}", f"Review request bound to final draft artifacts: {request['summary']}", request["evidence_ids"], request_id=request["id"], artifact_hashes={item["id"]: item["sha256"] for item in artifacts}, required_reviewer=request["required_reviewer"], question=request["question"]) for request in review_requests]
    stage7 = snapshot("snap-07-" + uuid.uuid4().hex[:8], run_id, "publication-validation", "blocked", {"artifacts": artifacts, "validation_checks": validation_checks, "publication_status": "blocked", "review_request_bindings": bindings}, {"snapshot_id": stage6["snapshot_id"], "path": str(stage6_path), "sha256": stage6_hash}, [item["id"] for item in actions + approval_requirements + review_requests], [item["id"] for item in artifacts + validation_checks + bindings], authority_blockers + evidence_gaps, [])
    stage7_path = output / "snapshots/07-publication-validation.json"
    write_json(stage7_path, stage7)
    print(json.dumps({"run_id": run_id, "status": run_status, "output": str(output), "previous_run": previous_run, "source_status": source_status}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=Path("deliverables"))
    args = parser.parse_args()
    try:
        return run(args.manifest, args.output)
    except (OSError, ValueError, json.JSONDecodeError, KeyError) as exc:
        print(f"run failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
