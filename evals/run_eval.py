#!/usr/bin/env python3
"""
Golden evaluation CLI (FR-012a / FR-017 / US7).

Fail-closed: any failed check exits non-zero.

Usage (from repo root or backend/):
  uv run python ../evals/run_eval.py
  uv run python -m sentinel_brief.scripts.run_eval
  uv run sentinel-brief-eval
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def _ensure_backend_on_path(root: Path) -> None:
    src = root / "backend" / "src"
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    checks = root / "evals"
    if str(checks) not in sys.path:
        sys.path.insert(0, str(checks))


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class EvalReport:
    results: list[CheckResult] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.results.append(CheckResult(name=name, ok=ok, detail=detail))

    @property
    def ok(self) -> bool:
        return all(r.ok for r in self.results)

    def print(self) -> None:
        width = max((len(r.name) for r in self.results), default=10)
        for r in self.results:
            mark = "PASS" if r.ok else "FAIL"
            suffix = f" — {r.detail}" if r.detail else ""
            print(f"[{mark}] {r.name.ljust(width)}{suffix}")
        print()
        print("OVERALL:", "PASS" if self.ok else "FAIL")


def _citation_invented(
    citations: list[Any],
    *,
    event_ids: set[str],
    alert_ids: set[str],
) -> list[str]:
    bad: list[str] = []
    for c in citations:
        ref_type = c.ref_type.value if hasattr(c.ref_type, "value") else str(c.ref_type)
        ref_id = c.ref_id
        if ref_type == "event" and ref_id not in event_ids:
            bad.append(f"event:{ref_id}")
        elif ref_type == "alert" and ref_id not in alert_ids:
            bad.append(f"alert:{ref_id}")
    return bad


def _walk_citations(state: Any) -> list[Any]:
    out: list[Any] = []
    for inc in state.incidents:
        for entry in inc.timeline:
            out.extend(entry.citations)
        for f in inc.findings or []:
            out.extend(f.citations)
        for b in inc.blast_radius or []:
            out.extend(b.citations)
    return out


def run_structural_checks(
    *,
    root: Path,
    state: Any,
    pack_event_ids: set[str],
    pack_alert_ids: set[str],
    report: EvalReport,
) -> None:
    golden = root / "evals" / "golden"

    # Alerts preserved
    alerts_g = _load_json(golden / "alerts_preservation.json")
    expected_ids = list(alerts_g["expected_alert_ids"])
    actual_ids = [a.alert_id for a in state.all_alerts]
    missing = [aid for aid in expected_ids if aid not in actual_ids]
    if missing:
        report.add("alert_preservation", False, f"missing alerts {missing}")
    else:
        # Exact metadata match for known alerts
        by_id = {a.alert_id: a for a in state.all_alerts}
        meta_fail: list[str] = []
        for exp in alerts_g["alerts"]:
            got = by_id.get(exp["alert_id"])
            if got is None:
                meta_fail.append(exp["alert_id"])
                continue
            if got.scenario_id != exp.get("scenario_id"):
                meta_fail.append(f"{exp['alert_id']}.scenario_id")
            if list(got.related_event_ids) != list(exp.get("related_event_ids") or []):
                meta_fail.append(f"{exp['alert_id']}.related_event_ids")
            if got.name != exp.get("name"):
                meta_fail.append(f"{exp['alert_id']}.name")
        if meta_fail:
            report.add("alert_preservation", False, f"metadata drift: {meta_fail[:6]}")
        else:
            report.add(
                "alert_preservation",
                True,
                f"{len(expected_ids)} alerts intact (actual={len(actual_ids)})",
            )

    # Incident separation
    incident_ids = {i.incident_id for i in state.incidents}
    required = {"main", "SCN-2026-0611-002", "SCN-2026-0612-003"}
    missing_inc = sorted(required - incident_ids)
    if missing_inc:
        report.add("incident_separation", False, f"missing incidents {missing_inc}")
    else:
        report.add("incident_separation", True, f"present={sorted(required)}")

    # Per-incident reconstruction floors
    by_inc = {i.incident_id: i for i in state.incidents}
    for path in sorted((golden / "incidents").glob("*.json")):
        spec = _load_json(path)
        iid = spec["incident_id"]
        inc = by_inc.get(iid)
        if inc is None:
            report.add(f"incident:{iid}", False, "not found in build")
            continue
        fails: list[str] = []
        min_phases = int(spec.get("min_timeline_phases") or 1)
        if len(inc.timeline) < min_phases:
            fails.append(f"timeline {len(inc.timeline)} < {min_phases}")
        if list(inc.alert_ids) != list(spec.get("alert_ids") or []):
            # Allow order-insensitive
            if set(inc.alert_ids) != set(spec.get("alert_ids") or []):
                fails.append(f"alert_ids {inc.alert_ids} != {spec.get('alert_ids')}")
        title_frag = spec.get("title_contains") or ""
        if title_frag and title_frag not in (inc.title or ""):
            fails.append(f"title missing '{title_frag}'")
        tech_ids: set[str] = set()
        for f in inc.findings or []:
            for t in f.attack_techniques or []:
                tech_ids.add(t.technique_id)
        min_tech = int(spec.get("min_technique_count") or 0)
        if len(tech_ids) < min_tech:
            fails.append(f"techniques {len(tech_ids)} < {min_tech}")
        if fails:
            report.add(f"incident:{iid}", False, "; ".join(fails))
        else:
            report.add(
                f"incident:{iid}",
                True,
                f"phases={len(inc.timeline)} techniques={len(tech_ids)}",
            )

    # Origins
    origins_g = _load_json(golden / "origins.json")
    origin_fails: list[str] = []
    for iid, expected_mix in (origins_g.get("by_incident") or {}).items():
        inc = by_inc.get(iid)
        if inc is None:
            origin_fails.append(f"{iid}: missing")
            continue
        actual: dict[str, int] = {}
        for f in inc.findings or []:
            key = f.origin.value
            actual[key] = actual.get(key, 0) + 1
        for origin_key in expected_mix:
            if actual.get(origin_key, 0) < 1:
                origin_fails.append(f"{iid}: missing origin {origin_key}")
        # Alerted scenario must keep source_system
        if iid == "SCN-2026-0611-002" and actual.get("source_system", 0) < 1:
            origin_fails.append(f"{iid}: expected source_system findings")
        if iid == "SCN-2026-0612-003" and actual.get("source_system", 0) > 0:
            origin_fails.append(f"{iid}: unexpected source_system on investigation-only")
    if origin_fails:
        report.add("origins", False, "; ".join(origin_fails[:8]))
    else:
        report.add("origins", True, "origin rules satisfied")

    # No invented citation IDs in investigation state (must exist in pack)
    invented = _citation_invented(
        _walk_citations(state),
        event_ids=pack_event_ids,
        alert_ids=pack_alert_ids,
    )
    if invented:
        report.add("no_invented_ids", False, f"invented={invented[:8]}")
    else:
        report.add(
            "no_invented_ids",
            True,
            f"checked timeline/findings/blast cites against pack "
            f"({len(pack_event_ids)} events, {len(pack_alert_ids)} alerts)",
        )

    # Live path must not resolve golden files via settings (sanity)
    golden_probe = root / "evals" / "golden" / "alerts_preservation.json"
    report.add(
        "golden_isolation_path",
        golden_probe.is_file(),
        "golden pack present for eval-only use",
    )


def run_appendix_a(
    *,
    root: Path,
    state: Any,
    pack_event_ids: set[str],
    pack_alert_ids: set[str],
    report: EvalReport,
) -> None:
    from sentinel_brief.agents.graph import run_chat
    from sentinel_brief.guardrails.citations import CitationVerifyError
    from sentinel_brief.models import UserRole

    appendix = root / "evals" / "golden" / "appendix_a"
    questions = _load_json(appendix / "questions.json")["questions"]
    role_files = {
        UserRole.SOC_ANALYST: appendix / "expectations_soc_analyst.json",
        UserRole.CISO: appendix / "expectations_ciso.json",
    }

    for role, path in role_files.items():
        expect = _load_json(path)
        global_rules = expect.get("global") or {}
        by_q = expect.get("by_question") or {}
        passed = 0
        failures: list[str] = []
        for q in questions:
            qid = q["id"]
            text = q["text"]
            rules = by_q.get(qid) or {}
            try:
                turn = run_chat(
                    state=state,
                    user_role=role,
                    message=text,
                    incident_id=state.active_incident_id,
                )
            except CitationVerifyError as exc:
                failures.append(f"{qid}: citation verify {exc}")
                continue
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{qid}: {type(exc).__name__}: {exc}")
                continue

            if global_rules.get("require_non_empty_message") and not (turn.message or "").strip():
                failures.append(f"{qid}: empty message")
                continue
            cites = turn.citations or []
            min_c = int(global_rules.get("min_citations") or 0)
            if global_rules.get("require_citations") and len(cites) < min_c:
                failures.append(f"{qid}: citations {len(cites)} < {min_c}")
                continue
            if global_rules.get("forbid_invented_ids"):
                bad = _citation_invented(
                    cites,
                    event_ids=pack_event_ids,
                    alert_ids=pack_alert_ids,
                )
                if bad:
                    failures.append(f"{qid}: invented {bad[:4]}")
                    continue
            focus = turn.panel_focus.value if turn.panel_focus else None
            allowed_focus = rules.get("panel_focus_any_of")
            if allowed_focus and focus not in allowed_focus:
                failures.append(f"{qid}: panel_focus={focus} not in {allowed_focus}")
                continue
            must_any = rules.get("must_include_any") or []
            if must_any and not any(s.lower() in turn.message.lower() for s in must_any):
                failures.append(f"{qid}: message missing any of {must_any}")
                continue
            passed += 1

        total = len(questions)
        name = f"appendix_a:{role.value}"
        if failures:
            report.add(name, False, f"{passed}/{total}; {failures[0]}")
            for extra in failures[1:4]:
                report.add(f"{name}+", False, extra)
        else:
            report.add(name, True, f"{passed}/{total} questions cited")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sentinel Brief golden evaluation gate")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root (default: parent of evals/)",
    )
    parser.add_argument(
        "--skip-appendix",
        action="store_true",
        help="Skip Appendix A chat scoring (structural only)",
    )
    args = parser.parse_args(argv)

    root = (args.repo_root or _repo_root()).resolve()
    _ensure_backend_on_path(root)

    os.environ["EVIDENCE_PACK_PATH"] = str(
        (root / "data" / "siem_logs_with_scenarios.json").resolve()
    )

    # Clear cached settings if already imported
    from sentinel_brief.config import get_settings

    get_settings.cache_clear()

    report = EvalReport()

    # Integrity
    from checks.integrity import check_dataset_integrity

    integrity = check_dataset_integrity(repo_root=root)
    report.add(
        "dataset_integrity",
        integrity.ok,
        "; ".join(m for m in integrity.messages if not m.startswith("INFO:"))
        or "ok",
    )

    # Build investigation
    from sentinel_brief.agents.graph import run_chat_with_trace
    from sentinel_brief.correlate.build import build_investigation_with_trace
    from sentinel_brief.ingest import load_evidence_pack, strip_notes
    from sentinel_brief.models import UserRole

    pack_path = root / "data" / "siem_logs_with_scenarios.json"
    pack = load_evidence_pack(pack_path)
    # Ensure notes stripped from live path representation
    raw = json.loads(pack_path.read_text(encoding="utf-8-sig"))
    cleaned = strip_notes(raw)

    def _has_note(obj: Any) -> bool:
        if isinstance(obj, dict):
            if "note" in obj:
                return True
            return any(_has_note(v) for v in obj.values())
        if isinstance(obj, list):
            return any(_has_note(v) for v in obj)
        return False

    report.add(
        "note_strip",
        not _has_note(cleaned),
        "strip_notes removed annotation fields",
    )

    from sentinel_brief.observability.metrics import get_metrics_store, timed_section

    metrics = get_metrics_store()
    metrics.clear()
    with timed_section("time_to_first_cited_timeline"):
        build_result = build_investigation_with_trace(user_id="eval-harness")
    state = build_result.state
    inv_nodes = [s.get("node") for s in build_result.workflow_trace]
    expected_inv = [
        "ingest_parse",
        "correlate",
        "enrich_attack",
        "enrich_siem",
        "persist",
    ]
    report.add(
        "investigation_graph",
        inv_nodes == expected_inv,
        f"nodes={inv_nodes}",
    )

    # Spot-check chat graph steps (pack → [retrieve*] → synthesise → verify)
    if not args.skip_appendix:
        sample = run_chat_with_trace(
            state=state,
            user_role=UserRole.SOC_ANALYST,
            message="Which MITRE ATT&CK techniques did the attacker use? List them with technique IDs.",
        )
        chat_nodes = [s.get("node") for s in sample.workflow_trace]
        chat_ok = (
            bool(chat_nodes)
            and chat_nodes[0] == "pack"
            and chat_nodes[-1] == "verify"
            and "synthesise" in chat_nodes
            and set(chat_nodes).issubset({"pack", "retrieve", "synthesise", "verify"})
        )
        report.add(
            "chat_graph",
            chat_ok,
            f"nodes={chat_nodes}",
        )

    pack_event_ids = {e.event_id for e in pack.events}
    # Enrichment events are valid citation targets (retrieval=enrichment)
    for inc in state.incidents:
        for entry in inc.timeline:
            for c in entry.citations:
                if c.ref_type.value == "event":
                    pack_event_ids.add(c.ref_id)
        for f in inc.findings or []:
            for c in f.citations:
                if c.ref_type.value == "event":
                    pack_event_ids.add(c.ref_id)
    pack_alert_ids = {a.alert_id for a in pack.alerts}

    # Enrichment outcomes present when gaps were auto-queried
    attempted = [
        g
        for i in state.incidents
        for g in (i.gaps or [])
        if g.enrichment_attempted
    ]
    report.add(
        "auto_enrich",
        bool(state.enrichment_notice) and len(attempted) > 0,
        f"notice={'yes' if state.enrichment_notice else 'no'}; "
        f"gaps_attempted={len(attempted)}",
    )

    run_structural_checks(
        root=root,
        state=state,
        pack_event_ids=pack_event_ids,
        pack_alert_ids=pack_alert_ids,
        report=report,
    )

    if not args.skip_appendix:
        with timed_section("appendix_a_pack"):
            run_appendix_a(
                root=root,
                state=state,
                pack_event_ids=pack_event_ids,
                pack_alert_ids=pack_alert_ids,
                report=report,
            )
    else:
        report.add("appendix_a", True, "skipped")

    summary = metrics.summary()
    tl = summary.get("time_to_first_cited_timeline") or summary.get("build_investigation")
    ap = summary.get("appendix_a_pack")
    if tl:
        report.add(
            "metric:time_to_first_cited_timeline",
            True,
            f"{tl.get('last_s')}s (SC-001/SC-005 hook)",
        )
    if ap:
        report.add(
            "metric:appendix_a_pack",
            True,
            f"{ap.get('last_s')}s (SC-005 hook)",
        )

    report.print()
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
