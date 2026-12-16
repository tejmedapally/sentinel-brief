"""Deterministic correlation packages (timeline, incidents, origins, blast, gaps)."""

from sentinel_brief.correlate.blast_radius import extract_blast_radius
from sentinel_brief.correlate.build import build_investigation, get_cached_investigation
from sentinel_brief.correlate.gaps import detect_coverage_gaps
from sentinel_brief.correlate.incidents import split_incident_slices
from sentinel_brief.correlate.origins import build_findings_for_incident, origin_for_event_ids
from sentinel_brief.correlate.timeline import assign_phase, build_timeline

__all__ = [
    "assign_phase",
    "build_findings_for_incident",
    "build_investigation",
    "build_timeline",
    "detect_coverage_gaps",
    "extract_blast_radius",
    "get_cached_investigation",
    "origin_for_event_ids",
    "split_incident_slices",
]
