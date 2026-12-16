import type {
  AttackTechniqueRef,
  BlastRadiusItemDto,
  CoverageGapDto,
  FindingDto,
  TimelineEntryDto,
} from '../../shared/api';

function eventIdsForEntry(entry: TimelineEntryDto): Set<string> {
  return new Set(
    entry.citations
      .filter((c) => c.ref_type === 'event')
      .map((c) => c.ref_id),
  );
}

/**
 * ATT&CK techniques for a timeline step: findings that share event citations
 * with the entry (deterministic join; no invented technique IDs).
 */
export function techniquesForTimelineEntry(
  entry: TimelineEntryDto,
  findings: FindingDto[],
): AttackTechniqueRef[] {
  const eventIds = eventIdsForEntry(entry);
  if (!eventIds.size) {
    return [];
  }

  const best = new Map<string, AttackTechniqueRef>();
  for (const finding of findings) {
    const shares = finding.citations.some(
      (c) => c.ref_type === 'event' && eventIds.has(c.ref_id),
    );
    if (!shares) {
      continue;
    }
    for (const tech of finding.attack_techniques ?? []) {
      const prev = best.get(tech.technique_id);
      if (
        !prev ||
        (prev.evidencing === 'inferred' && tech.evidencing === 'direct')
      ) {
        best.set(tech.technique_id, tech);
      }
    }
  }

  return [...best.values()].sort((a, b) =>
    a.technique_id.localeCompare(b.technique_id),
  );
}

/** Blast-radius entities that share event citations with the timeline step. */
export function blastForTimelineEntry(
  entry: TimelineEntryDto,
  blast: BlastRadiusItemDto[],
): BlastRadiusItemDto[] {
  const eventIds = eventIdsForEntry(entry);
  if (!eventIds.size) {
    return [];
  }
  return blast.filter((item) =>
    item.citations.some(
      (c) => c.ref_type === 'event' && eventIds.has(c.ref_id),
    ),
  );
}

/**
 * Gaps relevant to a step: phase match via limits_confidence_for, or
 * exfiltration phase always surfaces confirmation gaps.
 */
export function gapsForTimelineEntry(
  entry: TimelineEntryDto,
  gaps: CoverageGapDto[],
): CoverageGapDto[] {
  const phase = entry.phase.toLowerCase().replace(/_/g, ' ');
  const phaseToken = entry.phase.toLowerCase();
  return gaps.filter((gap) => {
    const limits = (gap.limits_confidence_for ?? []).map((s) =>
      s.toLowerCase(),
    );
    if (limits.some((l) => l.includes(phaseToken) || phase.includes(l) || l.includes(phase))) {
      return true;
    }
    if (phaseToken.includes('exfil') || phase.includes('exfiltration')) {
      return (
        gap.description.toLowerCase().includes('exfil') ||
        limits.some((l) => l.includes('exfil'))
      );
    }
    return false;
  });
}
