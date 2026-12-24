import type { DetectionDto } from './api/models';

const SHOWN_ELSEWHERE = new Set([
  'event_id',
  'event_name',
  'source_type',
  'timestamp',
]);

/** `206`, `evt-206` and `EVT-0206` all mean the same event. */
export function normalizeEventId(text: string): string | null {
  const match = /^(?:evt[-\s]?)?(\d{1,6})$/i.exec(text.trim());
  return match ? `EVT-${match[1]!.padStart(4, '0')}` : null;
}

/** Every logged field with a value, in the order the log records them. */
export function eventFieldRows(
  fields: Record<string, unknown> | undefined,
): { label: string; value: string }[] {
  return Object.entries(fields ?? {})
    .filter(
      ([key, value]) =>
        !SHOWN_ELSEWHERE.has(key) &&
        value !== null &&
        value !== undefined &&
        value !== '',
    )
    .map(([key, value]) => ({
      label: key.replaceAll('_', ' '),
      value: String(value),
    }));
}

export function detectorLabel(detector: DetectionDto['detector']): string {
  switch (detector) {
    case 'sigmahq':
      return 'SigmaHQ rule';
    case 'custom':
      return 'Custom rule';
    case 'outlier':
      return 'Outlier model';
  }
}

export function detectionDetail(row: DetectionDto): string {
  if (row.detector !== 'outlier') {
    const author = row.author ? `by ${row.author}` : null;
    return [row.level, row.technique_id, author].filter(Boolean).join(' · ');
  }
  const support =
    row.outlier_status === 'corroborated'
      ? 'Also linked to the incident.'
      : 'Unusual, but not linked to the incident.';
  return `${row.reasons.join(', ')}. ${support}`;
}
