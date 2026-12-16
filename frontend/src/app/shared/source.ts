/** SIEM source_type helpers shared by chips, legends, and event rows. */

export const SOURCE_TYPES = [
  'endpoint',
  'auth',
  'network',
  'cloud_storage',
] as const;

export type KnownSourceType = (typeof SOURCE_TYPES)[number];

export interface SourceLegendItem {
  key: KnownSourceType;
  label: string;
}

export const SOURCE_LEGEND: SourceLegendItem[] = [
  { key: 'endpoint', label: 'endpoint' },
  { key: 'auth', label: 'auth' },
  { key: 'network', label: 'network' },
  { key: 'cloud_storage', label: 'cloud' },
];

export function normalizeSourceKey(
  raw: string | null | undefined,
): KnownSourceType | 'other' | null {
  if (!raw) {
    return null;
  }
  const key = raw.trim().toLowerCase().replace(/-/g, '_');
  if ((SOURCE_TYPES as readonly string[]).includes(key)) {
    return key as KnownSourceType;
  }
  return 'other';
}

export function formatSourceLabel(raw: string | null | undefined): string {
  const key = normalizeSourceKey(raw);
  if (!key || key === 'other') {
    return raw?.trim() || '';
  }
  return SOURCE_LEGEND.find((s) => s.key === key)?.label ?? key;
}
