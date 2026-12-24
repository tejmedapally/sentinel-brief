import { formatSbDateTime } from '../../shared/datetime';

/** Machine citation tags written into dossier prose: [source | timestamp | EVT-ID]. */
const INLINE_CITE_RE =
  /\[([^\]|]+?)\s*\|\s*([^\]|]+?)\s*\|\s*(EVT-\d+)\]/g;

const ISO_TIMESTAMP_RE =
  /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b/g;

function tidyProse(text: string): string {
  return text
    .replace(ISO_TIMESTAMP_RE, (stamp) => formatSbDateTime(stamp))
    .replace(/\s+/g, ' ')
    .replace(/\s+([,.;:!?])/g, '$1')
    .replace(/\(\s+/g, '(')
    .replace(/\s+\)/g, ')')
    .trim();
}

/** Strip machine citation tags and format timestamps for analyst-facing copy. */
export function readableBriefNarrative(raw: string | null | undefined): string {
  if (!raw) {
    return '';
  }
  return tidyProse(raw.replace(INLINE_CITE_RE, ''));
}

/** Turn the board template into a short sentence without dropping cited facts. */
export function readableExecutiveNarrative(
  raw: string | null | undefined,
): string {
  const readable = readableBriefNarrative(raw);
  const match = readable.match(
    /^Evidence indicates (.+?)(?: \(\d+ cited events? across [^)]+\))?\.\s*(.*)$/i,
  );
  if (!match) {
    return readable;
  }
  const lead = match[1].charAt(0).toUpperCase() + match[1].slice(1);
  const rest = match[2]
    .replace(/^Notable process lineage:\s*/i, 'Process lineage: ')
    .trim();
  return rest ? `${lead}. ${rest}` : `${lead}.`;
}

export function phaseTitle(phase: string): string {
  const label = phase.replace(/_/g, ' ').trim();
  if (!label) {
    return '';
  }
  return label.charAt(0).toUpperCase() + label.slice(1);
}

/** ATT&CK tactics in words a non-specialist can follow. None claims success. */
const PLAIN_PHASES: Record<string, string> = {
  reconnaissance: 'Researched the target',
  resource_development: 'Prepared tools',
  initial_access: 'Got in',
  execution: 'Ran a command',
  persistence: 'Set up a way back in',
  privilege_escalation: 'Gained more control',
  defense_evasion: 'Tried to hide',
  credential_access: 'Went after passwords',
  discovery: 'Looked around',
  lateral_movement: 'Moved to other systems',
  collection: 'Gathered files',
  command_and_control: 'Contacted an outside server',
  exfiltration: 'Uploaded data outside',
  impact: 'Caused damage',
};

export function plainPhase(phase: string): string {
  return PLAIN_PHASES[phase] ?? phaseTitle(phase);
}
