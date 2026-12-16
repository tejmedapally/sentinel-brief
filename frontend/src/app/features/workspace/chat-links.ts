import type { Citation, PanelFocus } from '../../shared/api';

export type ChatLinkPart =
  | { kind: 'text'; text: string }
  | { kind: 'nav'; focus: PanelFocus; text: string }
  | { kind: 'cite'; citation: Citation; text: string };

const NAV_PATTERNS: { re: RegExp; focus: Exclude<PanelFocus, null> }[] = [
  {
    re: /\*\*Attack Brief\s*[→\-]+\s*Chronology\*\*|Attack Brief\s*[→\-]+\s*Chronology/gi,
    focus: 'timeline',
  },
  {
    re: /\*\*ATT&CK\*\*\s*panel|ATT&CK\s*panel|\*\*ATT&CK\*\*/gi,
    focus: 'attack',
  },
  {
    re: /\*\*Gaps\*\*\s*panel|Gaps\s*panel|\*\*Gaps\*\*/gi,
    focus: 'gaps',
  },
  {
    re: /\*\*Blast\*\*\s*(?:radius\s*)?panel|blast radius|\*\*Blast\*\*/gi,
    focus: 'blast_radius',
  },
  {
    re: /\*\*Provenance\*\*\s*panel|Provenance\s*panel|\*\*Provenance\*\*/gi,
    focus: 'provenance',
  },
];

/**
 * Turn assistant prose + citations into clickable nav/cite segments.
 * Remaining markdown emphasis markers are stripped from plain text.
 */
export function parseChatLinks(
  text: string,
  citations: Citation[] = [],
): ChatLinkPart[] {
  type Hit = {
    start: number;
    end: number;
    part: ChatLinkPart;
  };
  const hits: Hit[] = [];

  for (const { re, focus } of NAV_PATTERNS) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      hits.push({
        start: m.index,
        end: m.index + m[0].length,
        part: { kind: 'nav', focus, text: m[0].replace(/\*/g, '') },
      });
    }
  }

  const citeRe = /\b(event|alert):([A-Za-z0-9._-]+)\b/gi;
  let cm: RegExpExecArray | null;
  while ((cm = citeRe.exec(text)) !== null) {
    const refType = cm[1]!.toLowerCase() as Citation['ref_type'];
    const refId = cm[2]!;
    const citation =
      citations.find((c) => c.ref_type === refType && c.ref_id === refId) ??
      ({
        ref_type: refType,
        ref_id: refId,
        timestamp: new Date(0).toISOString(),
      } as Citation);
    hits.push({
      start: cm.index,
      end: cm.index + cm[0].length,
      part: { kind: 'cite', citation, text: cm[0] },
    });
  }

  hits.sort((a, b) => a.start - b.start || b.end - a.end);
  const picked: Hit[] = [];
  let cursor = 0;
  for (const hit of hits) {
    if (hit.start < cursor) {
      continue;
    }
    picked.push(hit);
    cursor = hit.end;
  }

  const parts: ChatLinkPart[] = [];
  let at = 0;
  for (const hit of picked) {
    if (hit.start > at) {
      const chunk = stripMd(text.slice(at, hit.start));
      if (chunk) {
        parts.push({ kind: 'text', text: chunk });
      }
    }
    parts.push(hit.part);
    at = hit.end;
  }
  if (at < text.length) {
    const chunk = stripMd(text.slice(at));
    if (chunk) {
      parts.push({ kind: 'text', text: chunk });
    }
  }
  return parts.length ? parts : [{ kind: 'text', text: stripMd(text) }];
}

function stripMd(s: string): string {
  return s.replace(/\*\*/g, '');
}
