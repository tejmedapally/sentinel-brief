/** Bundled MITRE ATT&CK technique metadata (a subset of data/attack/attack_index.json). */

export interface AttackTechniqueMeta {
  technique_id: string;
  name: string;
  tactics: string[];
}

const TECHNIQUES: AttackTechniqueMeta[] = [
  {
    technique_id: 'T1059',
    name: 'Command and Scripting Interpreter',
    tactics: ['execution'],
  },
  {
    technique_id: 'T1059.001',
    name: 'PowerShell',
    tactics: ['execution'],
  },
  {
    technique_id: 'T1003',
    name: 'OS Credential Dumping',
    tactics: ['credential-access'],
  },
  {
    technique_id: 'T1003.001',
    name: 'LSASS Memory',
    tactics: ['credential-access'],
  },
  {
    technique_id: 'T1110',
    name: 'Brute Force',
    tactics: ['credential-access'],
  },
  {
    technique_id: 'T1078',
    name: 'Valid Accounts',
    tactics: [
      'defense-evasion',
      'persistence',
      'privilege-escalation',
      'initial-access',
    ],
  },
  {
    technique_id: 'T1021',
    name: 'Remote Services',
    tactics: ['lateral-movement'],
  },
  {
    technique_id: 'T1021.002',
    name: 'SMB/Windows Admin Shares',
    tactics: ['lateral-movement'],
  },
  {
    technique_id: 'T1543.003',
    name: 'Windows Service',
    tactics: ['persistence', 'privilege-escalation'],
  },
  {
    technique_id: 'T1027',
    name: 'Obfuscated Files or Information',
    tactics: ['defense-evasion'],
  },
  {
    technique_id: 'T1041',
    name: 'Exfiltration Over C2 Channel',
    tactics: ['exfiltration'],
  },
  {
    technique_id: 'T1567',
    name: 'Exfiltration Over Web Service',
    tactics: ['exfiltration'],
  },
  {
    technique_id: 'T1005',
    name: 'Data from Local System',
    tactics: ['collection'],
  },
  {
    technique_id: 'T1083',
    name: 'File and Directory Discovery',
    tactics: ['discovery'],
  },
  {
    technique_id: 'T1071',
    name: 'Application Layer Protocol',
    tactics: ['command-and-control'],
  },
  {
    technique_id: 'T1070',
    name: 'Indicator Removal',
    tactics: ['defense-evasion'],
  },
];

const BY_ID = new Map(TECHNIQUES.map((t) => [t.technique_id, t]));

export function lookupAttackTechnique(
  techniqueId: string,
): AttackTechniqueMeta | null {
  return BY_ID.get(techniqueId) ?? null;
}

export function formatTactic(tactic: string): string {
  return tactic.replace(/-/g, ' ');
}
