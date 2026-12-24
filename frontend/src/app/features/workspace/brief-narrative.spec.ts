import {
  phaseTitle,
  readableBriefNarrative,
  readableExecutiveNarrative,
} from './brief-narrative';

describe('readableBriefNarrative', () => {
  it('strips inline machine citations and leaves a readable sentence', () => {
    const raw =
      'Execution activity initiated on WKSTN-07 with WINWORD.EXE spawning cmd.exe [endpoint | 2026-06-10T08:12:33+00:00 | EVT-0221], followed by PSEXESVC.exe spawning cmd.exe on FILE-SRV-02 [endpoint | 2026-06-10T13:12:07+00:00 | EVT-0233].';

    expect(readableBriefNarrative(raw)).toBe(
      'Execution activity initiated on WKSTN-07 with WINWORD.EXE spawning cmd.exe, followed by PSEXESVC.exe spawning cmd.exe on FILE-SRV-02.',
    );
  });

  it('formats leftover ISO timestamps', () => {
    const text = readableBriefNarrative(
      'Activity spanned 2026-06-10T08:12:33+00:00 to 2026-06-10T14:07:55+00:00.',
    );
    expect(text).not.toContain('T08:12:33');
    expect(text).toMatch(/Jun 10/);
  });

  it('returns an empty string for blank input', () => {
    expect(readableBriefNarrative('')).toBe('');
    expect(readableBriefNarrative(null)).toBe('');
  });
});

describe('readableExecutiveNarrative', () => {
  it('drops the evidence-count template and keeps lineage', () => {
    expect(
      readableExecutiveNarrative(
        'Evidence indicates execution involving jdavis on FILE-SRV-02, WKSTN-07 (3 cited events across endpoint). Notable process lineage: WINWORD.EXE → cmd.exe; PSEXESVC.exe → cmd.exe.',
      ),
    ).toBe(
      'Execution involving jdavis on FILE-SRV-02, WKSTN-07. Process lineage: WINWORD.EXE → cmd.exe; PSEXESVC.exe → cmd.exe.',
    );
  });
});

describe('phaseTitle', () => {
  it('turns snake_case phases into titles', () => {
    expect(phaseTitle('command_and_control')).toBe('Command and control');
  });
});
