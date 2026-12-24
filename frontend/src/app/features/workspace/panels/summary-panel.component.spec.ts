import { provideHttpClient } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';

import { API_BASE_URL } from '../../../core/api.config';
import type { IncidentDto } from '../../../shared/api';
import { SummaryPanelComponent } from './summary-panel.component';

const cite = {
  ref_type: 'event' as const,
  ref_id: 'EVT-0238',
  source_type: 'cloud_storage',
  timestamp: '2026-06-10T18:18:44Z',
};
const point = (title: string) => ({ title, detail: `${title} detail`, citations: [cite] });

const incident: IncidentDto = {
  incident_id: 'main',
  title: 'Primary intrusion path',
  severity_rank: 100,
  summary: 'What happened.',
  timeline: [
    { order: 0, phase: 'exfiltration', summary: 's', citations: [cite] },
    { order: 1, phase: 'unmapped', summary: 's', citations: [cite] },
  ],
  blast_radius: [{ kind: 'host', value: 'FILE-SRV-02', citations: [cite] }],
  exfiltration: { status: 'logged_uncorroborated', reason: 'r', citations: [cite] },
  overview: {
    severity: 'critical',
    severity_reasons: [point('Reason')],
    headline: 'Headline',
    events_total: 242,
    events_linked: 22,
    events_flagged_unlinked: 37,
    sources: [{ source_type: 'endpoint', total: 65, linked: 15 }],
    first_seen: '2026-06-10T08:12:33Z',
    last_seen: '2026-06-10T20:08:11Z',
    data_uploaded: '2.47 GB',
    actions: [point('Disable jdavis')],
    decisions: [point('Bring in legal')],
    open_questions: [point('How did they get in?')],
  },
};

function render(inputs: Record<string, unknown>) {
  TestBed.configureTestingModule({
    imports: [SummaryPanelComponent],
    providers: [provideHttpClient(), { provide: API_BASE_URL, useValue: '' }],
  });
  const fixture = TestBed.createComponent(SummaryPanelComponent);
  for (const [name, value] of Object.entries({ status: 'ready', incident, ...inputs })) {
    fixture.componentRef.setInput(name, value);
  }
  fixture.detectChanges();
  return fixture;
}

describe('SummaryPanelComponent', () => {
  it('splits every event into one group', () => {
    const counts = render({}).componentInstance.split().map((part) => part.count);
    expect(counts).toEqual([22, 37, 183]);
  });

  it('never calls an unconfirmed upload confirmed', () => {
    expect(render({}).nativeElement.textContent).toContain('not confirmed');
  });

  it('shows leadership decisions before the technical steps', () => {
    const order = (leadership: boolean) => {
      const text: string = render({ leadership }).nativeElement.textContent;
      TestBed.resetTestingModule();
      return text.indexOf('Bring in legal') < text.indexOf('Disable jdavis');
    };
    expect(order(true)).toBe(true);
    expect(order(false)).toBe(false);
  });

  it('leaves unmapped events out of the path', () => {
    expect(render({}).componentInstance.steps().map((step) => step.plain)).toEqual([
      'Uploaded data outside',
    ]);
  });

  it('says so when no attack was found', () => {
    const text = render({ incident: { ...incident, overview: null } }).nativeElement.textContent;
    expect(text).toContain('No incident to summarise');
  });
});
