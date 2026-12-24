import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { of } from 'rxjs';

import { AuthService } from '../../core/auth';
import { ChatApi } from '../../shared/api';
import { ChatPanelComponent } from './chat-panel.component';
import { InvestigationStore } from './investigation.store';

function render(role: 'soc_analyst' | 'ciso') {
  const ask = vi.fn(() =>
    of({
      message: 'Cited answer.',
      incident_id: 'main',
      citations: [],
      role,
      template_id: 't',
      template_version: '1',
    }),
  );
  TestBed.configureTestingModule({
    imports: [ChatPanelComponent],
    providers: [
      { provide: ChatApi, useValue: { ask } },
      {
        provide: AuthService,
        useValue: { user: signal({ user_id: 'u', username: role, display_name: role, role }) },
      },
      {
        provide: InvestigationStore,
        useValue: {
          activeIncident: signal({ incident_id: 'main' }),
          status: signal('ready'),
          selectedPack: signal('siem_logs'),
          setChatWorkflowTrace: () => undefined,
          setPanelFocusFromChat: () => undefined,
          focusCitationInBrief: () => undefined,
          focusEntityFromChat: () => undefined,
          chronologyOrderForCitation: () => null,
          timeline: () => [],
        },
      },
    ],
  });
  const fixture = TestBed.createComponent(ChatPanelComponent);
  fixture.detectChanges();
  return { fixture, ask };
}

describe('ChatPanelComponent', () => {
  it('offers the CISO board summary first', () => {
    const text: string = render('ciso').fixture.nativeElement.textContent;
    expect(text.indexOf('board briefing')).toBeGreaterThan(-1);
    expect(text.indexOf('board briefing')).toBeLessThan(text.indexOf('blast radius'));
  });

  it('asks a starter question when it is clicked', () => {
    const { fixture, ask } = render('soc_analyst');
    const button: HTMLButtonElement = fixture.nativeElement.querySelector('.chat__prompt');
    button.click();
    fixture.detectChanges();
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({
        message: 'Walk me through the full attack timeline from initial access to last observed activity.',
        incident_id: 'main',
      }),
    );
    expect(fixture.nativeElement.textContent).toContain('Cited answer.');
  });
});
