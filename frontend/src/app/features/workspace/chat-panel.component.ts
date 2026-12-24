import { Component, computed, effect, inject, signal } from '@angular/core';

import { AuthService } from '../../core/auth';
import { ChatApi } from '../../shared/api';
import type {
  ChatResponse,
  Citation,
  FocusTarget,
  PanelFocus,
} from '../../shared/api';
import {
  formatSourceLabel,
  normalizeSourceKey,
} from '../../shared/source';
import { CitationDrawerService } from '../../shared/ui';
import {
  parseChatLinks,
  type ChatLinkPart,
} from './chat-links';
import {
  InvestigationStore,
  panelNavLabel,
} from './investigation.store';

/** Starter questions. Each one is a standard investigation question the chat already answers. */
const ANALYST_PROMPTS = [
  'Walk me through the full attack timeline from initial access to last observed activity.',
  'What was the initial access vector and what evidence supports that conclusion?',
  'Is there evidence of data exfiltration? If so, what was accessed and when?',
  'What should the incident response team do in the next 2 hours to contain this?',
];

const CISO_PROMPTS = [
  'Give me a 3-sentence executive summary suitable for a board briefing.',
  'Is there evidence of data exfiltration? If so, what was accessed and when?',
  'What is the blast radius — list every affected host and account.',
  'What should the incident response team do in the next 2 hours to contain this?',
];

interface ChatMessage {
  role: 'user' | 'assistant';
  text: string;
  citations?: Citation[];
  panelFocus?: PanelFocus;
  focusTarget?: FocusTarget | null;
  error?: boolean;
}

@Component({
  selector: 'app-chat-panel',
  template: `
    <section class="chat" aria-labelledby="chat-heading">
      <header class="chat__header">
        <div>
          <h2 id="chat-heading">Investigation chat</h2>
          <p class="chat__scope">Answers cite events in this incident only</p>
        </div>
        @if (investigations.activeIncident(); as inc) {
          <span class="chat__pill">{{ inc.incident_id }}</span>
        }
      </header>

      <div class="chat__body">
        @if (!messages().length) {
          <div class="chat__welcome">
            <p class="chat__welcome-kicker">Start here</p>
            <h3>Ask a cited question</h3>
            <p class="chat__welcome-detail">
              Pick one below, or type your own. Every answer points back to the logs.
            </p>
            <div class="chat__prompts">
              @for (prompt of prompts(); track prompt) {
                <button
                  type="button"
                  class="chat__prompt"
                  (click)="askPrompt(prompt)"
                  [disabled]="busy() || investigations.status() === 'building'"
                >
                  {{ prompt }}
                </button>
              }
            </div>
          </div>
        } @else {
          <ul class="chat__thread">
            @for (msg of messages(); track $index) {
              <li
                class="chat__bubble"
                [class.chat__bubble--user]="msg.role === 'user'"
                [class.chat__bubble--assistant]="msg.role === 'assistant'"
                [class.chat__bubble--error]="msg.error"
              >
                <p class="chat__who">{{ msg.role === 'user' ? 'You' : 'Sentinel' }}</p>
                @if (msg.role === 'assistant' && !msg.error) {
                  <p class="chat__text">
                    @for (part of linkParts(msg); track $index) {
                      @if (part.kind === 'text') {
                        <span>{{ part.text }}</span>
                      } @else if (part.kind === 'nav') {
                        <button
                          type="button"
                          class="chat__inline-link"
                          (click)="openVisual(part.focus, msg)"
                        >
                          {{ part.text }}
                        </button>
                      } @else {
                        <button
                          type="button"
                          class="chat__inline-link chat__inline-link--cite"
                          [attr.data-source]="
                            sourceKey(part.citation.source_type)
                          "
                          (click)="openCite(part.citation)"
                        >
                          {{ part.text }}
                        </button>
                      }
                    }
                  </p>
                  <div class="chat__actions">
                    @if (navTargets(msg).length) {
                      <div class="chat__navs">
                        @for (focus of navTargets(msg); track focus) {
                          <button
                            type="button"
                            class="chat__nav"
                            (click)="openVisual(focus, msg)"
                          >
                            {{ navLabelFor(msg, focus) }}
                          </button>
                        }
                      </div>
                    }
                    @if (showCiteChips(msg)) {
                      <div class="chat__cites">
                        @for (cite of msg.citations; track cite.ref_id) {
                          <button
                            type="button"
                            class="cite"
                            [attr.data-source]="sourceKey(cite.source_type)"
                            (click)="openCite(cite)"
                          >
                            @if (sourceKey(cite.source_type)) {
                              <span class="cite__dot" aria-hidden="true"></span>
                            }
                            {{ cite.ref_type }}:{{ cite.ref_id }}
                            @if (sourceLabel(cite.source_type); as src) {
                              <span class="cite__src">{{ src }}</span>
                            }
                          </button>
                        }
                      </div>
                    }
                  </div>
                } @else {
                  <p class="chat__text">{{ msg.text }}</p>
                }
              </li>
            }
          </ul>
          @if (busy()) {
            <p class="chat__pending" role="status">Checking the cited evidence…</p>
          }
        }
      </div>

      <footer class="chat__footer">
        <label class="chat__compose">
          <span class="visually-hidden">Message</span>
          <textarea
            rows="2"
            placeholder="Ask about the active incident…"
            [value]="draft()"
            (input)="onDraft($event)"
            (keydown.enter)="onEnter($event)"
            [disabled]="busy() || investigations.status() === 'building'"
          ></textarea>
        </label>
        <button
          type="button"
          class="chat__send"
          (click)="send()"
          [disabled]="
            busy() || !draft().trim() || investigations.status() === 'building'
          "
        >
          {{ busy() ? '…' : 'Send' }}
        </button>
        <p class="chat__keys">Enter to send · Shift+Enter for a new line</p>
      </footer>
    </section>
  `,
  styles: `
    :host {
      display: block;
      height: 100%;
      min-height: 0;
    }
    .chat {
      display: flex;
      flex-direction: column;
      height: 100%;
      background:
        radial-gradient(
          ellipse at 0% 0%,
          color-mix(in srgb, var(--sb-color-accent) 16%, transparent),
          transparent 42%
        ),
        color-mix(in srgb, var(--sb-color-surface) 92%, black);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 12%, transparent);
      border-radius: var(--sb-radius);
      overflow: hidden;
    }
    .chat__header {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 0.6rem;
      padding: 0.7rem 0.85rem;
      border-bottom: 1px solid color-mix(in srgb, var(--sb-color-accent) 28%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 8%, transparent);
    }
    .chat__header h2 {
      margin: 0;
      font-family: var(--sb-font-display);
      font-size: 0.82rem;
      font-weight: 700;
      letter-spacing: 0.04em;
      text-transform: uppercase;
    }
    .chat__scope {
      margin: 0.2rem 0 0;
      font-size: 0.72rem;
      color: color-mix(in srgb, var(--sb-color-text) 68%, transparent);
    }
    .chat__pill {
      flex: 0 0 auto;
      margin-top: 0.1rem;
      padding: 0.15rem 0.45rem;
      border-radius: 999px;
      border: 1px solid color-mix(in srgb, var(--sb-color-accent) 45%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 16%, transparent);
      color: var(--sb-color-accent);
      font-size: 0.68rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }
    .chat__body {
      flex: 1;
      min-height: 0;
      overflow: auto;
    }
    .chat__welcome {
      display: grid;
      gap: 0.45rem;
      padding: 1rem 0.85rem 0.85rem;
    }
    .chat__welcome-kicker {
      margin: 0;
      font-size: 0.68rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--sb-color-accent);
    }
    .chat__welcome h3 {
      margin: 0;
      font-family: var(--sb-font-display);
      font-size: 1.05rem;
      font-weight: 700;
    }
    .chat__welcome-detail {
      margin: 0 0 0.35rem;
      font-size: 0.82rem;
      line-height: 1.4;
      color: color-mix(in srgb, var(--sb-color-text) 72%, transparent);
    }
    .chat__prompts {
      display: grid;
      gap: 0.4rem;
    }
    .chat__prompt {
      width: 100%;
      padding: 0.55rem 0.7rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 14%, transparent);
      border-left: 3px solid var(--sb-color-accent);
      background: color-mix(in srgb, var(--sb-color-bg) 55%, transparent);
      color: var(--sb-color-text);
      font: inherit;
      font-size: 0.78rem;
      line-height: 1.35;
      text-align: left;
      cursor: pointer;
    }
    .chat__prompt:hover:not(:disabled) {
      border-color: color-mix(in srgb, var(--sb-color-accent) 55%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 14%, transparent);
    }
    .chat__prompt:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    .chat__thread {
      list-style: none;
      margin: 0;
      padding: 0.7rem 0.75rem;
      display: grid;
      gap: 0.55rem;
    }
    .chat__bubble {
      padding: 0.55rem 0.7rem 0.65rem;
      border-radius: 8px;
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 12%, transparent);
      max-width: 94%;
    }
    .chat__bubble--user {
      justify-self: end;
      background: color-mix(in srgb, var(--sb-color-accent) 18%, transparent);
      border-color: color-mix(in srgb, var(--sb-color-accent) 35%, transparent);
    }
    .chat__bubble--assistant {
      justify-self: start;
      background: color-mix(in srgb, var(--sb-color-bg) 62%, transparent);
      border-left: 3px solid var(--sb-color-accent);
    }
    .chat__bubble--error {
      border-color: color-mix(in srgb, #c44 55%, transparent);
      border-left-color: #e07070;
    }
    .chat__who {
      margin: 0 0 0.2rem;
      font-size: 0.64rem;
      font-weight: 700;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: color-mix(in srgb, var(--sb-color-text) 58%, transparent);
    }
    .chat__bubble--user .chat__who {
      color: var(--sb-color-accent);
      text-align: right;
    }
    .chat__pending {
      margin: 0 0.85rem 0.7rem;
      font-size: 0.78rem;
      color: var(--sb-color-accent);
    }
    .chat__text {
      margin: 0;
      white-space: pre-wrap;
      font-size: calc(0.9rem - 1pt);
      line-height: 1.45;
    }
    .chat__inline-link {
      display: inline;
      margin: 0;
      padding: 0;
      border: 0;
      border-bottom: 1px solid color-mix(in srgb, var(--sb-color-accent) 55%, transparent);
      border-radius: 0;
      background: transparent;
      color: var(--sb-color-accent);
      font: inherit;
      font-weight: 650;
      cursor: pointer;
      text-align: left;
    }
    .chat__inline-link:hover {
      border-bottom-color: var(--sb-color-accent);
    }
    .chat__inline-link--cite {
      font-variant-numeric: tabular-nums;
      color: var(--sb-source, var(--sb-color-accent));
      border-bottom-color: color-mix(
        in srgb,
        var(--sb-source, var(--sb-color-accent)) 55%,
        transparent
      );
    }
    .chat__actions {
      display: grid;
      gap: 0.45rem;
      margin-top: var(--sb-space-2);
    }
    .chat__navs {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
    }
    .chat__nav {
      justify-self: start;
      padding: 0.3rem 0.65rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-accent) 55%, transparent);
      background: color-mix(in srgb, var(--sb-color-accent) 14%, transparent);
      color: var(--sb-color-accent);
      font: inherit;
      font-size: 0.75rem;
      font-weight: 650;
      letter-spacing: 0.02em;
      cursor: pointer;
    }
    .chat__nav:hover {
      background: color-mix(in srgb, var(--sb-color-accent) 22%, transparent);
    }
    .chat__cites {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
    }
    .cite {
      display: inline-flex;
      align-items: center;
      gap: 0.25rem;
      font-size: 0.7rem;
      padding: 0.1rem 0.35rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 22%, transparent);
      background: transparent;
      color: inherit;
      font: inherit;
      cursor: pointer;
    }
    .cite[data-source] {
      border-color: color-mix(in srgb, var(--sb-source) 55%, transparent);
      background: color-mix(in srgb, var(--sb-source) 10%, transparent);
    }
    .cite__dot {
      width: 0.4rem;
      height: 0.4rem;
      border-radius: 999px;
      background: var(--sb-source, var(--sb-color-accent));
      flex: 0 0 auto;
    }
    .cite__src {
      font-size: 0.6rem;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: var(--sb-source, color-mix(in srgb, var(--sb-color-text) 55%, transparent));
    }
    .chat__footer {
      display: grid;
      grid-template-columns: 1fr auto;
      gap: 0.35rem var(--sb-space-2);
      padding: 0.65rem 0.75rem 0.55rem;
      border-top: 1px solid color-mix(in srgb, var(--sb-color-accent) 22%, transparent);
      background: color-mix(in srgb, var(--sb-color-bg) 55%, black);
    }
    .chat__compose {
      display: block;
    }
    textarea {
      width: 100%;
      box-sizing: border-box;
      resize: none;
      min-height: 2.7rem;
      padding: 0.55rem 0.7rem;
      border-radius: var(--sb-radius);
      border: 1px solid color-mix(in srgb, var(--sb-color-text) 18%, transparent);
      background: color-mix(in srgb, var(--sb-color-surface) 80%, black);
      color: var(--sb-color-text);
      font: inherit;
      font-size: calc(1rem - 2pt);
    }
    textarea:focus {
      outline: 2px solid color-mix(in srgb, var(--sb-color-accent) 70%, transparent);
      outline-offset: 1px;
      border-color: var(--sb-color-accent);
    }
    textarea:disabled {
      opacity: 0.6;
    }
    .chat__send {
      align-self: stretch;
      min-width: 4.4rem;
      padding: 0.55rem 0.9rem;
      border: 0;
      border-radius: var(--sb-radius);
      background: var(--sb-color-accent);
      color: #08152b;
      font: inherit;
      font-weight: 700;
      cursor: pointer;
    }
    .chat__send:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }
    .chat__keys {
      grid-column: 1 / -1;
      margin: 0;
      font-size: 0.66rem;
      color: color-mix(in srgb, var(--sb-color-text) 48%, transparent);
    }
    .visually-hidden {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      border: 0;
    }
  `,
})
export class ChatPanelComponent {
  private readonly chatApi = inject(ChatApi);
  private readonly citeDrawer = inject(CitationDrawerService);
  private readonly auth = inject(AuthService);
  readonly investigations = inject(InvestigationStore);

  readonly messages = signal<ChatMessage[]>([]);
  readonly draft = signal('');
  readonly busy = signal(false);
  readonly prompts = computed(() =>
    this.auth.user()?.role === 'ciso' ? CISO_PROMPTS : ANALYST_PROMPTS,
  );
  private lastPack: string | null = null;

  constructor() {
    effect(() => {
      const pack = this.investigations.selectedPack();
      if (this.lastPack && pack && this.lastPack !== pack) {
        this.messages.set([]);
        this.draft.set('');
        this.busy.set(false);
      }
      if (pack) {
        this.lastPack = pack;
      }
    });
  }

  linkParts(msg: ChatMessage): ChatLinkPart[] {
    return parseChatLinks(msg.text, msg.citations ?? []);
  }

  /**
   * Show event chips only when inspecting a cite is the point.
   * Panel steers (ATT&CK / Gaps / Blast) already have View + panel links —
   * chips there are just verifier anchors and confuse the answer.
   */
  showCiteChips(msg: ChatMessage): boolean {
    if (!msg.citations?.length) {
      return false;
    }
    const targets = this.navTargets(msg);
    if (
      targets.some(
        (f) => f === 'attack' || f === 'gaps' || f === 'blast_radius',
      )
    ) {
      return false;
    }
    const focus = msg.panelFocus ?? null;
    return focus !== 'attack' && focus !== 'gaps' && focus !== 'blast_radius';
  }

  /** Prefer in-message panel links so compound answers get multiple View actions. */
  navTargets(msg: ChatMessage): Exclude<PanelFocus, null>[] {
    const fromText: Exclude<PanelFocus, null>[] = [];
    const seen = new Set<string>();
    for (const part of this.linkParts(msg)) {
      if (part.kind !== 'nav' || !part.focus || seen.has(part.focus)) {
        continue;
      }
      seen.add(part.focus);
      fromText.push(part.focus);
    }
    if (fromText.length) {
      return fromText;
    }
    const focus = msg.panelFocus ?? null;
    return focus ? [focus] : [];
  }

  /** Inspect the event in the shared detail drawer (same as other panels). */
  openCite(cite: Citation): void {
    this.citeDrawer.show(cite, 'Event detail');
  }

  navLabel(focus: PanelFocus | undefined): string | null {
    return panelNavLabel(focus ?? null);
  }

  /** Prefer "View exfiltration" / "View WKSTN-07" when the answer is scoped. */
  navLabelFor(msg: ChatMessage, focus: PanelFocus): string {
    const target = msg.focusTarget;
    if (target?.kind === 'technique') {
      return `View ${target.id}`;
    }
    if (target?.kind === 'host' || target?.kind === 'account') {
      return `View ${target.id}`;
    }
    if (focus === 'timeline') {
      const order = this.investigations.chronologyOrderForCitation(
        msg.citations?.[0],
      );
      const entry = this.investigations
        .timeline()
        .find((e) => e.order === order);
      if (entry?.phase) {
        return `View ${String(entry.phase).replace(/_/g, ' ')}`;
      }
    }
    return panelNavLabel(focus) ?? 'View panel';
  }

  openVisual(focus: PanelFocus, msg?: ChatMessage): void {
    if (!focus) {
      return;
    }
    this.applyChatNavigation(focus, msg?.citations, msg?.focusTarget);
  }

  /**
   * Scoped answers deep-link the row; generic answers open the panel tab only.
   */
  private applyChatNavigation(
    focus: PanelFocus,
    citations?: Citation[],
    focusTarget?: FocusTarget | null,
  ): void {
    if (focusTarget?.kind && focusTarget.id) {
      this.investigations.focusEntityFromChat(focusTarget);
      return;
    }
    if (focus === 'timeline' && citations?.[0]) {
      this.investigations.focusCitationInBrief(citations[0]);
      return;
    }
    this.investigations.setPanelFocusFromChat(focus);
  }

  sourceKey(raw: string | null | undefined): string | null {
    return normalizeSourceKey(raw);
  }

  sourceLabel(raw: string | null | undefined): string {
    return formatSourceLabel(raw);
  }

  onDraft(event: Event): void {
    this.draft.set((event.target as HTMLTextAreaElement).value);
  }

  onEnter(event: Event): void {
    const ke = event as KeyboardEvent;
    if (ke.shiftKey) {
      return;
    }
    ke.preventDefault();
    this.send();
  }

  askPrompt(text: string): void {
    if (this.busy() || this.investigations.status() === 'building') {
      return;
    }
    this.draft.set(text);
    this.send();
  }

  send(): void {
    const text = this.draft().trim();
    if (!text || this.busy()) {
      return;
    }
    const incidentId = this.investigations.activeIncident()?.incident_id;
    this.messages.update((m) => [...m, { role: 'user', text }]);
    this.draft.set('');
    this.busy.set(true);

    this.chatApi
      .ask({
        message: text,
        incident_id: incidentId,
        pack_name: this.investigations.selectedPack() ?? undefined,
      })
      .subscribe({
      next: (res: ChatResponse) => {
        this.messages.update((m) => [
          ...m,
          {
            role: 'assistant',
            text: res.message,
            citations: res.citations,
            panelFocus: res.panel_focus ?? null,
            focusTarget: res.focus_target ?? null,
          },
        ]);
        this.applyChatNavigation(
          res.panel_focus ?? null,
          res.citations,
          res.focus_target ?? null,
        );
        this.investigations.setChatWorkflowTrace(res.workflow_trace);
        this.busy.set(false);
      },
      error: (err: unknown) => {
        const detail = this.toMessage(err);
        this.messages.update((m) => [
          ...m,
          { role: 'assistant', text: detail, error: true },
        ]);
        this.busy.set(false);
      },
    });
  }

  private toMessage(err: unknown): string {
    if (err && typeof err === 'object' && 'error' in err) {
      const detail = (err as { error?: { detail?: string }; status?: number }).error
        ?.detail;
      const status = (err as { status?: number }).status;
      if (status === 409) {
        return detail ?? 'Investigation not ready — build or refresh first.';
      }
      if (status === 422) {
        return detail ?? 'Answer rejected: citations could not be verified.';
      }
      if (detail) {
        return detail;
      }
    }
    return err instanceof Error ? err.message : 'Chat request failed.';
  }
}
