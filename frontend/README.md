# Sentinel Brief — Frontend (`sentinel-brief-ui`)

Angular 22.3 standalone-component SPA using signals and custom CSS theme tokens (`src/styles/theme.css`).

## Workspace architecture

- **Auth (`src/app/core/auth/`)**: Sign-in/sign-out, Bearer JWT interceptor, route guard, role display (`SOC Analyst · Detail` vs `CISO · Compact`).
- **Context rail (`workspace.page.html`)**: Focus time-window picker (AM/PM formatting + context pad) → Active incident picker → Enrichment notes disclosure.
- **Evidence stage (5 tabs + source legend)**:
  - **Brief** (`AttackBriefComponent`): Board-ready situation lead, chronology spine, inline resolved SIEM events, and step-scoped ATT&CK, Blast, and Gap context (CISO uses deterministic `executive_summary`, analyst sees technical detail).
  - **Blast** (`BlastPanelComponent`): Host/account master-detail spine + inline chronological SIEM events.
  - **Provenance** (`ProvenancePanelComponent`): Preserved source alerts and finding origins (`source_system` | `investigation` | `both`).
  - **ATT&CK** (`AttackPanelComponent`): Mapped technique master-detail spine + inline chronological SIEM events.
  - **Gaps** (`GapsPanelComponent`): Coverage limitations and auto-enrichment outcomes.
- **Chat & deep-links (`ChatPanelComponent`, `chat-links.ts`, `InvestigationStore`)**:
  - Inline panel links and View buttons route to the matching evidence tab (including multiple View buttons for compound answers).
  - Scoped replies directly select the target chronology phase, ATT&CK technique, or Blast host/account (`focus_target`).
  - Clicking any citation chip opens a compact floating overlay (`CitationDrawerComponent`) backed by `POST /investigations/citations/resolve` without shifting workspace layout.

## Commands

```powershell
cd frontend
npm install
npm start          # dev server at http://localhost:4200
npm run build      # production build → dist/sentinel-brief-ui/
npm test           # Vitest unit tests
```
