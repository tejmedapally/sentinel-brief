# Sentinel Brief — Frontend (`sentinel-brief-ui`)

Angular 22.3 standalone-component SPA using signals and custom CSS theme tokens (`src/styles/theme.css`).

## Workspace architecture

- **Auth (`src/app/core/auth/`)**: Sign-in/sign-out, Bearer JWT interceptor, route guard, role display (`SOC Analyst · Detail` vs `CISO · Compact`).
- **Context rail (`workspace.page.html`)**: Investigation dropdown over SIEM JSON packs. On workspace open, the cached investigation for the selected pack is loaded.
- **Evidence stage (6 tabs + source legend)**:
  - **Summary** (`SummaryPanelComponent`): Landing view with severity, event counts, next steps, leadership decisions (first for the CISO) and open questions. Code fills in every fact; the LLM only rewrites the paragraph.
  - **Brief** (`AttackBriefComponent`): Incident summary, chronology spine, inline resolved SIEM events, and step-scoped ATT&CK, Blast, and Gap context (CISO uses deterministic `executive_summary`, analyst sees technical detail).
  - **Blast** (`BlastPanelComponent`): Host/account master-detail spine + inline chronological SIEM events.
  - **ATT&CK** (`AttackPanelComponent`): Mapped technique master-detail spine + inline chronological SIEM events.
  - **Gaps** (`GapsPanelComponent`): Coverage limitations for the loaded investigation.
  - **Logs** (`LogsPanelComponent`): Every event in the pack, in time order. Search by event ID, host, account, or address, and filter by the three summary groups and the log source. Opening a row uses the same event popup as **Look up event**.
- **Chat & deep-links (`ChatPanelComponent`, `chat-links.ts`, `InvestigationStore`)**:
  - The empty chat offers starter questions for the signed-in role. Clicking one asks it.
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
