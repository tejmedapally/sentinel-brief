# Golden evaluation pack (FR-017 / US7)

**Isolation rule:** Live ingest, MCP evidence tools, and investigation build **must never** read this directory. Only `evals/run_eval.py` (and the thin `sentinel_brief.scripts.run_eval` wrapper) may load these files.

| Path | Purpose |
|------|---------|
| `alerts_preservation.json` | Exact source alert IDs + metadata that must survive build |
| `origins.json` | Expected origin mixes / rules per incident |
| `incidents/*.json` | Separation + reconstruction floors (main, SCN-0611, SCN-0612) |
| `appendix_a/` | Ten Appendix A questions × role expectations |

Do not copy golden answers into prompts, LangSmith metadata, or API payloads.
