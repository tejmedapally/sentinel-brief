# Golden evaluation pack (FR-017 / US7)

**Isolation rule:** Live ingest, MCP evidence tools, and investigation build **must never** read this directory. Only `evals/run_eval.py` (and the thin `sentinel_brief.scripts.run_eval` wrapper) may load these files.

| Path | Purpose |
|------|---------|
| `origins.json` | Expected origin mixes / rules for the original pack investigation |
| `incidents/main.json` | Reconstruction floors for the single original-pack investigation |
| `appendix_a/` | Ten Appendix A questions × role expectations |

Do not copy golden answers into prompts, LangSmith metadata, or API payloads.
