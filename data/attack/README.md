# ATT&CK catalogue (bundled)

- `techniques.json` — curated technique id/name/tactics used by deterministic mapping
- `version.json` — catalogue version stamped onto `InvestigationState`
- `data_components.json` — ATT&CK data-component coverage used for gap checks, not technique tagging

Refresh offline (no live-path MITRE fetch):

```bash
python backend/scripts/refresh_attack.py
# or from a downloaded Enterprise STIX bundle:
python backend/scripts/refresh_attack.py --from-stix path/to/enterprise-attack.json
```
