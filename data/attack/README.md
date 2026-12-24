# ATT&CK data (bundled)

- `attack_index.json`: every active Enterprise technique with its ID, name, tactics, a short description and its MITRE link. Both phases read this one file (about 0.35 MB).
- `data_components.json`: ATT&CK data-component coverage, used for gap checks and not for tagging techniques.

The index is built from MITRE's full bundle (about 50 MB), which stays out of git. The app never reads the full bundle, so it can be deleted after a refresh. The index records the bundle's SHA-256 and latest modified date, because this bundle carries no release number.

To refresh, from `backend/`:

```bash
uv run python scripts/refresh_attack.py --from-stix path/to/enterprise-attack.json
```
