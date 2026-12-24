# Detection pattern pack

This directory holds the versioned, deterministic indicator lists used by seed
detection and ATT&CK behavior matching.

- `patterns.json` — indicator values, event-name aliases, thresholds, rule
  provenance, and source citations.

ATT&CK JSON supplies technique IDs and tactics. It does not supply process
names, command tokens, ports, or logon-type spellings. Those indicators come
from the public sources cited in `patterns.json`.

Refresh process:

1. Review the cited Sigma, Elastic, LOLBAS, Microsoft, and IANA sources.
2. Update indicator values and `version` in `patterns.json`.
3. Run unit tests and the golden eval.

The live investigation path reads this local file only. It does not download
Sigma, LOLBAS, or MITRE content per request.
