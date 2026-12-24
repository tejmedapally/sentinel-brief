# Detection content

| Path | What it is |
|------|------------|
| `sigmahq/rules/` | 72 hand-picked SigmaHQ rules, copied unchanged from the commit in `manifest.json` |
| `sigmahq/checksums.json` | SHA-256 of each copied rule; a unit test fails if one is edited |
| `custom/*.yml` | This project's own rules in Sigma format, including Sigma correlation rules for beacons, brute force, password spray and mass file access |
| `event_aliases.json` | Vendor event names mapped to the event types the rules expect |

SigmaHQ rules are under the Detection Rule License (DRL) 1.1. Each file keeps its author, and the UI shows the author beside a match.

## How the three detectors are used

| Detector | Can start the attack chain | Can map ATT&CK |
|----------|----------------------------|----------------|
| SigmaHQ rules | Yes, at medium level or above | Only when the rule names exactly one technique |
| Custom rules | Only rules marked `seed: true` | One technique and one tactic per rule |
| PyOD outliers | No | No |

A SigmaHQ rule can list several techniques it might cover, so copying all of them would claim things the event does not show.

An outlier is a lead. It is `corroborated` when the event is in the correlated chain and `demoted` when it is not.

## Changing rules

1. Edit `custom/*.yml`, or change `sigmahq/manifest.json` and run `uv run python scripts/vendor_sigmahq.py --from-checkout <sigma checkout>` from `backend/`.
2. Bump `CORRELATE_VERSION` in `investigation_graph.py` so cached investigations rebuild.
3. Run the unit tests and the golden eval.

A rule that uses a Sigma feature the matcher does not support fails at load time. The live path reads these local files only.
