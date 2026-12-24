# Canonical event schema

`canonical_fields.json` maps source-specific SIEM field names onto an ECS-inspired
canonical schema.

- Original pack fields stay in `raw_fields` for citation drill-down.
- Correlation, ATT&CK matching, MCP host/user search, and gap checks read
  canonical names first, then aliases.
- This is a field map, not a full OCSF class model. Live packs keep the four
  source types `endpoint`, `auth`, `network`, and `cloud_storage`.

Parse sorts events by UTC timestamp after the map is applied.
