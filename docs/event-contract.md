# AI audit event contract v1

This contract defines the JSON events expected by the production D1-D7 ES|QL detection rules and the Elastic field mapping used to test them. Version 1 was published on 2026-12-30.

| Artifact | Purpose |
| --- | --- |
| [ai-audit-events-v1.schema.json](../contracts/ai-audit-events-v1.schema.json) | JSON Schema (draft 2020-12) for validating events |
| [contracts/examples](../contracts/examples) | Valid example events for each action |
| [elastic-index-template-v1.json](../contracts/elastic-index-template-v1.json) | Elasticsearch data stream template and field mappings |
| [elastic-ingest-pipeline-v1.json](../contracts/elastic-ingest-pipeline-v1.json) | Ingest pipeline that sets `@timestamp` when an event omits it |
| [elastic_esql_rules.ndjson](../detections/elastic_esql_rules.ndjson) | Kibana-importable production D1-D7 detection rules; see the [rule guide](../detections/elastic_esql_rules.md) |

## Event types

The contract defines three `event.action` values. Detection rule D7 counts any event in the configured index or data stream; the schema validates the three actions the detection rules are written for.

### `llm_request`

Emitted when an application or gateway sends a prompt to a model provider.

| Field | Type | Required | Notes | Rules |
| --- | --- | --- | --- | --- |
| `@timestamp` | string (`date-time`) | Yes | RFC 3339 with timezone. Use the time the request was made. | All |
| `event.action` | string | Yes | `llm_request` | D1, D6 |
| `event.outcome` | string | Yes | `success` or `failure` |  |
| `user.name` | string | Yes | Authenticated user or service identity | D1, D2, D6 |
| `gen_ai.provider.name` | string | Yes | Exact provider string, matched against the approved list | D1, D2, D6 |
| `gen_ai.request.model` | string | Yes | Requested model identifier | D1, D6 |
| `llm_audit.prompt_logged` | boolean | Yes | Whether prompt content was captured in the event | D1 |
| `llm_audit.prompt_text` | string | Yes when `prompt_logged` is `true` | Prompt content or an approved sanitized representation; sensitive | D2 |

### `rag_retrieval`

Emitted when the application retrieves documents for RAG.

| Field | Type | Required | Notes | Rules |
| --- | --- | --- | --- | --- |
| `@timestamp` | string (`date-time`) | Yes | RFC 3339 with timezone | All |
| `event.action` | string | Yes | `rag_retrieval` | D3 |
| `event.outcome` | string | No | `success` or `failure` when known |  |
| `user.name` | string | Yes | The user whose permissions should be checked | D3 |
| `llm_audit.document_acl_checked` | boolean | Yes | `true` only when permissions were actually checked | D3 |

### `tool_call`

Emitted when an agent calls a tool or function.

| Field | Type | Required | Notes | Rules |
| --- | --- | --- | --- | --- |
| `@timestamp` | string (`date-time`) | Yes | RFC 3339 with timezone | All |
| `event.action` | string | Yes | `tool_call` | D4, D5 |
| `event.outcome` | string | Yes | `success` or `failure`; use your access-denied outcome and tune D5 if you can distinguish it | D4, D5 |
| `gen_ai.agent.name` | string | Yes | Agent that invoked the tool | D4, D5 |
| `gen_ai.tool.name` | string | Yes | Tool or function invoked | D4, D5 |
| `llm_audit.tool_access` | string | Yes | `read` or `write` | D4 |
| `llm_audit.approved` | boolean | Yes | Whether human approval was recorded before the call | D4 |
| `user.name` | string | No | Recommended when the call happens on behalf of a user |  |

## Field rules

- **ECS fields:** `event.*`, `user.*` and `gen_ai.*` follow Elastic Common Schema. ECS marks `gen_ai.*` as beta, so names may change in future ECS releases. If they do, update the mapping and rules together in a new contract version.
- **Project fields:** `llm_audit.*` and the `event.action` values are conventions defined by this project. Map your existing logs to them in your pipeline if your application uses different names.
- **Booleans are real booleans:** send JSON `true`/`false`, not strings such as `"true"`. Rules compare fields such as `llm_audit.approved == false`.
- **No nulls for required fields:** a missing or null field is skipped by ES|QL comparisons and can make a rule silently return nothing. Omit optional fields rather than sending `null` for required ones.
- **Exact strings:** `gen_ai.provider.name`, `event.action`, `event.outcome` and `llm_audit.tool_access` are compared as keywords. Use the exact values listed above and keep provider names consistent.
- **`llm_audit.prompt_logged`:** set it to `true` only when prompt content is actually captured and reflected in `prompt_text`. If policy forbids storing prompt content, set `prompt_logged: false`, omit `prompt_text`, and plan to adapt D2 as described in the [production guide](using-production-data.md#prompt-logging-and-privacy).
- **Additional fields:** the schema allows extra properties, but the Elastic template sets `dynamic: false`, so extra fields are not indexed unless you add them to the mapping. Add fields deliberately and avoid indexing untrusted raw text.

## Timestamps

Send the real event time in `@timestamp` as RFC 3339 with a timezone, for example `2026-12-30T10:15:00Z`. Detection rules use event time for their look-back window; ingest delay will otherwise distort when an event falls inside a rule window.

The optional ingest pipeline sets `@timestamp` to ingest time only when the field is missing (`override: false`). That fallback is useful for lab testing but is not a substitute for real event timestamps in production.

## Privacy and access

`llm_audit.prompt_text` is the only field in this contract intended to hold prompt content, and it may contain personal or confidential data:

- Traffic is logged after any redaction step if policy requires redaction. D2 looks for an unredacted PII pattern (a US SSN example) in this field.
- Never use real PII in tests; use synthetic values.
- Restrict access to the data stream and alerts with Elastic role privileges. D2 does not return `prompt_text` in its result, but alerts and source documents can still include it.
- Apply an index lifecycle policy and retention period that match your policy.

## Elasticsearch mapping

[elastic-index-template-v1.json](../contracts/elastic-index-template-v1.json) creates a data stream template for `logs-ai-audit-*` with these types:

| Field | Mapping type |
| --- | --- |
| `@timestamp` | `date` |
| `event.action`, `event.outcome`, `user.name` | `keyword` |
| `gen_ai.provider.name`, `gen_ai.request.model`, `gen_ai.agent.name`, `gen_ai.tool.name` | `keyword` |
| `llm_audit.prompt_logged`, `llm_audit.document_acl_checked`, `llm_audit.approved` | `boolean` |
| `llm_audit.tool_access` | `keyword` |
| `llm_audit.prompt_text` | `wildcard` |

If you change field mappings, update the template before creating new backing indices or roll over the data stream; existing backing indices keep their old mappings. On a cluster that already has a conflicting template for `logs-*`, check template priorities and mappings before installing this one.

## Versioning

- The contract version is in the schema filename and `$id`. Version 1 covers the fields used by the D1-D7 rules in this repository.
- Backward-compatible additions (new optional fields, documentation clarifications, new example files) can be made within v1 without invalidating existing events.
- Breaking changes (renaming or removing required fields, changing a field's type or meaning, or changing requirements so previously valid v1 events become invalid) require a new schema file (`ai-audit-events-v2.schema.json`), updated Elastic mapping, updated rules, and a release note.
- New event actions or rules may be added in v1 only if existing v1 events remain valid; rule-specific fields should be documented in a table like the ones above.

## Validate your events

The repository includes a validator for JSON and JSONL/NDJSON files:

```
pip install -r requirements-dev.txt
python scripts/validate_events.py contracts/examples/llm_request.json
python scripts/validate_events.py path/to/your-events.jsonl
```

The validator checks the schema and RFC 3339 timestamp format. It does not replace mapping or rule checks against a live cluster; see the [production guide](using-production-data.md) and `scripts/validate_elastic_rules.py`.
