# Using your own production data

This guide covers running the project against your own stack and telemetry instead of the fake events in [elastic_test_setup.txt](../detections/elastic_test_setup.txt).

There are two parts, and they are independent:

1. **Assess your stack.** Fill in `ai_stack.yaml` and run `audit.py`. This is self-reported and offline.
2. **Monitor real AI telemetry.** Send events from your AI app or gateway to Elastic and import the production ES|QL detection rules in [elastic_esql_rules.ndjson](../detections/elastic_esql_rules.ndjson), documented in [elastic_esql_rules.md](../detections/elastic_esql_rules.md).

The local `start-local` lab is for testing queries only. It has HTTPS disabled and should not receive real logs.

## 1. Assess your stack

Copy the example and replace the fictional answers with your own:

```
cp examples/acme_rag_stack.yaml ai_stack.yaml
python audit.py ai_stack.yaml -o AI_SECURITY_REPORT.md
```

Use `unknown` for anything you cannot confirm. Unknown answers earn no credit and appear as gaps. The report lists the SIEM evidence to collect for each answer, so keep that evidence with the report.

## 2. Run the rules on real telemetry

### What you need

- An Elastic deployment with Elasticsearch, Kibana, Elastic Security and ES|QL.
- **HTTPS between Elasticsearch and Kibana** for scheduled detection rules. Self-managed clusters also need `xpack.security.enabled: true` and an `xpack.encryptedSavedObjects.encryptionKey` of at least 32 characters. Elastic Cloud has these by default. Check that your license includes ES|QL detection rules; sending alerts to Slack, email or other external systems needs a paid tier.
- Permission to create index templates, ingest pipelines and detection rules.
- A way to emit structured audit events from your AI application, LLM gateway or logging pipeline (Elastic Agent, OpenTelemetry, Logstash, or the Bulk API).
- Security and privacy approval for whatever prompt content you log. See [Prompt logging and privacy](#prompt-logging-and-privacy).

### Step 1: Choose an index or data stream and map the fields

The production rule pack queries `logs-ai-audit-*`, which matches the production template below. If you choose a different pattern, replace `logs-ai-audit-*` in every rule's `FROM` clause after import.

The production event contract and Elastic assets are versioned in [docs/event-contract.md](event-contract.md). The manual lab in [elastic_test_setup.txt](../detections/elastic_test_setup.txt) uses a disposable template named `aiaudit-test`; do not reuse that lab template in production. Use these versioned assets instead:

- [contracts/ai-audit-events-v1.schema.json](../contracts/ai-audit-events-v1.schema.json) - JSON Schema for events
- [contracts/elastic-ingest-pipeline-v1.json](../contracts/elastic-ingest-pipeline-v1.json) - ingest pipeline `ai-audit-time`
- [contracts/elastic-index-template-v1.json](../contracts/elastic-index-template-v1.json) - data stream template `ai-audit-prod` for `logs-ai-audit-*`

In Kibana, open **Dev Tools** and run the two requests. Paste each file's contents under the matching request line (or load the files with `curl` against your cluster):

```text
PUT _ingest/pipeline/ai-audit-time
<contents of contracts/elastic-ingest-pipeline-v1.json>

PUT _index_template/ai-audit-prod
<contents of contracts/elastic-index-template-v1.json>
```

Notes:

- The pipeline adds the current ingest time only when an event has no `@timestamp`. Sending the real event time is better, because ingest delay will not distort rule windows.
- `dynamic: false` indexes only the fields in the template and silently drops anything else. Add every field you need to the mapping, or set `dynamic` to `true` if you accept the mapping-growth risk.
- `event.*`, `user.*` and `gen_ai.*` are Elastic Common Schema fields; ECS marks `gen_ai.*` as beta. `llm_audit.*` and the `event.action` values are this project's conventions. If your logs already use different names, change both the mapping and the rules to match.
- If your cluster already has an ECS-compatible template for `logs-*`, check that it does not conflict with this one (for example, `gen_ai.*` may already be defined).

### Step 2: Emit events from your application

An event type is only useful if the fields the rules need are populated. Missing fields are skipped by comparisons such as `== false`, so an incomplete event stays silent. The full field definitions, conditional requirements, privacy notes and versioning policy are in the [AI audit event contract v1](event-contract.md), with examples in [contracts/examples](../contracts/examples).

| Event (`event.action`) | Required fields | Used by |
| --- | --- | --- |
| `llm_request` | `@timestamp`, `event.action`, `event.outcome`, `user.name`, `gen_ai.provider.name`, `gen_ai.request.model`, `llm_audit.prompt_logged`; plus `llm_audit.prompt_text` when logging prompts | D1, D2, D6 |
| `rag_retrieval` | `@timestamp`, `event.action`, `user.name`, `llm_audit.document_acl_checked` | D3 |
| `tool_call` | `@timestamp`, `event.action`, `event.outcome`, `gen_ai.agent.name`, `gen_ai.tool.name`, `llm_audit.tool_access`, `llm_audit.approved` | D4, D5 |
| Any AI event | `@timestamp`, `event.action` | D7 |

Example events to send to `logs-ai-audit-default/_bulk`:

```json
POST logs-ai-audit-default/_bulk?refresh=true
{"create":{}}
{"@timestamp":"2026-12-30T10:15:00Z","event":{"action":"llm_request","outcome":"success"},"user":{"name":"jane.doe"},"gen_ai":{"provider":{"name":"azure.ai.openai"},"request":{"model":"gpt-4o"}},"llm_audit":{"prompt_logged":true,"prompt_text":"Summarise the ticket [REDACTED]"}}
{"create":{}}
{"@timestamp":"2026-12-30T10:15:02Z","event":{"action":"rag_retrieval","outcome":"success"},"user":{"name":"jane.doe"},"llm_audit":{"document_acl_checked":true}}
{"create":{}}
{"@timestamp":"2026-12-30T10:15:05Z","event":{"action":"tool_call","outcome":"success"},"gen_ai":{"agent":{"name":"support-agent"},"tool":{"name":"update_ticket"}},"llm_audit":{"tool_access":"write","approved":true}}
```

Where to emit from:

- **LLM gateway or proxy:** the best place for `llm_request`, provider and model. One gateway can cover many apps.
- **RAG service or retrieval layer:** emit `rag_retrieval` where you know whether a permission check ran.
- **Agent or tool runtime:** emit `tool_call` at the layer that enforces access and approval, not inside the model.
- **Existing logging pipeline:** map your current fields to this schema in an ingest pipeline or Logstash filter so the application does not need to change.

Useful field values:

- `llm_audit.tool_access`: `read` or `write`. D4 alerts on `write` with `approved: false`.
- `llm_audit.approved`: set it for every tool call. `false` means no human approval was recorded.
- `event.outcome`: `success` or `failure`. D5 counts `failure` tool calls; use your real access-denied outcome if you can, and tune D5 to it.
- `llm_audit.document_acl_checked`: `true` only when permissions were actually checked, not when the source is assumed public.

### Prompt logging and privacy

D2 searches `llm_audit.prompt_text` for unredacted PII patterns. That field is sensitive:

- If policy forbids storing raw prompts, do not populate `prompt_text` with raw content. D2 will not work as written; log a redaction-check result or an approved sanitized field instead and adjust D2.
- Restrict access to the data stream with Elastic role privileges. D2 leaves the prompt text out of its result, but alerts and source documents can still include it.
- Set an index lifecycle policy and retention period that match your policy.
- Never send real PII through test prompts. Use synthetic values when testing D2.

### Step 3: Check that data arrives and fields are mapped

In Kibana **Discover** (ES|QL) with a suitable time range:

```esql
FROM logs-ai-audit-*
| STATS events = COUNT(*) BY event.action
| SORT event.action
```

Then run the field check with your index pattern:

```esql
FROM logs-ai-audit-*
| KEEP @timestamp, event.action, event.outcome, user.name, gen_ai.provider.name, gen_ai.agent.name, gen_ai.tool.name, llm_audit.prompt_logged, llm_audit.prompt_text, llm_audit.document_acl_checked, llm_audit.tool_access, llm_audit.approved
| LIMIT 5
```

Validate your event payloads locally against the schema before or alongside ingestion:

```
pip install -r requirements-dev.txt
python scripts/validate_events.py path/to/your-events.jsonl
```

Check:

- [ ] Events appear for all three actions you expect to emit.
- [ ] The field check returns rows instead of an "Unknown column" error, and the fields you need are populated rather than null.
- [ ] A raw event (expand a row or search the document) has the expected types: booleans for `prompt_logged`, `document_acl_checked` and `approved`, strings for actions, agents, tools and providers.

### Step 4: Import and adapt the production rule pack

Import [detections/elastic_esql_rules.ndjson](../detections/elastic_esql_rules.ndjson) into Kibana Security. The pack contains all seven D1-D7 ES|QL rules with stable `rule_id`s, schedules, severities, risk scores, required fields, setup notes, false positives, investigation notes, references and MITRE ATLAS mappings. Every rule is **disabled on import**. See [elastic_esql_rules.md](../detections/elastic_esql_rules.md) for the full rule guide, import commands and per-rule tuning.

In Kibana Security, open **Detection rules (SIEM) → Import rules** and upload the NDJSON file. From the API:

```bash
curl -X POST "$KIBANA_URL/api/detection_engine/rules/_import?overwrite=true" \
  -u "$KIBANA_USER:$KIBANA_PASSWORD" \
  -H 'kbn-xsrf: true' \
  -H 'Content-Type: multipart/form-data' \
  -F 'file=@detections/elastic_esql_rules.ndjson'
```

Adapt after import, before enabling:

- Change `logs-ai-audit-*` in each rule's `FROM` clause only if you did not use the production template's index pattern.
- In D6, replace `"azure.ai.openai"` with your approved provider list. Match the exact strings your application logs and keep the `IS NOT NULL` guard.
- In D2, add patterns for the PII types your policy requires. See [Prompt logging and privacy](#prompt-logging-and-privacy).
- In D5, tune the failure threshold, 11-minute search window, denied-error filter and 30-minute alert suppression from normal activity. If your subscription does not support alert suppression, remove the `alert_suppression` block and expect repeat alerts.
- In D7, tune the 15-minute interval and 30-minute window for expected quiet periods.

Keep the `METADATA _id, _index, _version` clause and the `KEEP` columns that return those fields on single-event rules. Elastic uses those metadata fields to deduplicate alerts across rule runs. D5 and D7 aggregate events and do not need them. Keep `LIMIT` on every query.

Use rule exceptions for documented low-risk apps, agents, tools or public RAG sources instead of disabling a whole rule or editing its query. Exception lists and connector actions are not included in the NDJSON pack; create them for your environment after import.

### Step 5: Test the real pipeline

Use a staging tenant or a test user, not the repo's fake events, and trigger real activity through the actual application:

- [ ] **D1:** make a model request through an app that does not log prompt content (or temporarily set `prompt_logged: false` in a staging path).
- [ ] **D2:** send a test prompt containing a fake SSN such as `000-00-0000` (use a value that is not a real person's).
- [ ] **D3:** retrieve a document where the permission check is skipped or disabled in staging.
- [ ] **D4:** have an agent call a write tool without approval, with approval enforced as a test toggle.
- [ ] **D5:** make three denied tool calls for one agent in the rule window.
- [ ] **D6:** send a request through a provider string not on your approved list, or use a staging app with an unapproved provider value.
- [ ] **D7:** in a staging environment, pause AI traffic or log shipping for longer than the rule window.

For each rule, confirm the query returns the controlled event and no unexpected rows. Tune exclusions (for example approved apps, public RAG sources or low-risk writes) before scheduling.

### Step 6: Review schedules and enable detection rules

The imported rules already have production-oriented defaults, but do not enable them until you have completed the staging tests in Step 5:

1. Open **Detection rules (SIEM)** and review the imported disabled rules D1-D7.
2. Confirm the schedule and severity/risk for each rule. D1-D4 and D6 run every 5 minutes over `now-6m`; D5 runs every 5 minutes over `now-11m` with 30-minute suppression per agent; D7 runs every 15 minutes over `now-30m`. See the rule guide for the full metadata table.
3. Run each rule in preview or against staging data and confirm it executes without errors and produces the expected result.
4. Configure rule actions and notification routing for your environment if needed. Connectors and exception lists are not part of the rule pack.
5. Enable the rules one at a time after their controlled test from Step 5 passes. Repeat a controlled test and confirm an alert appears in your owned queue. If you connected an external action such as Slack or email, confirm delivery.
6. Record the rule IDs, enabled state, exceptions and test alert as evidence for the report.

Near-real-time is expected: alerts appear on the rule schedule, not instantly. External alert actions and alert suppression may require a paid subscription. D7 has no document metadata to deduplicate alerts, so it will remind on each schedule while telemetry is absent.

### Step 7: Keep evidence for the audit report

The report's **Required SIEM evidence** section maps each check to proof. Keep:

- An example event for each action, showing the required fields.
- A screenshot or export of each imported rule's query, schedule, exceptions and enabled state. Use **Detection rules (SIEM) → Export** or the detection rules API to export your tuned rules.
- A test alert with timestamp, assignee and closure notes.
- The field check output and any tuning notes.
- For D6, contract or admin-setting evidence that each provider is opted out of training. Logs cannot prove this.
- For ALT, the enabled rule list and proof that at least one alert was delivered and closed.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `Unknown column` in ES|QL | Field is not in the mapping | Add it to the index template and reindex or roll over the data stream |
| Rule returns no rows but events exist | Field is null or missing; `== false` skips it | Populate the field, or check the comparison against the actual value |
| D4 does not fire | `tool_access` is not exactly `write`, or `approved` is missing | Check the event and mapping types |
| D2 is slow or errors | Large wildcard field or wide time range | Keep the rule window short; consider a dedicated redaction-status field |
| Scheduled rule errors on a local cluster | HTTPS is disabled or encryption key is missing | Use Elastic Cloud or an HTTPS-enabled self-managed cluster |
| D7 alerts every night | Traffic is naturally quiet | Use a longer window and a threshold or schedule that fits your traffic |
| D5 alerts every run or suppression is rejected | Subscription does not support alert suppression, or the rule was imported without it | Remove `alert_suppression` during/after import and rely on threshold tuning, or upgrade the subscription |
| Import rejects a rule | Older stack or missing required privileges | Check the Kibana/Elastic version, use an account with rule-management privileges, and inspect the API import error |

## Limits

- The rules only see events your application emits. If a path is not instrumented, it is invisible.
- These detections find specific policy violations, not all misuse or prompt injection.
- Passing a query on sample data shows the logic works; it does not show how noisy the rule is on your real traffic.
- A detection rule alert is not proof of compliance. Keep the evidence and review it with your security and compliance owners.
