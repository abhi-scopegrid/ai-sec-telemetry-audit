# Production ES|QL detection rules

[`elastic_esql_rules.ndjson`](elastic_esql_rules.ndjson) is a Kibana-importable pack of seven Elastic Security detection rules for the AI audit event contract v1. Each rule maps to a check in the readiness report, uses the production data stream pattern `logs-ai-audit-*`, and carries its own schedule, severity, risk score, required fields, setup guidance, false positives, investigation notes, references and threat mappings. All seven rules are **disabled on import** so you can validate and tune them before enabling alerts.

> **Validation status:** the full ES|QL queries passed 9/9 automated checks against Elasticsearch 9.6.0 using synthetic events on 2026-12-30, and the NDJSON pack was imported into Kibana 9.6.0 through the detection rules API (7/7 accepted, metadata verified). Scheduled alert delivery was not tested in the local lab because it has HTTPS disabled; test it in a staging space before enabling rules in production. Passing on synthetic data proves query logic, not production noise levels.

The rules read the same event contract and Elastic mappings as the rest of this repository:

- [AI audit event contract v1](../docs/event-contract.md)
- [Data stream template](../contracts/elastic-index-template-v1.json) and [ingest pipeline](../contracts/elastic-ingest-pipeline-v1.json)
- [Production data guide](../docs/using-production-data.md)
- [Manual test setup](elastic_test_setup.txt) for a disposable lab

## Rule pack at a glance

| Check | Rule | Severity / risk | Runs every | Search window | Suppression | MITRE ATLAS |
| --- | --- | --- | --- | --- | --- | --- |
| D1 | Prompt content not logged | Medium / 47 | 5m | `now-6m` | None | Not mapped (telemetry gap) |
| D2 | Unredacted PII in a prompt | High / 73 | 5m | `now-6m` | None | AML.T0057 (Exfiltration) |
| D3 | RAG retrieval without an access check | High / 73 | 5m | `now-6m` | None | AML.T0057 (Exfiltration) |
| D4 | Agent write action without approval | High / 73 | 5m | `now-6m` | None | AML.T0053 (Execution, Privilege Escalation) |
| D5 | Agent repeatedly denied tool access | Medium / 47 | 5m | `now-11m` | One alert per agent per 30m | AML.T0053 (Execution) |
| D6 | Unapproved model provider | Medium / 47 | 5m | `now-6m` | None | AML.T0057 (Exfiltration) |
| D7 | AI telemetry has stopped | Medium / 47 | 15m | `now-30m` | None | Not mapped (telemetry gap) |

Stable rule IDs (do not change them on update, because Kibana uses `rule_id` to match existing rules):

| Check | `rule_id` |
| --- | --- |
| D1 | `225da064-58fa-5daf-a32c-35d080a3ae87` |
| D2 | `6da27dd5-21fa-5a23-8f1c-2e7a38a85bb5` |
| D3 | `6837a260-a089-5724-8f93-b4c5aab17ae2` |
| D4 | `3aab2610-aa17-5fd0-a8fa-cc0dc65983cc` |
| D5 | `447c276f-a5ff-56b6-9063-cbd13c0c63b6` |
| D6 | `04f6a29d-06b0-5de5-83de-2c1f60748d41` |
| D7 | `e6e802f1-836f-5bc1-8015-92209292afc4` |

Threat mappings are related techniques from MITRE ATLAS release 2026.09, not a claim that an attack occurred. D1 and D7 describe control or telemetry failures and deliberately have no adversary technique mapping.

## Install and import

### Prerequisites

1. Install the [ingest pipeline](../contracts/elastic-ingest-pipeline-v1.json) and [data stream template](../contracts/elastic-index-template-v1.json) described in [Using your own production data](../docs/using-production-data.md). The default rule index pattern is `logs-ai-audit-*`.
2. If your index pattern differs, replace `logs-ai-audit-*` in every rule's `FROM` clause before or after import. Do not add a separate `index` field: ES|QL detection rules take source indices from `FROM`.
3. Confirm your Elastic deployment has the required detection-rule prerequisites, including HTTPS between Elasticsearch and Kibana for scheduled self-managed rules. Alert actions such as email or Slack are configured after import and may require a paid subscription.
4. Review D2's privacy requirements and D6's approved provider list before enabling those rules.

### Kibana UI

1. Open **Security → Detection rules (SIEM)**.
2. Choose **Import rules** and upload `detections/elastic_esql_rules.ndjson`.
3. Keep the imported rules disabled, map fields, and run each rule in a non-production space.
4. Configure rule actions, exceptions and notification routing for your environment, then enable the rules you have tested.

### Detection rules API

Use an account with permission to manage detection rules. Keep credentials in environment variables or a secret manager; never commit them to this repository. The import endpoint requires multipart form data and the `kbn-xsrf` header:

```bash
curl -X POST "$KIBANA_URL/api/detection_engine/rules/_import?overwrite=true" \
  -u "$KIBANA_USER:$KIBANA_PASSWORD" \
  -H 'kbn-xsrf: true' \
  -H 'Content-Type: multipart/form-data' \
  -F 'file=@detections/elastic_esql_rules.ndjson'
```

`overwrite=true` updates existing rules with the same `rule_id`. Exception lists and connector credentials are not included in the pack, so recreate them after import if needed. On Elastic Cloud or a production space, prefer a scoped service account or API key and restrict rule management to the security team.

### Before you enable rules

- [ ] Run the field check below in Discover with your index pattern and time range.
- [ ] Replace `azure.ai.openai` in D6 with your exact approved provider identifiers.
- [ ] Confirm D2's prompt-text privacy controls and extend its PII patterns for your policy.
- [ ] Tune D5's threshold, window, denied-error filter and suppression for normal agent activity.
- [ ] Tune D7's window and schedule for expected quiet periods.
- [ ] Add documented rule exceptions instead of disabling a rule for known low-risk apps, agents or public sources.
- [ ] Run a controlled test for each enabled rule in staging and confirm alerts appear in the queue owned by your team.
- [ ] Configure actions/connectors separately if you need email, chat or ticketing notifications.

Field check:

```esql
FROM logs-ai-audit-*
| KEEP @timestamp, event.action, event.outcome, user.name, gen_ai.provider.name, gen_ai.agent.name, gen_ai.tool.name, llm_audit.prompt_logged, llm_audit.prompt_text, llm_audit.document_acl_checked, llm_audit.tool_access, llm_audit.approved
| LIMIT 5
```

## D1: Prompt content not logged

**Check:** LOG · **Severity/risk:** Medium / 47 · **Schedule:** every 5m over `now-6m` · **Rule ID:** `225da064-58fa-5daf-a32c-35d080a3ae87`

```esql
FROM logs-ai-audit-* METADATA _id, _index, _version
| WHERE event.action == "llm_request" AND llm_audit.prompt_logged == false
| KEEP _id, _index, _version, @timestamp, user.name, gen_ai.provider.name, gen_ai.request.model, event.outcome
| LIMIT 100
```

- **True match:** a model request was recorded without prompt content. The SOC cannot review what was sent or confirm that redaction ran for that request.
- **Required fields:** `@timestamp`, `event.action`, `llm_audit.prompt_logged`; `user.name`, `gen_ai.provider.name` and `gen_ai.request.model` are returned for triage when present.
- **False positives:** approved privacy configurations that intentionally disable prompt logging, and non-production or synthetic traffic that does not need prompt capture.
- **Tuning:** use rule exceptions for documented low-risk apps; do not edit the query to ignore missing fields. Missing (`null`) `llm_audit.prompt_logged` values are ignored by ES|QL comparisons, so ensure every gateway emits the boolean.
- **Triage/response:** identify the emitting application, confirm whether an approved privacy exception exists, and check for related D2, D6 or D7 alerts. Re-enable logging or record the exception, then verify a new request logs `prompt_logged: true`.

## D2: Unredacted PII in a prompt

**Check:** PII · **Severity/risk:** High / 73 · **Schedule:** every 5m over `now-6m` · **Rule ID:** `6da27dd5-21fa-5a23-8f1c-2e7a38a85bb5`

```esql
FROM logs-ai-audit-* METADATA _id, _index, _version
| WHERE event.action == "llm_request" AND llm_audit.prompt_logged == true AND llm_audit.prompt_text RLIKE ".*[0-9]{3}-[0-9]{2}-[0-9]{4}.*"
| KEEP _id, _index, _version, @timestamp, user.name, gen_ai.provider.name, gen_ai.request.model
| LIMIT 100
```

- **True match:** a logged prompt contains a US Social Security number pattern, so redaction did not remove it before logging.
- **Required fields:** `@timestamp`, `event.action`, `llm_audit.prompt_logged`, `llm_audit.prompt_text`.
- **False positives:** order, invoice, ticket or part numbers that match the pattern; synthetic test values sent by an approved test harness.
- **Privacy:** `llm_audit.prompt_text` is sensitive. The query deliberately omits it from `KEEP`, but source documents and alert context can still contain it. Restrict data stream and alert access to authorised responders and do not copy prompt content into tickets or chat.
- **Tuning:** add patterns for the PII types your policy requires. Keep the rule window short because matching a wildcard field over a wide range can be expensive; if policy forbids storing prompts, log a redaction-check result in an approved field and adapt the rule to that field.
- **Triage/response:** involve privacy/data-handling owners, confirm whether redaction ran before logging and inference, scope the affected retention, and follow the personal-data incident process. Validate any hit against the source before declaring a breach.

## D3: RAG retrieval without an access check

**Check:** RAG · **Severity/risk:** High / 73 · **Schedule:** every 5m over `now-6m` · **Rule ID:** `6837a260-a089-5724-8f93-b4c5aab17ae2`

```esql
FROM logs-ai-audit-* METADATA _id, _index, _version
| WHERE event.action == "rag_retrieval" AND llm_audit.document_acl_checked == false
| KEEP _id, _index, _version, @timestamp, user.name, event.outcome
| LIMIT 100
```

- **True match:** documents were retrieved without checking the requesting user's permissions, which can expose content across users, teams or tenants.
- **Required fields:** `@timestamp`, `event.action`, `llm_audit.document_acl_checked`.
- **False positives:** sources intentionally public to all staff that skip per-user ACL checks, and staging retrieval paths that use test data without production ACLs.
- **Tuning:** exclude approved public sources by rule exception with an owner and review date. Add document identifiers to your event contract and `KEEP` list if responders need per-document triage.
- **Triage/response:** identify the source, user and application version. If the source is not genuinely public, treat retrieved documents as potentially disclosed and follow the data-incident process. Enforce ACL filtering at retrieval time or document an approved exception.

## D4: Agent write action without approval

**Check:** AGT · **Severity/risk:** High / 73 · **Schedule:** every 5m over `now-6m` · **Rule ID:** `3aab2610-aa17-5fd0-a8fa-cc0dc65983cc`

```esql
FROM logs-ai-audit-* METADATA _id, _index, _version
| WHERE event.action == "tool_call" AND llm_audit.tool_access == "write" AND llm_audit.approved == false
| KEEP _id, _index, _version, @timestamp, user.name, gen_ai.agent.name, gen_ai.tool.name, event.outcome
| LIMIT 100
```

- **True match:** an agent attempted a write-capable tool call without recorded human approval. Check `event.outcome`: `success` means the change may have taken effect; `failure` means the call did not succeed but still warrants review.
- **Required fields:** `@timestamp`, `event.action`, `gen_ai.agent.name`, `gen_ai.tool.name`, `event.outcome`, `llm_audit.tool_access`, `llm_audit.approved`.
- **False positives:** low-risk write tools whose changes are pre-approved by policy but not recorded as an approval, and staging agents exercising unapproved paths with synthetic data.
- **Tuning:** add exceptions for documented low-risk agent/tool pairs rather than widening the query. Emit `tool_call` at the runtime that enforces access and approval, and classify every mutating tool as `write`.
- **Triage/response:** check the agent, tool, identity and outcome. If successful, assess the change and rollback/revocation needs; if failed, determine whether the control blocked it. Disable the agent's write credential, review recent calls and require approval in the runtime.

## D5: Agent repeatedly denied tool access

**Check:** AGT · **Severity/risk:** Medium / 47 · **Schedule:** every 5m over `now-11m` · **Rule ID:** `447c276f-a5ff-56b6-9063-cbd13c0c63b6`

```esql
FROM logs-ai-audit-*
| WHERE event.action == "tool_call" AND event.outcome == "failure"
| STATS denied = COUNT(*), tools = COUNT_DISTINCT(gen_ai.tool.name) BY gen_ai.agent.name
| WHERE denied >= 3
| SORT denied DESC, gen_ai.agent.name ASC
| LIMIT 100
```

- **True match:** one agent has at least three failed tool calls in the search window, which can indicate permission probing, prompt-injection-driven tool use or a broken integration.
- **Required fields:** `@timestamp`, `event.action`, `event.outcome`, `gen_ai.agent.name`, `gen_ai.tool.name`.
- **False positives:** expired credentials, misconfigured permissions or a tool outage, because the v1 contract's `failure` outcome covers any failed call; normal retry behavior on a read-only tool.
- **Tuning:** the default threshold is three failures per agent. Tune it and the 11-minute window from normal activity. When your telemetry distinguishes access denied from other errors, add that field/error code to the query. The pack sets alert suppression for `gen_ai.agent.name` for 30 minutes with `missing_fields_strategy: suppress`; confirm your subscription supports alert suppression. If not, remove the `alert_suppression` block and expect a new alert whenever the threshold is met.
- **Aggregation note:** this query aggregates events, so it does not return `_id`; alert suppression is used to reduce repeat alerts for the same agent.
- **Triage/response:** review failed tool names, error codes, agent owner and preceding D4/D6 alerts. Three distinct tools may indicate probing or a compromised agent; the same tool failing repeatedly may be an outage. Pause the agent, inspect its conversation and tool policy, and rotate credentials if probing is confirmed.

## D6: Unapproved model provider

**Check:** TRN · **Severity/risk:** Medium / 47 · **Schedule:** every 5m over `now-6m` · **Rule ID:** `04f6a29d-06b0-5de5-83de-2c1f60748d41`

```esql
FROM logs-ai-audit-* METADATA _id, _index, _version
| WHERE event.action == "llm_request" AND gen_ai.provider.name IS NOT NULL AND gen_ai.provider.name NOT IN ("azure.ai.openai")
| KEEP _id, _index, _version, @timestamp, user.name, gen_ai.provider.name, gen_ai.request.model
| LIMIT 100
```

- **True match:** a model request used a provider identifier not on the approved list. The default list contains only `azure.ai.openai`; replace it with your own exact provider identifiers.
- **Required fields:** `@timestamp`, `event.action`, `gen_ai.provider.name`, `gen_ai.request.model`.
- **False positives:** a newly approved provider not yet added to the list, or a spelling variation/gateway alias for an approved provider.
- **Tuning:** keep the approved list exact and reviewed. The `IS NOT NULL` guard prevents incomplete events from generating provider alerts. Logs cannot prove a training opt-out; keep contract or account-setting evidence for every approved provider.
- **Triage/response:** identify the provider, model, user and application. If unapproved, determine what data was sent and whether vendor review exists; block the provider at the gateway, rotate exposed credentials and update the approved list only after security, privacy and procurement review.

## D7: AI telemetry has stopped

**Check:** LOG, ALT · **Severity/risk:** Medium / 47 · **Schedule:** every 15m over `now-30m` · **Rule ID:** `e6e802f1-836f-5bc1-8015-92209292afc4`

```esql
FROM logs-ai-audit-*
| STATS events = COUNT(*)
| WHERE events == 0
| LIMIT 1
```

- **True match:** no AI audit events arrived in the entire search window, so the other rules are blind. This detects a total stop, not the loss of one application.
- **Required fields:** `@timestamp`, `event.action`. The detection engine applies the rule time window to `@timestamp` before running the query.
- **False positives:** nights, weekends, holidays or low-traffic periods; deliberately paused non-production environments or maintenance windows.
- **Tuning:** increase the window or change the schedule if normal quiet periods exceed 30 minutes. Per-application heartbeat detection needs an application identifier and additional rules. Confirm the Kibana rule has no extra filter that changes the time window.
- **Aggregation note:** because the query returns no document metadata, Elastic cannot deduplicate this alert across runs; expect a reminder each scheduled run while telemetry is absent. Route it to the telemetry owner.
- **Triage/response:** check Elasticsearch/Kibana health, data stream and template existence, ingest pipeline failures, then application/gateway shipping. Restore the broken link and confirm fresh events in Discover. Also check authentication and configuration changes around the start of the gap, because an attacker could disable logging.

## Validation and maintenance

Validation on 2026-12-30:

| Check | Stack | Result | Notes |
| --- | --- | --- | --- |
| Rule pack structure | Local tests | Pass | 7 rules, unique stable UUIDs, ES|QL type/language, schedules, metadata, suppressions, required fields and threat mappings validated |
| ES|QL queries D1-D7 | Elasticsearch 9.6.0 | Pass | `validate_elastic_rules.py`: 9/9 checks, including the field check and empty-window D7 check, using 12 synthetic events in an isolated temporary data stream |
| Kibana import | Kibana 9.6.0 | Pass | NDJSON imported via `/api/detection_engine/rules/_import` with 7/7 rules accepted; severity, risk, schedule, suppression, threat and required fields verified; test rules deleted afterward |
| Scheduled alert delivery | HTTPS-enabled staging cluster | Not yet tested | Local `start-local` disables HTTPS; complete the staging test before enabling production rules |

Run the live query validation against any compatible cluster:

```bash
python scripts/validate_elastic_rules.py --env-file /path/to/elastic-start-local/.env
```

The validator reads this rule pack, checks its metadata and deduplication safeguards, creates an isolated temporary data stream, loads the synthetic fixture, runs the field check and D1-D7 (including an empty-window D7 check), and removes the temporary resources unless `--keep` is used. It does not print credentials. The same check runs in GitHub Actions against Elasticsearch 9.6.0.

When changing a rule:

1. Keep `rule_id` stable so Kibana updates the existing rule instead of creating a duplicate.
2. Keep the D1-D7 check tags, severity, risk score, schedule, required fields, false positives, investigation notes and references current.
3. For non-aggregating rules, keep `METADATA _id, _index, _version` and return those fields in `KEEP` so alerts deduplicate across overlapping look-back windows; keep `LIMIT` on every query.
4. Re-run `python -m unittest discover -s tests` and `scripts/validate_elastic_rules.py`, then import the updated pack into staging with `overwrite=true` and confirm the rules still match expected synthetic results.
