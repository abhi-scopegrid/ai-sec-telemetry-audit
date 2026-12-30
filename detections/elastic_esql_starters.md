# Starter ES|QL detections

> **Status: validated as full ES|QL queries on Elastic 9.6.0 with fake data, both manually and by `scripts/validate_elastic_rules.py` (see Validation log).** Test and tune these before relying on them. Scheduled detection-rule alerting has not been tested yet.

Each rule supports a check in the audit report. To try them with fake data, use the [test setup](elastic_test_setup.txt). The event fields are defined in the [AI audit event contract v1](../docs/event-contract.md). To run them on your own telemetry, see the [production data guide](../docs/using-production-data.md).

## Before you start

**Index:** the rules use `logs-aiaudit.events-*`. Replace it with your own index pattern.

**Fields:** `event.*`, `user.*` and `gen_ai.*` are Elastic Common Schema (ECS) fields. ECS marks `gen_ai.*` as beta. `llm_audit.*` fields and the `event.action` values are this project's own conventions, so map them to your logs.

**Check that your fields exist** before running a rule. An "Unknown column" error means a field isn't mapped:

```esql
FROM logs-aiaudit.events-*
| KEEP @timestamp, event.action, event.outcome, user.name, gen_ai.provider.name, gen_ai.agent.name, gen_ai.tool.name, llm_audit.prompt_logged, llm_audit.prompt_text, llm_audit.document_acl_checked, llm_audit.tool_access, llm_audit.approved
| LIMIT 5
```

**Null values:** comparisons such as `== false` skip events where the field is missing. If your app omits a field, the rule stays silent.

**Schedule:** start with a 5-minute interval and 5 minutes of extra look-back.

| Rule | Check | Suggested severity |
| --- | --- | --- |
| D1 Prompt content not logged | LOG | Medium |
| D2 Unredacted PII in a prompt | PII | High |
| D3 RAG retrieval without an access check | RAG | High |
| D4 Agent write action without approval | AGT | High |
| D5 Agent repeatedly denied tool access | AGT | Medium |
| D6 Unapproved model provider | TRN | Medium |
| D7 AI telemetry has stopped | LOG, ALT | Medium |

## D1: Prompt content not logged

```esql
FROM logs-aiaudit.events-* METADATA _id, _index, _version
| WHERE event.action == "llm_request" AND llm_audit.prompt_logged == false
| KEEP _id, _index, _version, @timestamp, user.name, gen_ai.provider.name, gen_ai.request.model
```

- **True match:** a model request was recorded without its prompt.
- **False positives:** apps where content logging is off for approved privacy reasons.
- **Tuning:** exclude approved apps by name.

## D2: Unredacted PII in a prompt

```esql
FROM logs-aiaudit.events-* METADATA _id, _index, _version
| WHERE llm_audit.prompt_text RLIKE ".*[0-9]{3}-[0-9]{2}-[0-9]{4}.*"
| KEEP _id, _index, _version, @timestamp, user.name, gen_ai.provider.name
```

- **True match:** a prompt contains a US Social Security number pattern after redaction should have run.
- **False positives:** order or part numbers in the same format.
- **Tuning:** add patterns for the PII you handle. This can be slow on large indices, so keep the time range short.
- **Note:** the query leaves the prompt text out of its output. Alerts may still copy source fields, so restrict access to them.

## D3: RAG retrieval without an access check

```esql
FROM logs-aiaudit.events-* METADATA _id, _index, _version
| WHERE event.action == "rag_retrieval" AND llm_audit.document_acl_checked == false
| KEEP _id, _index, _version, @timestamp, user.name
```

- **True match:** documents were retrieved without checking the user's permissions.
- **False positives:** sources that are public to all staff.
- **Tuning:** exclude public sources, and add your document ID field to the output.

## D4: Agent write action without approval

```esql
FROM logs-aiaudit.events-* METADATA _id, _index, _version
| WHERE event.action == "tool_call" AND llm_audit.tool_access == "write" AND llm_audit.approved == false
| KEEP _id, _index, _version, @timestamp, gen_ai.agent.name, gen_ai.tool.name, event.outcome
```

- **True match:** an agent attempted to change data without human approval. Check `event.outcome` to see whether it succeeded.
- **False positives:** low-risk writes that are approved by policy.
- **Tuning:** exclude specific agent and tool pairs, not whole agents.

## D5: Agent repeatedly denied tool access

```esql
FROM logs-aiaudit.events-*
| WHERE event.action == "tool_call" AND event.outcome == "failure"
| STATS denied = COUNT(*), tools = COUNT_DISTINCT(gen_ai.tool.name) BY gen_ai.agent.name
| WHERE denied >= 3
```

- **True match:** an agent is probing for access, possibly after prompt injection.
- **False positives:** expired credentials or a tool outage, since `failure` covers any failed call.
- **Tuning:** filter on your access-denied error code, and set the threshold from normal activity.

## D6: Unapproved model provider

```esql
FROM logs-aiaudit.events-* METADATA _id, _index, _version
| WHERE event.action == "llm_request" AND gen_ai.provider.name NOT IN ("azure.ai.openai")
| KEEP _id, _index, _version, @timestamp, user.name, gen_ai.provider.name, gen_ai.request.model
```

- **True match:** company data went to a provider that hasn't been reviewed for training opt-out.
- **False positives:** a newly approved provider, or a different spelling of an approved one.
- **Tuning:** replace the list with your approved providers. Logs can't prove opt-out, so keep contract evidence too.

## D7: AI telemetry has stopped

```esql
FROM logs-aiaudit.events-*
| STATS events = COUNT(*)
| WHERE events == 0
```

- **True match:** no AI events arrived in the rule's time window, so other rules are blind.
- **False positives:** nights, weekends and low-traffic apps.
- **Tuning:** use a longer window, such as 1 hour or more. This sees only a total stop, not the loss of one app.

## Validation log

Update this after testing. Passing on fake data shows the logic works, not how noisy a rule is in production.

| Rule | Elastic version | Date | Result | Notes |
| --- | --- | --- | --- | --- |
| D1 | 9.6.0 | 2026-12-30 | Pass | 1 row: `test-user1`; shortened and full query matched |
| D2 | 9.6.0 | 2026-12-30 | Pass | 1 row: `test-user2`; shortened and full query matched |
| D3 | 9.6.0 | 2026-12-30 | Pass | 1 row: `test-user3`; shortened and full query matched |
| D4 | 9.6.0 | 2026-12-30 | Pass | 1 row: `finance-agent` / `delete_invoice`; shortened and full query matched |
| D5 | 9.6.0 | 2026-12-30 | Pass | 1 row: `helpdesk-agent`, denied = 3, tools = 3; shortened and full query matched |
| D6 | 9.6.0 | 2026-12-30 | Pass | 1 row: `unapproved-provider`; shortened and full query matched |
| D7 | 9.6.0 | 2026-12-30 | Pass | 0 rows for last hour; 1 row (`events = 0`) for a day last year |

Automated validation: `python scripts/validate_elastic_rules.py` on Elastic 9.6.0, 2026-12-30, passed 9/9 checks (field check and D1-D7, including an empty-window D7 check). It loads the 12 fake events into an isolated temporary data stream and removes it afterwards. The same check runs in GitHub Actions. Scheduled detection-rule alerting is still untested; the local `start-local` lab has HTTPS disabled, so use an HTTPS-enabled cluster for section 7 of the test setup.
