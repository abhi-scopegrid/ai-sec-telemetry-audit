# ai-sec-telemetry-audit

Find out whether your SOC could see and respond to misuse of your company's AI apps.

Describe your AI stack in one YAML file. The tool scores six security controls and writes an AI security telemetry readiness report with your gaps, the SIEM evidence to collect, and what to fix first. It runs locally and makes no network calls.

It is a self-reported readiness gap assessment, not a compliance audit or legal advice. See the [methodology](docs/methodology.md) for scoring rules, scope and framework sources.

**See an example:** [input](examples/acme_rag_stack.yaml) → [report](examples/SAMPLE_REPORT.md)

## Screenshots

Running the CLI on Windows and previewing the generated report:

![CLI output and report preview](docs/screenshots/cli-demo.png)

Testing the detection rules against fake events in Kibana Discover (Last 7 days):

| Event counts by action | D4: agent write action without approval |
| --- | --- |
| ![Discover showing event counts by action](docs/screenshots/kibana-esql-counts.jpeg) | ![Discover showing a write tool call without approval](docs/screenshots/kibana-esql-d4.jpeg) |

## Quickstart

Works on Windows, macOS and Linux with Python 3.10 or later.

From the project folder, create a virtual environment:

```
python -m venv .venv
```

Activate it using the command for your system:

| System | Activation command |
| --- | --- |
| Windows (PowerShell) | `.venv\Scripts\Activate.ps1` |
| Windows (Command Prompt) | `.venv\Scripts\activate.bat` |
| macOS / Linux | `source .venv/bin/activate` |

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process Bypass` first, or use `.venv\Scripts\python` instead of `python` in the commands below.

Then install the dependency and run the example:

```
pip install -r requirements.txt
python audit.py examples/acme_rag_stack.yaml
```

This writes `AI_SECURITY_REPORT.md`. To assess your own stack, copy the example to `ai_stack.yaml` and edit it. The comments list the allowed values.

The tests run on Windows, macOS and Linux in GitHub Actions.

## What it checks

| ID | Check | Weight |
| --- | --- | ---: |
| LOG | Prompt and completion logging | 20 |
| PII | PII redaction before inference | 20 |
| AGT | Agent least privilege | 20 |
| RAG | Document permissions carried into RAG | 15 |
| ALT | Active SIEM alerting | 15 |
| TRN | Provider training opt-out | 10 |

Findings are mapped to related items in the OWASP GenAI LLM Top 10 (2026), NIST AI RMF 1.0, ISO/IEC 42001:2023 and the EU AI Act. References were checked on 2026-12-30; see [Framework references](docs/methodology.md#framework-references).

## How scoring works

- A pass earns full points, a partial earns half and a fail earns none.
- Missing or `unknown` answers count as gaps and are listed separately.
- The weakest provider, RAG source or agent tool sets the result for its check.
- If you don't use RAG or agents, set `enabled: false`. That check is left out and the score is rescaled.
- Risk posture is Low (85+), Moderate (65-84), High (40-64) or Critical (below 40).
- Critical gaps, such as an agent that can change data without approval, keep the posture at High or worse.

The weights, thresholds and 90-day log retention baseline are this project's judgment, not an industry standard. They are easy to change in `audit.py`. The full rules, check criteria, limitations and calibration notes are in [docs/methodology.md](docs/methodology.md).

## Use in CI

```
python audit.py ai_stack.yaml -o report.md --fail-under 70
```

| Exit code | Meaning |
| --- | --- |
| 0 | Report written |
| 1 | Report written, but the score is below `--fail-under` |
| 2 | Invalid input or a file error |

`--fail-under` checks only the score. A stack can pass it and still have a critical gap, so read the report too.

## Detection rules

The [production ES|QL detection rule pack](detections/elastic_esql_rules.ndjson) contains seven Kibana-importable Elastic Security rules covering the main findings. Each rule includes a stable `rule_id`, schedule, severity and risk score, required fields, setup guidance, false positives, investigation notes, references and MITRE ATLAS mappings. All rules are disabled on import so you can validate and tune them first. The [rule guide](detections/elastic_esql_rules.md) explains installation, per-rule behavior, tuning and response.

The rules are validated as full ES|QL queries on Elastic 9.6.0 using fake data, and the NDJSON pack was imported into Kibana 9.6.0 through the detection rules API (7/7 accepted). Validation is automated by `scripts/validate_elastic_rules.py`, which checks the rule metadata, creates an isolated temporary data stream, loads the fake events, checks every rule's result and removes the temporary resources. The same query validation runs in GitHub Actions against Elasticsearch 9.6.0. Scheduled alert delivery still needs an HTTPS-enabled staging cluster and has not been tested in the local lab. The [test setup](detections/elastic_test_setup.txt) has fake events and expected results for trying the rules manually.

The [AI audit event contract v1](docs/event-contract.md) defines the JSON events, field requirements and versioning policy, with a JSON Schema in `contracts/ai-audit-events-v1.schema.json` and example payloads in `contracts/examples/`. Validate event files with `python scripts/validate_events.py path/to/events.jsonl`.

To use the rules on your own telemetry, follow the [Using your own production data](docs/using-production-data.md) guide. It covers field mappings, emitting events from your app, importing and adapting the rules, testing each rule, scheduling alerts, and keeping evidence for the report.

## Limits

- The score is based on what you report. The tool does not connect to your systems or verify any control.
- It is a gap assessment, not a compliance audit or legal advice.
- Real input files and reports describe your weaknesses, so don't publish them. `.gitignore` covers the default names only.

## Development

```
pip install -r requirements-dev.txt
python -m unittest discover -s tests
```

To validate the detection rules against a running Elasticsearch cluster (for example the lab in [elastic_test_setup.txt](detections/elastic_test_setup.txt)):

```
python scripts/validate_elastic_rules.py --env-file /path/to/elastic-start-local/.env
```

Use `--help` for URL, credential, timeout and output options. The script checks the production rule pack metadata and deduplication safeguards, never prints secrets, and deletes its temporary data stream, template and pipeline unless `--keep` is passed.

If you change the report, regenerate the sample:

```
python audit.py examples/acme_rag_stack.yaml -o examples/SAMPLE_REPORT.md
```

## License

[Apache 2.0](LICENSE)
