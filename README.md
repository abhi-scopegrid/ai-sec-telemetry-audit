# ai-sec-telemetry-audit

Find out whether your SOC could see and respond to misuse of your company's AI apps.

Describe your AI stack in one YAML file. The tool scores six security controls and writes a Markdown report with your gaps, the SIEM evidence to collect, and what to fix first. It runs locally and makes no network calls.

**See an example:** [input](examples/acme_rag_stack.yaml) → [report](examples/SAMPLE_REPORT.md)

## Screenshots

Running the CLI on Windows and previewing the generated report:

![CLI output and report preview](docs/screenshots/cli-demo.png)

Testing the starter rules against fake events in Kibana Discover (Last 7 days):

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

Findings are mapped to related items in the OWASP LLM Top 10 (2025), NIST AI RMF, ISO/IEC 42001 and the EU AI Act.

## How scoring works

- A pass earns full points, a partial earns half and a fail earns none.
- Missing or `unknown` answers count as gaps and are listed separately.
- The weakest provider, RAG source or agent tool sets the result for its check.
- If you don't use RAG or agents, set `enabled: false`. That check is left out and the score is rescaled.
- Risk posture is Low (85+), Moderate (65-84), High (40-64) or Critical (below 40).
- Critical gaps, such as an agent that can change data without approval, keep the posture at High or worse.

The weights, thresholds and 90-day log retention baseline are this project's judgment, not an industry standard. They are easy to change in `audit.py`.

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

[Starter ES|QL rules](detections/elastic_esql_starters.md) cover the main findings. They have been validated as manual ES|QL queries on Elastic 9.6.0 using fake data; scheduled detection-rule alerting has not been tested yet. The [test setup](detections/elastic_test_setup.txt) has fake events and expected results for trying them.

To use the rules on your own telemetry, follow the [Using your own production data](docs/using-production-data.md) guide. It covers field mappings, emitting events from your app, adapting and testing each rule, scheduling alerts, and keeping evidence for the report.

## Limits

- The score is based on what you report. The tool does not connect to your systems or verify any control.
- It is a gap assessment, not a compliance audit or legal advice.
- Real input files and reports describe your weaknesses, so don't publish them. `.gitignore` covers the default names only.

## Development

```
python -m unittest discover -s tests
```

If you change the report, regenerate the sample:

```
python audit.py examples/acme_rag_stack.yaml -o examples/SAMPLE_REPORT.md
```

## License

[Apache 2.0](LICENSE)
