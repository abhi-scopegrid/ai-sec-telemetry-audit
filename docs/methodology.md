# Methodology

This document explains how `audit.py` scores an AI stack, what the report does and does not claim, and how the framework references were checked. It applies to report version 0.2.0 and was last reviewed on 2026-12-30.

## Purpose and scope

`ai-sec-telemetry-audit` is a **self-reported AI security telemetry readiness assessment**. It asks about six controls that determine whether a security team could see and respond to misuse of an AI application:

- **LOG:** prompt and completion logging
- **PII:** PII redaction before inference and logging
- **AGT:** agent least privilege, approval and scoped credentials
- **RAG:** document permissions carried into retrieval
- **ALT:** active SIEM alerting and tested response
- **TRN:** provider training opt-out with evidence

It is **not**:

- a compliance audit, certification, or legal opinion;
- a technical verification that any control exists (the CLI makes no network calls and checks no systems);
- an exhaustive AI security assessment. Controls such as prompt injection defenses, model supply chain, output handling, data poisoning, incident response, access control on logs, and privacy rights are outside this version's scope.

The CLI does not check mapped fields, detection rules or alerts in Elastic. Any SIEM evidence listed in the report must be collected and reviewed separately; the [production guide](using-production-data.md) and `scripts/validate_elastic_rules.py` cover testing the rules against Elastic.

## Inputs and validation

- Input is one YAML file. Unknown fields and invalid values are rejected with a file path and field name.
- Missing answers, or answers set to `unknown`, earn no credit and are listed separately.
- The weakest provider, RAG source, or agent tool sets the result for its check.
- If `rag.enabled` or `agents.enabled` is `false`, that check is marked `N/A`, its weight is removed, and the score is rescaled so the remaining weights total 100.
- Text from the YAML file is escaped before being written to Markdown so it cannot change the report structure.

## Status and scoring

Each scored check gets one of three statuses:

| Status | Rule | Points |
| --- | --- | --- |
| PASS | No gaps found for the check | Full weight |
| PARTIAL | One or more partial gaps, and no failing gap | Half weight |
| FAIL | At least one failing gap | 0 |

Check weights:

| ID | Check | Weight |
| --- | --- | ---: |
| LOG | Prompt and completion logging | 20 |
| PII | Pre-inference PII redaction | 20 |
| AGT | Agent least privilege | 20 |
| RAG | RAG document ACL inheritance | 15 |
| ALT | Active SIEM alerting | 15 |
| TRN | Provider training opt-out | 10 |
| **Total** | | **100** |

The readiness score is `floor(100 * earned points / available points)`, rounded down so the score never overstates readiness.

Risk posture:

| Score | Posture |
| --- | --- |
| 85-100 | Low |
| 65-84 | Moderate |
| 40-64 | High |
| Below 40 | Critical |

**Critical gaps override the score band.** If any critical gap is present, a Low or Moderate posture is raised to High. A critical gap is a control the project treats as unacceptable to leave open regardless of other strengths: unapproved agent write access, missing agent inventory, absent RAG access checks, no pre-inference PII redaction, or unknown answers for those controls. A critical gap does not automatically make the posture Critical; the score band and the gap flag are reported separately.

## Check criteria

### LOG: Prompt and completion logging (20 points)

| Question | Result if true | Result if false or unknown |
| --- | --- | --- |
| Log prompts | Pass | Fail (0 points for LOG) |
| Log completions | Pass | Fail (0 points for LOG) |
| User identity on events | Pass | Partial gap only |
| Logs sent to the SIEM | Pass | Partial gap only |
| Retention is at least 90 days | Pass | Partial gap if fewer than 90 days or unknown |

The 90-day retention baseline is this project's judgment, not a regulatory requirement. Longer retention may be required by law or policy. Logging prompts or completions is treated as essential to the check; the other three items can only reduce the result to PARTIAL.

### PII: Pre-inference PII redaction (20 points)

| Question | Result |
| --- | --- |
| Redaction before inference = `all` | Pass for this part |
| Redaction before inference = `some` | Partial gap |
| Redaction before inference = `none` or `unknown` | Fail and critical gap |
| Redaction before logging = `true` | Pass for this part |
| Redaction before logging = `false` or `unknown` | Partial gap only |

PASS requires `before_inference: all` and `before_logging: true`. Otherwise the check is PARTIAL unless pre-inference redaction is `none` or `unknown`, which makes it FAIL.

### AGT: Agent least privilege (20 points)

If `agents.enabled` is unknown, or no agent tools are listed, the check fails with a critical gap.

For each agent tool:

| Condition | Result |
| --- | --- |
| Tool inventory for the agent is missing | Fail, critical gap |
| Access level is unknown | Partial gap, and treated as write for approval checks |
| Access is `read` | Human approval is not required |
| Access is `write` (or unknown treated as write) and human approval is not confirmed | Fail, critical gap |
| Scoped credentials are not confirmed | Partial gap only |

The weakest tool sets the check result.

### RAG: RAG document ACL inheritance (15 points)

If `rag.enabled` is unknown, or no sources are listed, the check fails with a critical gap.

For each RAG source:

| ACL inheritance | Result |
| --- | --- |
| `enforced` | Pass for this source |
| `partial` | Partial gap |
| `none` or `unknown` | Fail and critical gap |

The weakest source sets the check result. If `rag.enabled` is `false`, the check is N/A and excluded from scoring.

### ALT: Active SIEM alerting (15 points)

| Question | Result if true | Result if false or unknown |
| --- | --- | --- |
| Alert rules enabled | Pass | Fail (0 points for ALT) |
| Alerts routed to an owned queue | Pass | Partial gap only |
| End-to-end alert testing done | Pass | Partial gap only |

PASS requires all three; PARTIAL requires enabled rules with at least one partial gap. The test setup for Elastic detection rules is in [elastic_test_setup.txt](../detections/elastic_test_setup.txt); production use is covered in [using-production-data.md](using-production-data.md).

### TRN: Provider training opt-out (10 points)

If no providers are listed, the check fails with a missing-answer gap.

For each provider, the weakest state sets the check result:

| Training opt-out value | Result |
| --- | --- |
| `verified` with evidence recorded | Pass for this provider |
| `verified` without evidence | Partial gap |
| `claimed` | Partial gap |
| `not_opted_out` | Fail |
| `unknown` | Fail, missing-answer gap |

Logs and contracts are both needed for evidence: the ES|QL rules can show which providers were used, but only contract or admin-setting records can show a training opt-out. See `docs/using-production-data.md`.

## Remediation priorities

Gaps are deduplicated by check and recommended action, then ordered:

- **P1:** critical gap
- **P2:** failed gap that is not critical
- **P3:** partial gap

Within a priority, higher-weight checks come first.

## Framework references

The report maps each check to related references from four frameworks. These are **related references only**: a passing check does not establish that a framework requirement is met, and the mapping is not exhaustive or a legal interpretation.

All references below were checked on **2026-12-30** against the named publications.

| Check | Framework | Reference | Related topic | Source and scope note |
| --- | --- | --- | --- | --- |
| LOG | NIST AI RMF 1.0 | MEASURE 2.4 | Monitor AI system behavior in production | NIST AI 100-1 (January 2023), Table 3: "The functionality and behavior of the AI system and its components ... are monitored when in production." |
| LOG | ISO/IEC 42001:2023 | A.6.2.8 | AI system recording of event logs | Annex A control. Consult a licensed copy of the standard for normative text. |
| LOG | EU AI Act | Art. 12; Art. 26(6) | Record-keeping and deployer log retention (high-risk systems only) | Regulation (EU) 2024/1689. Art. 12 requires automatic logging for high-risk systems; Art. 26(6) requires deployers to keep logs for at least six months in most cases. Not legal advice. |
| PII | OWASP GenAI LLM Top 10 2026 | LLM02:2026 | Sensitive Information Disclosure | Published 2026-08-04; same ID and name as the 2025 release. |
| PII | NIST AI RMF 1.0 | MEASURE 2.10 | Examine and document privacy risk | NIST AI 100-1, Table 3: privacy risk is examined and documented. |
| AGT | OWASP GenAI LLM Top 10 2026 | LLM03:2026 | Excessive Agency | Moved from LLM06:2025 to LLM03 in the 2026 release. |
| AGT | NIST AI RMF 1.0 | MAP 3.5 | Define human oversight processes | NIST AI 100-1, Table 2. |
| RAG | OWASP GenAI LLM Top 10 2026 | LLM09:2026 | Vector and Embedding Weaknesses | Moved from LLM08:2025 to LLM09 in the 2026 release. |
| RAG | OWASP GenAI LLM Top 10 2026 | LLM02:2026 | Sensitive Information Disclosure | Data leakage through retrieval. |
| ALT | NIST AI RMF 1.0 | MANAGE 4.1 | Post-deployment monitoring plans | NIST AI 100-1, Table 4: post-deployment monitoring plans are implemented. |
| ALT | ISO/IEC 42001:2023 | A.6.2.6 | AI system operation and monitoring | Annex A control. Consult a licensed copy for normative text. |
| TRN | NIST AI RMF 1.0 | GOVERN 6.1 | Third-party AI risk policies | NIST AI 100-1, Table 1: policies for risks associated with third-party entities. |
| TRN | ISO/IEC 42001:2023 | A.10.3 | Suppliers | Annex A control for supplier relationships. Consult a licensed copy for normative text. |

### Sources

- **NIST AI RMF 1.0:** NIST AI 100-1, January 2023, <https://doi.org/10.6028/NIST.AI.100-1>. NIST released a draft update (SI RMF 2.0) for public comment on 2026-12-09; these mappings use AI RMF 1.0 and should be reviewed when a final update is published.
- **ISO/IEC 42001:2023:** <https://www.iso.org/standard/42001>. Control numbers and titles follow Annex A (Table A.1), verified against publicly available control listings. The standard is paywalled; consult a licensed copy for authoritative wording.
- **OWASP GenAI LLM Top 10 2026:** <https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/> (published 2026-08-04). The 2026 release renumbered several entries from 2025: Excessive Agency is now LLM03:2026 and Vector and Embedding Weaknesses is now LLM09:2026. Earlier versions of this report used the 2025 IDs.
- **EU AI Act:** Regulation (EU) 2024/1689, as amended by Regulation (EU) 2026/1744 (Digital Omnibus) in the consolidated text of 2026-07-27, <https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng>. Articles 12 and 26(6) apply to high-risk AI systems as defined in the Regulation; applicability and obligations vary by role and use case. This project is not a source of legal advice.

### Keeping references current

Framework names, numbering and guidance change. Review these mappings at least every quarter, and immediately when a referenced framework publishes a major revision. Record the review date and any changes in the repository history. Do not describe a passing report as compliance with any framework.

## Calibration and known limits

The weights, status thresholds, 90-day retention baseline and risk bands are the project's judgment. They have not been validated against a representative sample of real organizations or against auditor outcomes. Treat the score as a structured conversation aid, not a measurement standard.

Known limits:

- Answers are self-reported and may be optimistic or incomplete.
- A single weak source, tool or provider determines its check result; this is deliberate but hides nuance.
- The critical-gap cap can produce a High posture with a score of 85 or more.
- The framework mapping covers a small subset of references and changes over time.
- Real input files and reports describe security weaknesses. Do not commit them to public repositories; see `.gitignore`.

## Evidence and review

The report lists required SIEM evidence for each applicable check. To support an assessment:

1. Keep the completed `ai_stack.yaml` with the report.
2. Collect the evidence listed under **Required SIEM evidence**, including test events and alert records.
3. Re-run the assessment when controls, providers, agents or RAG sources change.
4. Have the report reviewed by the control owners before sharing it or using it for decisions.
