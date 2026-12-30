#!/usr/bin/env python3
"""Score an AI stack's security telemetry readiness from a YAML description."""

import argparse
import datetime as dt
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

__version__ = "0.2.0"

UNKNOWN = "unknown"
YES_NO = (True, False, UNKNOWN)
MIN_RETENTION_DAYS = 90

# Tuples list allowed values. Anything omitted from the input becomes "unknown".
SCHEMA = {
    "organization": str,
    "application": str,
    "assessment_date": dt.date,
    "providers": [{
        "name": str,
        "training_opt_out": ("verified", "claimed", "not_opted_out", UNKNOWN),
        "evidence": str,
    }],
    "logging": {
        "prompts": YES_NO,
        "completions": YES_NO,
        "user_identity": YES_NO,
        "sent_to_siem": YES_NO,
        "retention_days": int,
    },
    "pii_redaction": {
        "before_inference": ("all", "some", "none", UNKNOWN),
        "before_logging": YES_NO,
    },
    "rag": {
        "enabled": YES_NO,
        "sources": [{"name": str, "acl_inheritance": ("enforced", "partial", "none", UNKNOWN)}],
    },
    "agents": {
        "enabled": YES_NO,
        "items": [{
            "name": str,
            "tools": [{
                "name": str,
                "access": ("read", "write", UNKNOWN),
                "human_approval": YES_NO,
                "scoped_credentials": YES_NO,
            }],
        }],
    },
    "siem": {
        "platform": str,
        "alert_rules_enabled": YES_NO,
        "alerts_routed": YES_NO,
        "alerts_tested": YES_NO,
    },
}


@dataclass
class Gap:
    text: str
    fix: str
    fails: bool = True
    critical: bool = False
    missing: bool = False


@dataclass
class Finding:
    check: dict
    applicable: bool = True
    gaps: list = field(default_factory=list)

    @property
    def status(self):
        if not self.applicable:
            return "N/A"
        if any(gap.fails for gap in self.gaps):
            return "FAIL"
        return "PARTIAL" if self.gaps else "PASS"

    @property
    def points(self):
        return self.check["weight"] * {"PASS": 1, "PARTIAL": 0.5}.get(self.status, 0)

    @property
    def critical(self):
        return any(gap.critical for gap in self.gaps)


def validate(value, spec, path, errors):
    """Return value with defaults filled in, appending any problems to errors."""
    if isinstance(spec, dict):
        value = {} if value is None else value
        if not isinstance(value, dict):
            errors.append(f"{path or 'file'}: expected a mapping")
            return {}
        prefix = f"{path}." if path else ""
        for key in value:
            if key not in spec:
                errors.append(f"{prefix}{key}: unknown field")
        return {key: validate(value.get(key), sub, prefix + key, errors) for key, sub in spec.items()}
    if isinstance(spec, list):
        value = [] if value is None else value
        if not isinstance(value, list):
            errors.append(f"{path}: expected a list")
            return []
        items = []
        for index, item in enumerate(value):
            result = validate(item, spec[0], f"{path}[{index}]", errors)
            if result and not result["name"]:
                errors.append(f"{path}[{index}].name: required")
            items.append(result)
        return items
    if isinstance(spec, tuple):
        if value is None:
            return UNKNOWN
        if not any(type(value) is type(option) and value == option for option in spec):
            allowed = ", ".join(str(option).lower() for option in spec)
            errors.append(f"{path}: {value!a} is not one of: {allowed}")
        return value
    if spec is int:
        if value is None or value == UNKNOWN:
            return None
        if type(value) is not int or value < 0:
            errors.append(f"{path}: expected a whole number of 0 or more")
        return value
    if spec is dt.date:
        if value is not None and type(value) is not dt.date:
            errors.append(f"{path}: expected a date such as 2026-01-31")
        return value
    if value is not None and not isinstance(value, str):
        errors.append(f"{path}: expected text")
        return ""
    return (value or "").strip()


def load_stack(path):
    """Read and validate a stack file. Raises ValueError if it is unusable."""
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, yaml.YAMLError, ValueError) as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    if not data:
        raise ValueError(f"{path} is empty")
    errors = []
    stack = validate(data, SCHEMA, "", errors)
    for section, items in (("rag", "sources"), ("agents", "items")):
        if not errors and stack[section]["enabled"] is False and stack[section][items]:
            errors.append(f"{section}: enabled is false but {items} are listed")
    if errors:
        raise ValueError(f"{path} is invalid:\n  - " + "\n  - ".join(errors))
    return stack


def require(value, control, fix, **options):
    """Return a gap unless a yes/no control is confirmed as true."""
    if value is True:
        return []
    missing = value == UNKNOWN
    return [Gap(f"{'Not confirmed' if missing else 'Not in place'}: {control}", fix, missing=missing, **options)]


def check_logging(stack):
    log = stack["logging"]
    gaps = require(log["prompts"], "prompt logging", "Log every prompt at the AI gateway or application layer.")
    gaps += require(log["completions"], "completion logging", "Log every model response with its request ID.")
    gaps += require(log["user_identity"], "user identity on AI events",
                    "Attach the authenticated user or service identity to each event.", fails=False)
    gaps += require(log["sent_to_siem"], "AI logs sent to the SIEM", "Forward AI events to the SIEM.", fails=False)
    days = log["retention_days"]
    if days is None or days < MIN_RETENTION_DAYS:
        text = "Not confirmed: log retention period" if days is None else f"Log retention is only {days} days"
        gaps.append(Gap(text, f"Keep AI logs for at least {MIN_RETENTION_DAYS} days, or longer if regulation requires it.",
                        fails=False, missing=days is None))
    return gaps


def check_pii(stack):
    pii, gaps = stack["pii_redaction"], []
    level = pii["before_inference"]
    if level != "all":
        text = {
            "some": "Only some prompts are redacted before reaching the model provider",
            "none": "Prompts are not redacted before reaching the model provider",
        }.get(level, "Not confirmed: PII redaction before inference")
        gaps.append(Gap(text, "Route all model traffic through a redaction step before inference.",
                        fails=level != "some", critical=level != "some", missing=level == UNKNOWN))
    return gaps + require(pii["before_logging"], "PII redaction before logging (raw prompts can copy PII into the SIEM)",
                          "Redact or tokenize PII before prompts and responses are written to logs.", fails=False)


def check_agents(stack):
    fix = "List every agent and tool, with its access level and approval requirement."
    if stack["agents"]["enabled"] == UNKNOWN or not stack["agents"]["items"]:
        return [Gap("Not confirmed: which agents and tools are in use", fix, critical=True, missing=True)]
    gaps = []
    for agent in stack["agents"]["items"]:
        if not agent["tools"]:
            gaps.append(Gap(f"Not confirmed: tools available to agent \"{agent['name']}\"", fix,
                            critical=True, missing=True))
        for tool in agent["tools"]:
            label = f"tool \"{tool['name']}\" used by agent \"{agent['name']}\""
            if tool["access"] == UNKNOWN:
                gaps.append(Gap(f"Not confirmed: access level of {label} (treated as write)",
                                "Record whether the tool can change data.", fails=False, missing=True))
            if tool["access"] != "read":
                gaps += require(tool["human_approval"], f"human approval for write {label}",
                                "Require human approval for write actions, or remove write access.", critical=True)
            gaps += require(tool["scoped_credentials"], f"scoped credentials for {label}",
                            "Give each tool its own least-privilege credentials.", fails=False)
    return gaps


def check_rag(stack):
    if stack["rag"]["enabled"] == UNKNOWN or not stack["rag"]["sources"]:
        return [Gap("Not confirmed: which RAG sources are in use", "List every RAG source and how it enforces access.",
                    critical=True, missing=True)]
    gaps = []
    for source in stack["rag"]["sources"]:
        level, name = source["acl_inheritance"], source["name"]
        if level != "enforced":
            text = {
                "partial": f"Document permissions are only partly enforced for \"{name}\"",
                "none": f"Document permissions are not enforced for \"{name}\"",
            }.get(level, f"Not confirmed: document permissions for \"{name}\"")
            gaps.append(Gap(text, "Filter retrieval results by the requesting user's source-system permissions.",
                            fails=level != "partial", critical=level != "partial", missing=level == UNKNOWN))
    return gaps


def check_alerting(stack):
    siem = stack["siem"]
    gaps = require(siem["alert_rules_enabled"], "enabled SIEM alert rules for AI events",
                   "Enable scheduled detection rules for AI events.")
    gaps += require(siem["alerts_routed"], "alert routing to an owned queue",
                    "Send AI alerts to a queue with a named owner and response steps.", fails=False)
    return gaps + require(siem["alerts_tested"], "end-to-end alert testing",
                          "Trigger each rule with test data and keep the resulting alert as evidence.", fails=False)


def check_training(stack):
    fix = "Get written confirmation of training opt-out and record where it is stored."
    if not stack["providers"]:
        return [Gap("Not confirmed: which model providers are in use", "List every model provider.", missing=True)]
    gaps = []
    for provider in stack["providers"]:
        state, name = provider["training_opt_out"], provider["name"]
        if state == "verified" and not provider["evidence"]:
            gaps.append(Gap(f"Opt-out for \"{name}\" is marked verified but has no evidence", fix, fails=False, missing=True))
        elif state == "claimed":
            gaps.append(Gap(f"Opt-out for \"{name}\" is claimed but not verified", fix, fails=False))
        elif state == "not_opted_out":
            gaps.append(Gap(f"\"{name}\" may train on submitted data", "Opt out, change plan, or stop sending company data."))
        elif state == UNKNOWN:
            gaps.append(Gap(f"Not confirmed: training opt-out for \"{name}\"", fix, missing=True))
    return gaps


CHECKS = [
    {"id": "LOG", "title": "Prompt and completion logging", "weight": 20, "run": check_logging,
     "frameworks": [("NIST AI RMF", "MEASURE 2.4", "Monitor AI system behavior in production"),
                    ("ISO/IEC 42001", "A.6.2.8", "AI system recording of event logs"),
                    ("EU AI Act", "Art. 12; Art. 26(6)", "Record-keeping and deployer log retention (high-risk systems only)")],
     "evidence": "Recent AI events showing user, model, prompt, response and request ID; retention policy setting"},
    {"id": "PII", "title": "Pre-inference PII redaction", "weight": 20, "run": check_pii,
     "frameworks": [("OWASP GenAI LLM Top 10", "LLM02:2026", "Sensitive Information Disclosure"),
                    ("NIST AI RMF", "MEASURE 2.10", "Examine and document privacy risk")],
     "evidence": "Events showing redaction status; test prompt with fake PII, before and after redaction"},
    {"id": "AGT", "title": "Agent least privilege", "weight": 20, "run": check_agents, "section": "agents",
     "frameworks": [("OWASP GenAI LLM Top 10", "LLM03:2026", "Excessive Agency"),
                    ("NIST AI RMF", "MAP 3.5", "Define human oversight processes")],
     "evidence": "Tool-call events showing agent, tool, access level, approval and outcome"},
    {"id": "RAG", "title": "RAG document ACL inheritance", "weight": 15, "run": check_rag, "section": "rag",
     "frameworks": [("OWASP GenAI LLM Top 10", "LLM09:2026", "Vector and Embedding Weaknesses"),
                    ("OWASP GenAI LLM Top 10", "LLM02:2026", "Sensitive Information Disclosure")],
     "evidence": "Retrieval events showing user, document ID and access decision; a denied-access test"},
    {"id": "ALT", "title": "Active SIEM alerting", "weight": 15, "run": check_alerting,
     "frameworks": [("NIST AI RMF", "MANAGE 4.1", "Post-deployment monitoring plans"),
                    ("ISO/IEC 42001", "A.6.2.6", "AI system operation and monitoring")],
     "evidence": "Enabled rule list; a test alert with its timestamp, assignee and closure notes"},
    {"id": "TRN", "title": "Provider training opt-out", "weight": 10, "run": check_training,
     "frameworks": [("NIST AI RMF", "GOVERN 6.1", "Third-party AI risk policies"),
                    ("ISO/IEC 42001", "A.10.3", "Suppliers")],
     "evidence": "Provider names in AI events, matched to an approved list; contract or admin-setting record"},
]


def assess(stack):
    """Return (findings, score, risk posture)."""
    findings = []
    for check in CHECKS:
        section = check.get("section")
        applicable = not section or stack[section]["enabled"] is not False
        findings.append(Finding(check, applicable, check["run"](stack) if applicable else []))
    available = sum(f.check["weight"] for f in findings if f.applicable)
    # Round down so the score never overstates readiness.
    score = int(100 * sum(f.points for f in findings) // available)
    risk = "Low" if score >= 85 else "Moderate" if score >= 65 else "High" if score >= 40 else "Critical"
    if risk in ("Low", "Moderate") and any(f.critical for f in findings):
        risk = "High"
    return findings, score, risk


def md(text):
    """Escape user-supplied text so it cannot change the report's structure."""
    text = " ".join(str(text).split()).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|#~])", r"\\\1", text)


def table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)]
    return lines + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows] + [""]


def render_report(stack, findings, score, risk):
    date = stack["assessment_date"] or dt.date.today()
    critical = [(f, gap) for f in findings for gap in f.gaps if gap.critical]
    missing = [(f, gap) for f in findings for gap in f.gaps if gap.missing]
    out = [
        "# AI Security Telemetry Readiness Report", "",
        f"- **Organization:** {md(stack['organization'] or 'Not specified')}",
        f"- **Application:** {md(stack['application'] or 'Not specified')}",
        f"- **SIEM:** {md(stack['siem']['platform'] or 'Not specified')}",
        f"- **Assessment date:** {date.isoformat()}", "",
        f"## Readiness score: {score}/100", "",
        f"**Risk posture: {risk}**", "",
        "> This is a self-reported readiness gap assessment. It does not verify controls, audit compliance, or provide legal advice, and it is not proof of compliance.", "",
        "Scope and method: six controls weighted to 100. Scoring rules, limitations and framework sources are documented in `docs/methodology.md` in the ai-sec-telemetry-audit repository.", "",
    ]
    if critical:
        out += ["Critical gaps keep the risk posture at High or worse, whatever the score:", ""]
        out += [f"- **{f.check['id']}:** {md(gap.text)}" for f, gap in critical] + [""]

    out += ["## Results by check", ""]
    out += table(["ID", "Check", "Status", "Points"], [
        (f.check["id"], f.check["title"], f.status, f"{f.points:g} / {f.check['weight']}" if f.applicable else "Not scored")
        for f in findings])
    if any(not f.applicable for f in findings):
        out += ["Checks marked N/A are excluded and the score is rescaled to 100.", ""]

    out += ["## Gaps found", ""]
    for f in findings:
        if f.gaps:
            out += [f"### {f.check['id']}: {f.check['title']} ({f.status})", ""]
            out += [f"- {md(gap.text)}" for gap in f.gaps] + [""]
    if not any(f.gaps for f in findings):
        out += ["No gaps were reported.", ""]

    out += ["## Prioritized remediation roadmap", "",
            "P1 = critical gap, P2 = failed check, P3 = partial control.", ""]
    actions = {}
    for f in findings:
        for gap in f.gaps:
            priority = 1 if gap.critical else 2 if gap.fails else 3
            key = (f.check["id"], gap.fix)
            actions[key] = min(actions.get(key, (9, 0)), (priority, -f.check["weight"]))
    ordered = sorted(actions.items(), key=lambda item: item[1])
    if ordered:
        out += table(["Priority", "Check", "Action"], [(f"P{rank[0]}", key[0], key[1]) for key, rank in ordered])
    else:
        out += ["No actions needed based on the answers provided.", ""]

    out += ["## Required SIEM evidence", "", "Collect this to support the answers given:", ""]
    out += table(["Check", "Evidence"], [(f.check["id"], f.check["evidence"]) for f in findings if f.applicable])
    if missing:
        out += ["**Answers missing or unconfirmed (no credit given):**", ""]
        out += [f"- **{f.check['id']}:** {md(gap.text)}" for f, gap in missing] + [""]

    out += ["## Framework mapping", "",
            "Related references only, checked against the named publications on 2026-12-30. A passing check does not mean the requirement is met. See `docs/methodology.md` for versions, source links and scope notes.", ""]
    out += table(["Check", "Status", "Framework", "Reference", "Topic"], [
        (f.check["id"], f.status, *reference) for f in findings if f.applicable for reference in f.check["frameworks"]])
    out += [f"*Generated by ai-sec-telemetry-audit {__version__}*", ""]
    return "\n".join(out)


def percentage(value):
    number = int(value)
    if not 0 <= number <= 100:
        raise argparse.ArgumentTypeError("must be between 0 and 100")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="YAML file describing the AI stack")
    parser.add_argument("-o", "--output", type=Path, default=Path("AI_SECURITY_REPORT.md"),
                        help="report path (default: %(default)s; overwritten if it exists)")
    parser.add_argument("--fail-under", type=percentage, metavar="SCORE", help="exit with code 1 if the score is lower")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)

    try:
        stack = load_stack(args.config)
        if args.output.resolve() == args.config.resolve():
            raise ValueError("the output file must not be the input file")
        findings, score, risk = assess(stack)
        args.output.write_text(render_report(stack, findings, score, risk), encoding="utf-8", newline="\n")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"Readiness score: {score}/100")
    print(f"Risk posture: {risk}")
    print(f"Report: {args.output}")
    if args.fail_under is not None and score < args.fail_under:
        print(f"Score is below the required {args.fail_under}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
