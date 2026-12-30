#!/usr/bin/env python3
"""Validate the production ES|QL detection rules against a live Elasticsearch cluster.

The script creates an isolated run-specific data stream, loads the same fake
events used by the manual test setup, validates the Kibana rule pack metadata,
runs the field check and rules D1-D7 from detections/elastic_esql_rules.ndjson,
asserts the expected results, and removes its temporary resources unless --keep
is given.

Credentials come from environment variables or an optional --env-file. Secrets
are never printed.
"""

import argparse
import base64
import datetime as dt
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_FILE = ROOT / "detections" / "elastic_esql_rules.ndjson"
FIXTURE = ROOT / "tests" / "fixtures" / "elastic_fake_events.jsonl"
PIPELINE_TEMPLATE = ROOT / "contracts" / "elastic-ingest-pipeline-v1.json"
INDEX_TEMPLATE = ROOT / "contracts" / "elastic-index-template-v1.json"

RULE_INDEX_PATTERN = "logs-ai-audit-*"
LEGACY_INDEX_PATTERN = "logs-aiaudit.events-*"
EMPTY_WINDOW_FILTER = '| WHERE @timestamp < "2000-01-01T00:00:00Z"'
DURATION_RE = re.compile(r"^(\d+)([smhd])$")
FROM_RE = re.compile(r"^now-(\d+[smhd])$")
REQUIRED_METADATA = ("_id", "_index", "_version")
VALID_SEVERITIES = ("low", "medium", "high", "critical")

FIELD_CHECK_QUERY = """FROM logs-ai-audit-*
| KEEP @timestamp, event.action, event.outcome, user.name, gen_ai.provider.name, gen_ai.agent.name, gen_ai.tool.name, llm_audit.prompt_logged, llm_audit.prompt_text, llm_audit.document_acl_checked, llm_audit.tool_access, llm_audit.approved
| LIMIT 5"""

EXPECTED = {
    "D1": {"count": 1, "fields": {"user.name": "test-user1"}},
    "D2": {"count": 1, "fields": {"user.name": "test-user2"}},
    "D3": {"count": 1, "fields": {"user.name": "test-user3"}},
    "D4": {"count": 1, "fields": {
        "gen_ai.agent.name": "finance-agent",
        "gen_ai.tool.name": "delete_invoice",
        "event.outcome": "success",
    }},
    "D5": {"count": 1, "fields": {
        "gen_ai.agent.name": "helpdesk-agent",
        "denied": 3,
        "tools": 3,
    }},
    "D6": {"count": 1, "fields": {"gen_ai.provider.name": "unapproved-provider"}},
    "D7": {"count": 0, "fields": {}},
    "D7-empty": {"count": 1, "fields": {"events": 0}},
}


class ValidationError(Exception):
    """A configuration, connection or response problem."""


class ConnectionFailure(ValidationError):
    """Elasticsearch could not be reached."""


class HttpFailure(ValidationError):
    """Elasticsearch returned an HTTP error."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def parse_env_file(path):
    """Read simple KEY=VALUE lines and expand ${VAR} references in memory."""
    values = {}
    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValidationError(f"cannot read env file {path}: {exc}") from exc
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key] = value

    for _ in range(5):
        changed = False
        for key, value in list(values.items()):
            expanded = re.sub(
                r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}",
                lambda match: values.get(match.group(1), os.environ.get(match.group(1), match.group(0))),
                value,
            )
            if expanded != value:
                values[key] = expanded
                changed = True
        if not changed:
            break
    return values


def resolve_setting(cli_value, env_file, names, default=None):
    if cli_value is not None:
        return cli_value
    for name in names:
        value = os.environ.get(name)
        if value:
            return value
    for name in names:
        value = env_file.get(name)
        if value:
            return value
    return default


def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"cannot load {path}: {exc}") from exc


def duration_seconds(value):
    match = DURATION_RE.fullmatch(str(value))
    if not match:
        return None
    amount, unit = int(match.group(1)), match.group(2)
    if amount <= 0:
        return None
    return amount * {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]


def from_duration_seconds(value):
    match = FROM_RE.fullmatch(str(value))
    if not match:
        return None
    return duration_seconds(match.group(1))


def load_rules(path):
    """Load and structurally validate the D1-D7 rules from a Kibana NDJSON pack."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValidationError(f"cannot read {path}: {exc}") from exc

    rules = {}
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rule = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{path}:{number}: invalid JSON: {exc}") from exc
        if not isinstance(rule, dict):
            raise ValidationError(f"{path}:{number}: expected a JSON object")
        tags = rule.get("tags")
        checks = [tag for tag in tags if isinstance(tag, str) and re.fullmatch(r"D[1-7]", tag)] if isinstance(tags, list) else []
        if len(checks) != 1:
            raise ValidationError(f"{path}:{number}: rule needs exactly one D1-D7 check tag")
        check = checks[0]
        if check in rules:
            raise ValidationError(f"{path}:{number}: duplicate rule tag {check}")
        rules[check] = rule

    missing = [f"D{i}" for i in range(1, 8) if f"D{i}" not in rules]
    if missing:
        raise ValidationError(f"missing rules in {path}: {', '.join(missing)}")
    ordered = {f"D{i}": rules[f"D{i}"] for i in range(1, 8)}
    validate_rule_pack(ordered)
    return ordered


def _as_list(value):
    return value if isinstance(value, list) else []


def _nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def validate_rule_pack(rules):
    """Check that every rule is importable Elastic ES|QL metadata and dedup-safe."""
    errors = []
    seen_ids = {}
    for check, rule in rules.items():
        if not isinstance(rule, dict):
            errors.append(f"{check}: rule is not a JSON object")
            continue
        if rule.get("type") != "esql":
            errors.append(f"{check}: type must be esql")
        if rule.get("language") != "esql":
            errors.append(f"{check}: language must be esql")
        if "index" in rule:
            errors.append(f"{check}: ES|QL rules must not have a separate index field")
        if check not in _as_list(rule.get("tags")):
            errors.append(f"{check}: tags must include {check}")

        rule_id = rule.get("rule_id")
        try:
            parsed_id = str(uuid.UUID(str(rule_id)))
        except (ValueError, TypeError, AttributeError):
            errors.append(f"{check}: rule_id must be a UUID")
        else:
            if parsed_id != rule_id:
                errors.append(f"{check}: rule_id must use canonical lowercase UUID form")
            if rule_id in seen_ids:
                errors.append(f"{check}: duplicate rule_id also used by {seen_ids[rule_id]}")
            seen_ids[rule_id] = check

        for key in ("name", "description", "query", "setup", "note", "interval", "from", "to"):
            if not _nonempty_string(rule.get(key)):
                errors.append(f"{check}: {key} must be a non-empty string")
        if rule.get("severity") not in VALID_SEVERITIES:
            errors.append(f"{check}: invalid severity {rule.get('severity')!r}")
        risk = rule.get("risk_score")
        if not isinstance(risk, int) or isinstance(risk, bool) or not 0 <= risk <= 100:
            errors.append(f"{check}: risk_score must be an integer between 0 and 100")
        interval = duration_seconds(rule.get("interval", ""))
        lookback = from_duration_seconds(rule.get("from", ""))
        if interval is None:
            errors.append(f"{check}: interval must be a duration such as 5m")
        if lookback is None:
            errors.append(f"{check}: from must be a relative time such as now-6m")
        if interval is not None and lookback is not None and lookback <= interval:
            errors.append(f"{check}: from must include additional look-back beyond interval")
        if rule.get("to") != "now":
            errors.append(f"{check}: to must be now")
        if rule.get("enabled") is not False:
            errors.append(f"{check}: enabled must be false so imports require explicit activation")
        max_signals = rule.get("max_signals")
        if not isinstance(max_signals, int) or isinstance(max_signals, bool) or max_signals < 1:
            errors.append(f"{check}: max_signals must be a positive integer")
        if not _as_list(rule.get("author")):
            errors.append(f"{check}: author must be a non-empty list")
        if not _as_list(rule.get("false_positives")) or not all(_nonempty_string(item) for item in _as_list(rule.get("false_positives"))):
            errors.append(f"{check}: false_positives must be a non-empty list of strings")
        if not _as_list(rule.get("references")) or not all(_nonempty_string(item) for item in _as_list(rule.get("references"))):
            errors.append(f"{check}: references must be a non-empty list of strings")
        required_fields = _as_list(rule.get("required_fields"))
        if not required_fields:
            errors.append(f"{check}: required_fields must be a non-empty list")
        for item in required_fields:
            if not isinstance(item, dict) or not _nonempty_string(item.get("name")) or not _nonempty_string(item.get("type")) or not isinstance(item.get("ecs"), bool):
                errors.append(f"{check}: required_fields entries need name, type and boolean ecs")
        for threat in _as_list(rule.get("threat")):
            if not isinstance(threat, dict) or not _nonempty_string(threat.get("framework")) or not isinstance(threat.get("tactic"), dict) or not isinstance(threat.get("technique"), list):
                errors.append(f"{check}: threat entries need framework, tactic and technique list")

        suppression = rule.get("alert_suppression")
        if suppression is not None:
            if not isinstance(suppression, dict) or not _as_list(suppression.get("group_by")):
                errors.append(f"{check}: alert_suppression needs a group_by list")
            else:
                duration = suppression.get("duration")
                value = duration.get("value") if isinstance(duration, dict) else None
                unit = duration.get("unit") if isinstance(duration, dict) else None
                if not isinstance(value, int) or isinstance(value, bool) or value < 1 or duration_seconds(f"{value}{unit}") is None:
                    errors.append(f"{check}: alert_suppression duration must have a positive value and s/m/h/d unit")
                if suppression.get("missing_fields_strategy") not in ("suppress", "use_field"):
                    errors.append(f"{check}: alert_suppression missing_fields_strategy must be suppress or use_field")

        query = rule.get("query")
        if isinstance(query, str):
            if not re.search(rf"^FROM {re.escape(RULE_INDEX_PATTERN)}(?:\s|$)", query, re.M):
                errors.append(f"{check}: query must read from {RULE_INDEX_PATTERN}")
            if LEGACY_INDEX_PATTERN in query:
                errors.append(f"{check}: query still references the lab pattern {LEGACY_INDEX_PATTERN}")
            if "| LIMIT " not in query:
                errors.append(f"{check}: query must bound results with LIMIT")
            if "| STATS " not in query:
                if not re.search(r"^FROM .* METADATA .*\b_id\b.*\b_index\b.*\b_version\b", query, re.M):
                    errors.append(f"{check}: non-aggregating query must request METADATA _id, _index, _version")
                keep_line = next((line for line in query.splitlines() if line.startswith("| KEEP ")), "")
                for metadata in REQUIRED_METADATA:
                    if metadata not in keep_line:
                        errors.append(f"{check}: KEEP must return {metadata} for alert deduplication")
    if errors:
        raise ValidationError("invalid rule pack: " + "; ".join(errors))


def adapt_query(query, index_pattern):
    adapted = query.replace(RULE_INDEX_PATTERN, index_pattern)
    if RULE_INDEX_PATTERN in adapted:
        raise ValidationError(f"query still uses {RULE_INDEX_PATTERN}")
    return adapted


def build_empty_window_query(query):
    """Add a time filter that matches nothing so D7 returns its events = 0 row."""
    lines = query.splitlines()
    if not lines or not lines[0].startswith("FROM "):
        raise ValidationError("cannot build the empty-window D7 query")
    return "\n".join([lines[0] + " " + EMPTY_WINDOW_FILTER, *lines[1:]])


def load_fixture(path):
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValidationError(f"cannot read fixture {path}: {exc}") from exc
    events = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{path}:{number}: invalid JSON: {exc}") from exc
        if not isinstance(event, dict):
            raise ValidationError(f"{path}:{number}: expected a JSON object")
        events.append(event)
    if not events:
        raise ValidationError(f"{path}: no events found")
    return events


def build_mappings(index_template, index_pattern, pipeline_name):
    template = load_json(index_template)
    template["index_patterns"] = [index_pattern]
    template["template"]["settings"]["index.default_pipeline"] = pipeline_name
    return template


def check_expected(rule, rows):
    """Compare query rows against the expected fixture results."""
    spec = EXPECTED[rule]
    if len(rows) != spec["count"]:
        sample = json.dumps(rows[:3], ensure_ascii=False)
        return False, f"expected {spec['count']} row(s), got {len(rows)}: {sample}"
    for row in rows:
        for field, expected in spec["fields"].items():
            actual = row.get(field)
            if actual != expected:
                return False, f"expected {field}={expected!r}, got {actual!r}"
    return True, f"{len(rows)} row(s) matched expected values"


class ElasticClient:
    def __init__(self, url, username=None, password=None, timeout=30):
        self.url = url.rstrip("/")
        if "${" in self.url or not re.match(r"^https?://[^/\s]+", self.url):
            raise ValidationError(f"invalid Elasticsearch URL: {self.url}")
        self.timeout = timeout
        self.auth = None
        if username or password:
            if not username or not password:
                raise ValidationError("both username and password are required for authentication")
            token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            self.auth = f"Basic {token}"

    def request(self, method, path, body=None, content_type="application/json", ok=(200, 201)):
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            if isinstance(body, (dict, list)):
                body = json.dumps(body).encode("utf-8")
            elif isinstance(body, str):
                body = body.encode("utf-8")
            data = body
            headers["Content-Type"] = content_type
        if self.auth:
            headers["Authorization"] = self.auth
        try:
            request = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
                status = response.status
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:800]
            raise HttpFailure(exc.code, f"{method} {path} failed: HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise ConnectionFailure(f"cannot reach {self.url}: {exc}") from exc
        if status not in ok:
            raise ValidationError(f"{method} {path} returned HTTP {status}")
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"{method} {path} returned invalid JSON") from exc

    def query(self, esql):
        data = self.request("POST", "/_query?format=json", {"query": esql})
        columns = [column["name"] for column in data.get("columns", [])]
        return [dict(zip(columns, values)) for values in data.get("values", [])]


def wait_for_cluster(client, timeout):
    deadline = time.monotonic() + timeout
    last_error = None
    while True:
        try:
            info = client.request("GET", "/")
            return info.get("version", {}).get("number", "unknown")
        except HttpFailure as exc:
            if exc.status in (401, 403):
                raise
            last_error = exc
        except ConnectionFailure as exc:
            last_error = exc
        if time.monotonic() >= deadline:
            raise ValidationError(f"Elasticsearch did not become ready within {timeout}s: {last_error}")
        time.sleep(2)


def run_validation(client, timeout=120, keep=False):
    rules = load_rules(RULES_FILE)
    events = load_fixture(FIXTURE)
    version = wait_for_cluster(client, timeout)

    suffix = secrets.token_hex(4)
    index_pattern = f"logs-aiaudit.val-{suffix}-*"
    data_stream = f"logs-aiaudit.val-{suffix}-default"
    template_name = f"aiaudit-val-{suffix}"
    pipeline_name = f"aiaudit-val-{suffix}-time"

    pipeline = load_json(PIPELINE_TEMPLATE)
    template = build_mappings(INDEX_TEMPLATE, index_pattern, pipeline_name)
    results = []
    created = []

    def add(name, passed, detail):
        results.append({"check": name, "passed": bool(passed), "detail": detail})

    try:
        client.request("PUT", f"/_ingest/pipeline/{pipeline_name}", pipeline)
        created.append(f"/_ingest/pipeline/{pipeline_name}")
        client.request("PUT", f"/_index_template/{template_name}", template)
        created.append(f"/_index_template/{template_name}")
        client.request("PUT", f"/_data_stream/{data_stream}")
        created.append(f"/_data_stream/{data_stream}")

        bulk_lines = []
        for event in events:
            bulk_lines.append(json.dumps({"create": {}}))
            bulk_lines.append(json.dumps(event, ensure_ascii=False))
        response = client.request("POST", f"/{data_stream}/_bulk?refresh=true", "\n".join(bulk_lines) + "\n",
                                  content_type="application/x-ndjson")
        if response.get("errors"):
            failed = [item for item in response.get("items", [])
                      if next(iter(item.values()), {}).get("error")]
            raise ValidationError(f"bulk load reported errors: {json.dumps(failed[:2], ensure_ascii=False)}")
        loaded = sum(len(item) for item in response.get("items", []))
        if loaded != len(events):
            raise ValidationError(f"bulk load wrote {loaded} event(s), expected {len(events)}")

        field_rows = client.query(adapt_query(FIELD_CHECK_QUERY, index_pattern))
        add("FIELDS", len(field_rows) > 0, f"{len(field_rows)} sample row(s) returned")

        for rule in [f"D{i}" for i in range(1, 8)]:
            rows = client.query(adapt_query(rules[rule]["query"], index_pattern))
            passed, detail = check_expected(rule, rows)
            add(rule, passed, detail)

        rows = client.query(build_empty_window_query(adapt_query(rules["D7"]["query"], index_pattern)))
        passed, detail = check_expected("D7-empty", rows)
        add("D7-empty", passed, detail)
    finally:
        if not keep:
            for path in reversed(created):
                try:
                    client.request("DELETE", path)
                except ValidationError as exc:
                    print(f"warning: cleanup failed for {path}: {exc}", file=sys.stderr)

    return {
        "elastic_version": version,
        "checked_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "fixture_events": len(events),
        "rules_validated": len(rules),
        "checks": results,
    }


def render_summary(report):
    passed = sum(1 for item in report["checks"] if item["passed"])
    lines = [
        f"Elasticsearch {report['elastic_version']} - {report['fixture_events']} fake events loaded",
        f"Production rule pack: {report['rules_validated']} rules structurally validated",
        f"{passed}/{len(report['checks'])} checks passed",
    ]
    for item in report["checks"]:
        status = "PASS" if item["passed"] else "FAIL"
        lines.append(f"{status} {item['check']}: {item['detail']}")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Elasticsearch URL (env: ELASTIC_URL, ES_LOCAL_URL)")
    parser.add_argument("--username", help="Elasticsearch username (env: ELASTIC_USERNAME)")
    parser.add_argument("--password", help="Elasticsearch password (env: ELASTIC_PASSWORD, ES_LOCAL_PASSWORD)")
    parser.add_argument("--env-file", type=Path, help="optional dotenv file providing the variables above")
    parser.add_argument("--timeout", type=int, default=120, help="seconds to wait for Elasticsearch (default: 120)")
    parser.add_argument("--keep", action="store_true", help="keep the temporary data stream and template for debugging")
    parser.add_argument("--output", type=Path, help="write the JSON validation result to this file")
    args = parser.parse_args(argv)

    try:
        env_file = parse_env_file(args.env_file) if args.env_file else {}
        url = resolve_setting(args.url, env_file, ("ELASTIC_URL", "ES_LOCAL_URL"), "http://localhost:9200")
        password = resolve_setting(args.password, env_file, ("ELASTIC_PASSWORD", "ES_LOCAL_PASSWORD"))
        username = resolve_setting(args.username, env_file, ("ELASTIC_USERNAME",))
        if username is None and password:
            username = "elastic"
        client = ElasticClient(url, username, password, timeout=30)
        report = run_validation(client, timeout=args.timeout, keep=args.keep)
    except (ValidationError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(render_summary(report))
    if args.output:
        try:
            args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
    return 0 if all(item["passed"] for item in report["checks"]) else 1


if __name__ == "__main__":
    sys.exit(main())
