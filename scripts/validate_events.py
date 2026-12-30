#!/usr/bin/env python3
"""Validate AI audit event JSON or JSONL files against the v1 contract."""

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "contracts" / "ai-audit-events-v1.schema.json"
DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def _is_datetime(value):
    if not isinstance(value, str):
        return True
    if not DATETIME_RE.match(value):
        return False
    try:
        dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def build_validator(schema_path=SCHEMA):
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError as exc:
        raise RuntimeError("the jsonschema package is required: pip install -r requirements-dev.txt") from exc
    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    checker = FormatChecker()
    checker.checks("date-time")(_is_datetime)
    return Draft202012Validator(schema, format_checker=checker)


def iter_events(path):
    """Yield (position label, event) pairs from a JSON, JSONL or NDJSON file."""
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                yield f"line {number}", json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {number}: invalid JSON: {exc}") from exc
        return
    data = json.loads(text)
    if isinstance(data, list):
        for index, item in enumerate(data, 1):
            yield f"item {index}", item
    else:
        yield "document", data


def validate_document(validator, document):
    """Return readable validation errors for one event."""
    errors = []
    for error in sorted(validator.iter_errors(document), key=lambda item: list(item.absolute_path)):
        location = ".".join(str(part) for part in error.absolute_path)
        prefix = f"{location}: " if location else ""
        errors.append(prefix + error.message)
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="+", type=Path, help="event JSON/JSONL file(s) to validate")
    parser.add_argument("--schema", type=Path, default=SCHEMA, help="path to the event JSON Schema")
    args = parser.parse_args(argv)

    try:
        validator = build_validator(args.schema)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    failed = False
    for path in args.files:
        try:
            events = list(iter_events(path))
        except (OSError, UnicodeError, ValueError) as exc:
            failed = True
            print(f"{path}: ERROR: {exc}", file=sys.stderr)
            continue
        file_errors = 0
        for position, event in events:
            errors = validate_document(validator, event)
            for message in errors:
                file_errors += 1
                print(f"{path} {position}: {message}", file=sys.stderr)
        if file_errors:
            failed = True
        else:
            print(f"{path}: OK ({len(events)} event(s))")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
