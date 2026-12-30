import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def load_script(name):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


elastic_rules = load_script("validate_elastic_rules")
events = load_script("validate_events")


class ElasticRuleValidationTests(unittest.TestCase):
    def test_rules_are_loaded_from_starter_docs(self):
        field_query, rules = elastic_rules.load_rules(elastic_rules.STARTERS)
        self.assertIn("| KEEP @timestamp", field_query)
        self.assertEqual(list(rules), [f"D{i}" for i in range(1, 8)])
        for rule, query in rules.items():
            self.assertIn("logs-aiaudit.events-*", query, rule)

    def test_queries_are_adapted_to_the_temporary_index(self):
        _, rules = elastic_rules.load_rules(elastic_rules.STARTERS)
        pattern = "logs-aiaudit.val-1234-*"
        for query in rules.values():
            adapted = elastic_rules.adapt_query(query, pattern)
            self.assertNotIn("logs-aiaudit.events-*", adapted)
            self.assertIn(pattern, adapted)

    def test_empty_window_query_keeps_full_d7_logic(self):
        _, rules = elastic_rules.load_rules(elastic_rules.STARTERS)
        query = elastic_rules.build_empty_window_query(rules["D7"])
        lines = query.splitlines()
        self.assertTrue(lines[0].startswith("FROM "))
        self.assertIn(elastic_rules.EMPTY_WINDOW_FILTER, lines[0])
        self.assertIn("| STATS events = COUNT(*)", query)
        self.assertIn("| WHERE events == 0", query)

    def test_fixture_has_expected_event_counts(self):
        fixture = elastic_rules.load_fixture(elastic_rules.FIXTURE)
        self.assertEqual(len(fixture), 12)
        actions = {}
        for event in fixture:
            action = event["event"]["action"]
            actions[action] = actions.get(action, 0) + 1
        self.assertEqual(actions, {"llm_request": 4, "rag_retrieval": 2, "tool_call": 6})

    def test_expected_results(self):
        self.assertEqual(elastic_rules.check_expected("D1", [{"user.name": "test-user1"}])[0], True)
        self.assertEqual(elastic_rules.check_expected("D1", [])[0], False)
        self.assertEqual(
            elastic_rules.check_expected("D4", [{
                "gen_ai.agent.name": "finance-agent",
                "gen_ai.tool.name": "delete_invoice",
                "event.outcome": "success",
            }])[0],
            True,
        )
        self.assertEqual(
            elastic_rules.check_expected("D5", [{
                "gen_ai.agent.name": "helpdesk-agent", "denied": 3, "tools": 3,
            }])[0],
            True,
        )
        self.assertEqual(elastic_rules.check_expected("D5", [{"denied": 3, "tools": 3}])[0], False)
        self.assertEqual(elastic_rules.check_expected("D7", [])[0], True)
        self.assertEqual(elastic_rules.check_expected("D7-empty", [{"events": 0}])[0], True)
        self.assertEqual(elastic_rules.check_expected("D7-empty", [])[0], False)

    def test_mapping_template_is_adapted_without_mutating_files(self):
        original = elastic_rules.load_json(elastic_rules.INDEX_TEMPLATE)
        template = elastic_rules.build_mappings(
            elastic_rules.INDEX_TEMPLATE, "logs-aiaudit.val-abcd-*", "aiaudit-val-abcd-time")
        self.assertEqual(template["index_patterns"], ["logs-aiaudit.val-abcd-*"])
        self.assertEqual(template["template"]["settings"]["index.default_pipeline"], "aiaudit-val-abcd-time")
        self.assertEqual(elastic_rules.load_json(elastic_rules.INDEX_TEMPLATE), original)

    def test_env_file_parser_does_not_expand_values(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / ".env"
            path.write_text(
                "# comment\nexport FOO='bar baz'\nQUOTED=\"value\"\nEMPTY=\nPORT=9200\nURL=http://localhost:${PORT}\n",
                encoding="utf-8",
            )
            values = elastic_rules.parse_env_file(path)
            self.assertEqual(values, {
                "FOO": "bar baz", "QUOTED": "value", "EMPTY": "", "PORT": "9200",
                "URL": "http://localhost:9200",
            })

    def test_cli_rejects_unreachable_cluster_cleanly(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "validate_elastic_rules.py"),
             "--url", "http://127.0.0.1:1", "--timeout", "1"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("error:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)


class EventContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.validator = events.build_validator()

    def test_examples_are_valid(self):
        example_dir = ROOT / "contracts" / "examples"
        files = sorted(example_dir.glob("*.json"))
        self.assertGreaterEqual(len(files), 3)
        for path in files:
            with self.subTest(path=path.name):
                for _, event in events.iter_events(path):
                    self.assertEqual(events.validate_document(self.validator, event), [])

    def test_missing_required_llm_fields_are_rejected(self):
        event = json.loads((ROOT / "contracts" / "examples" / "llm_request.json").read_text(encoding="utf-8"))
        event["llm_audit"].pop("prompt_text")
        errors = events.validate_document(self.validator, event)
        self.assertTrue(any("prompt_text" in message for message in errors), errors)

        del event["user"]
        errors = events.validate_document(self.validator, event)
        self.assertTrue(any("user" in message for message in errors), errors)

    def test_tool_call_requires_approval_and_access_fields(self):
        event = json.loads((ROOT / "contracts" / "examples" / "tool_call.json").read_text(encoding="utf-8"))
        del event["llm_audit"]["approved"]
        event["llm_audit"]["tool_access"] = "admin"
        errors = events.validate_document(self.validator, event)
        self.assertTrue(any("approved" in message for message in errors), errors)
        self.assertTrue(any("tool_access" in message for message in errors), errors)

    def test_rag_requires_acl_result(self):
        event = json.loads((ROOT / "contracts" / "examples" / "rag_retrieval.json").read_text(encoding="utf-8"))
        del event["llm_audit"]["document_acl_checked"]
        errors = events.validate_document(self.validator, event)
        self.assertTrue(any("document_acl_checked" in message for message in errors), errors)

    def test_unknown_action_and_bad_timestamp_are_rejected(self):
        event = json.loads((ROOT / "contracts" / "examples" / "llm_request.json").read_text(encoding="utf-8"))
        event["event"]["action"] = "mystery"
        event["@timestamp"] = "yesterday"
        errors = events.validate_document(self.validator, event)
        self.assertTrue(any("mystery" in message for message in errors), errors)
        self.assertTrue(any("@timestamp" in message for message in errors), errors)

    def test_command_line_validates_jsonl(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "validate_events.py"),
             str(ROOT / "contracts" / "examples" / "llm_request.json")],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("OK", result.stdout)


if __name__ == "__main__":
    unittest.main()
