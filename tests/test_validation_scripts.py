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
    def test_production_rule_pack_has_complete_metadata(self):
        rules = elastic_rules.load_rules(elastic_rules.RULES_FILE)
        self.assertEqual(list(rules), [f"D{i}" for i in range(1, 8)])
        self.assertIn("| KEEP @timestamp", elastic_rules.FIELD_CHECK_QUERY)
        self.assertEqual(len({rule["rule_id"] for rule in rules.values()}), 7)
        expected = {
            "D1": ("medium", 47, "5m", "now-6m"),
            "D2": ("high", 73, "5m", "now-6m"),
            "D3": ("high", 73, "5m", "now-6m"),
            "D4": ("high", 73, "5m", "now-6m"),
            "D5": ("medium", 47, "5m", "now-11m"),
            "D6": ("medium", 47, "5m", "now-6m"),
            "D7": ("medium", 47, "15m", "now-30m"),
        }
        expected_ids = {
            "D1": "225da064-58fa-5daf-a32c-35d080a3ae87",
            "D2": "6da27dd5-21fa-5a23-8f1c-2e7a38a85bb5",
            "D3": "6837a260-a089-5724-8f93-b4c5aab17ae2",
            "D4": "3aab2610-aa17-5fd0-a8fa-cc0dc65983cc",
            "D5": "447c276f-a5ff-56b6-9063-cbd13c0c63b6",
            "D6": "04f6a29d-06b0-5de5-83de-2c1f60748d41",
            "D7": "e6e802f1-836f-5bc1-8015-92209292afc4",
        }
        for check, rule in rules.items():
            with self.subTest(rule=check):
                self.assertEqual(rule["rule_id"], expected_ids[check])
                self.assertEqual(rule["type"], "esql")
                self.assertEqual(rule["language"], "esql")
                self.assertEqual(rule["enabled"], False)
                self.assertNotIn("index", rule)
                self.assertIn(check, rule["tags"])
                self.assertEqual(
                    (rule["severity"], rule["risk_score"], rule["interval"], rule["from"]),
                    expected[check],
                )
                self.assertEqual(rule["to"], "now")
                self.assertGreater(rule["max_signals"], 0)
                self.assertTrue(rule["description"])
                self.assertTrue(rule["setup"])
                self.assertTrue(rule["note"])
                self.assertTrue(rule["false_positives"])
                self.assertTrue(rule["references"])
                self.assertTrue(rule["required_fields"])
                for item in rule["required_fields"]:
                    self.assertEqual(set(item), {"name", "type", "ecs"})
                self.assertIn("logs-ai-audit-*", rule["query"])
                self.assertNotIn("logs-aiaudit.events-*", rule["query"])
                self.assertIn("| LIMIT ", rule["query"])
                if "| STATS " not in rule["query"]:
                    self.assertIn("METADATA _id, _index, _version", rule["query"])
                    keep_line = next(line for line in rule["query"].splitlines() if line.startswith("| KEEP "))
                    for metadata in ("_id", "_index", "_version"):
                        self.assertIn(metadata, keep_line)

        self.assertEqual(rules["D1"]["threat"], [])
        self.assertEqual(rules["D7"]["threat"], [])
        self.assertEqual(rules["D2"]["threat"][0]["technique"][0]["id"], "AML.T0057")
        self.assertEqual(rules["D4"]["threat"][0]["technique"][0]["id"], "AML.T0053")
        self.assertEqual(rules["D4"]["threat"][1]["tactic"]["id"], "AML.TA0012")
        self.assertEqual(rules["D5"]["alert_suppression"]["group_by"], ["gen_ai.agent.name"])
        self.assertIn("IS NOT NULL", rules["D6"]["query"])
        self.assertIn("| WHERE denied >= 3", rules["D5"]["query"])
        self.assertIn("| WHERE events == 0", rules["D7"]["query"])

    def test_rule_pack_validation_rejects_unsafe_changes(self):
        base = elastic_rules.load_rules(elastic_rules.RULES_FILE)

        def assert_invalid(mutator, message):
            rules = json.loads(json.dumps(base))
            mutator(rules)
            with self.assertRaisesRegex(elastic_rules.ValidationError, message):
                elastic_rules.validate_rule_pack(rules)

        assert_invalid(lambda rules: rules["D2"].update(rule_id=rules["D1"]["rule_id"]), "duplicate rule_id")
        assert_invalid(lambda rules: rules["D1"].update(enabled=True), "enabled must be false")
        assert_invalid(lambda rules: rules["D1"].update(type="query"), "type must be esql")
        assert_invalid(lambda rules: rules["D1"]["tags"].remove("D1"), "tags must include D1")
        assert_invalid(lambda rules: rules["D1"].update(index=["logs-*"]), "separate index field")
        assert_invalid(
            lambda rules: rules["D1"].update(query=rules["D1"]["query"].replace("logs-ai-audit-*", "logs-aiaudit.events-*")),
            "lab pattern",
        )
        assert_invalid(
            lambda rules: rules["D1"].update(query=rules["D1"]["query"].replace(" METADATA _id, _index, _version", "")),
            "METADATA",
        )
        assert_invalid(
            lambda rules: rules["D1"].update(query=rules["D1"]["query"].replace("_id, _index, _version, @timestamp", "@timestamp")),
            "KEEP must return _id",
        )
        assert_invalid(
            lambda rules: rules["D1"].update(query=rules["D1"]["query"].replace("\n| LIMIT 100", "")),
            "LIMIT",
        )
        assert_invalid(lambda rules: rules["D1"].update(**{"from": "now-5m"}), "additional look-back")
        assert_invalid(lambda rules: rules["D5"].update(alert_suppression={"group_by": []}), "group_by")
        assert_invalid(lambda rules: rules["D1"].update(rule_id="not-a-uuid"), "rule_id must be a UUID")
        assert_invalid(lambda rules: rules["D1"].update(severity="urgent"), "invalid severity")
        assert_invalid(lambda rules: rules["D1"].update(risk_score=101), "risk_score")
        assert_invalid(lambda rules: rules["D1"].update(false_positives=[]), "false_positives")

    def test_rule_guide_embeds_current_queries(self):
        rules = elastic_rules.load_rules(elastic_rules.RULES_FILE)
        guide = (ROOT / "detections" / "elastic_esql_rules.md").read_text(encoding="utf-8")
        for check, rule in rules.items():
            with self.subTest(rule=check):
                self.assertIn(rule["query"], guide)
        for rule_id in (rule["rule_id"] for rule in rules.values()):
            self.assertIn(rule_id, guide)

    def test_queries_are_adapted_to_the_temporary_index(self):
        rules = elastic_rules.load_rules(elastic_rules.RULES_FILE)
        pattern = "logs-ai-audit.val-1234-*"
        for check, rule in rules.items():
            with self.subTest(rule=check):
                adapted = elastic_rules.adapt_query(rule["query"], pattern)
                self.assertNotIn("logs-ai-audit-*", adapted)
                self.assertIn(pattern, adapted)

    def test_empty_window_query_keeps_full_d7_logic(self):
        rules = elastic_rules.load_rules(elastic_rules.RULES_FILE)
        query = elastic_rules.build_empty_window_query(rules["D7"]["query"])
        lines = query.splitlines()
        self.assertTrue(lines[0].startswith("FROM "))
        self.assertIn(elastic_rules.EMPTY_WINDOW_FILTER, lines[0])
        self.assertIn("| STATS events = COUNT(*)", query)
        self.assertIn("| WHERE events == 0", query)
        self.assertIn("| LIMIT 1", query)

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
