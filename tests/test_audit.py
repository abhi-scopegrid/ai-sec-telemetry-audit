import copy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import audit  # noqa: E402

EXAMPLE = ROOT / "examples" / "acme_rag_stack.yaml"

GOOD = {
    "organization": "Test Org",
    "providers": [{"name": "P1", "training_opt_out": "verified", "evidence": "Contract 1"}],
    "logging": {"prompts": True, "completions": True, "user_identity": True, "sent_to_siem": True, "retention_days": 90},
    "pii_redaction": {"before_inference": "all", "before_logging": True},
    "rag": {"enabled": True, "sources": [{"name": "Wiki", "acl_inheritance": "enforced"}]},
    "agents": {"enabled": True, "items": [{"name": "A1", "tools": [
        {"name": "T1", "access": "write", "human_approval": True, "scoped_credentials": True}]}]},
    "siem": {"alert_rules_enabled": True, "alerts_routed": True, "alerts_tested": True},
}


class AuditTestCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.data = copy.deepcopy(GOOD)

    def write(self, text):
        path = self.folder / "stack.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    def load(self):
        return audit.load_stack(self.write(yaml.safe_dump(self.data)))

    def assess(self):
        findings, score, risk = audit.assess(self.load())
        return {f.check["id"]: f for f in findings}, score, risk

    def assert_status(self, check, status, critical=False):
        findings, _, _ = self.assess()
        self.assertEqual(findings[check].status, status)
        self.assertEqual(findings[check].critical, critical)
        others = {f.status for key, f in findings.items() if key != check}
        self.assertEqual(others, {"PASS"})

    def assert_invalid(self, message):
        with self.assertRaises(ValueError) as caught:
            self.load()
        self.assertIn(message, str(caught.exception))


class ScoringTests(AuditTestCase):
    def test_weights_total_100(self):
        self.assertEqual(sum(check["weight"] for check in audit.CHECKS), 100)

    def test_all_controls_pass(self):
        _, score, risk = self.assess()
        self.assertEqual((score, risk), (100, "Low"))

    def test_logging(self):
        cases = [("prompts", False, "FAIL"), ("completions", "unknown", "FAIL"), ("user_identity", False, "PARTIAL"),
                 ("sent_to_siem", False, "PARTIAL"), ("retention_days", 89, "PARTIAL"),
                 ("retention_days", "unknown", "PARTIAL")]
        for key, value, status in cases:
            with self.subTest(key=key, value=value):
                self.data = copy.deepcopy(GOOD)
                self.data["logging"][key] = value
                self.assert_status("LOG", status)

    def test_pii(self):
        cases = [("before_inference", "some", "PARTIAL", False), ("before_inference", "none", "FAIL", True),
                 ("before_inference", "unknown", "FAIL", True), ("before_logging", False, "PARTIAL", False)]
        for key, value, status, critical in cases:
            with self.subTest(key=key, value=value):
                self.data = copy.deepcopy(GOOD)
                self.data["pii_redaction"][key] = value
                self.assert_status("PII", status, critical)

    def test_agents(self):
        cases = [({"human_approval": False}, "FAIL", True), ({"human_approval": "unknown"}, "FAIL", True),
                 ({"access": "read", "human_approval": False}, "PASS", False),
                 ({"access": "unknown"}, "PARTIAL", False),
                 ({"access": "unknown", "human_approval": False}, "FAIL", True),
                 ({"scoped_credentials": False}, "PARTIAL", False)]
        for change, status, critical in cases:
            with self.subTest(change=change):
                self.data = copy.deepcopy(GOOD)
                self.data["agents"]["items"][0]["tools"][0].update(change)
                self.assert_status("AGT", status, critical)

    def test_weakest_rag_source_sets_result(self):
        for level, status, critical in [("partial", "PARTIAL", False), ("none", "FAIL", True), ("unknown", "FAIL", True)]:
            with self.subTest(level=level):
                self.data = copy.deepcopy(GOOD)
                self.data["rag"]["sources"].append({"name": "Other", "acl_inheritance": level})
                self.assert_status("RAG", status, critical)

    def test_alerting(self):
        for key, status in [("alert_rules_enabled", "FAIL"), ("alerts_routed", "PARTIAL"), ("alerts_tested", "PARTIAL")]:
            with self.subTest(key=key):
                self.data = copy.deepcopy(GOOD)
                self.data["siem"][key] = False
                self.assert_status("ALT", status)

    def test_training_opt_out(self):
        for change, status in [({"evidence": ""}, "PARTIAL"), ({"training_opt_out": "claimed"}, "PARTIAL"),
                               ({"training_opt_out": "not_opted_out"}, "FAIL"), ({"training_opt_out": "unknown"}, "FAIL")]:
            with self.subTest(change=change):
                self.data = copy.deepcopy(GOOD)
                self.data["providers"][0].update(change)
                self.assert_status("TRN", status)

    def test_unused_features_are_rescaled(self):
        self.data["rag"] = {"enabled": False}
        self.data["agents"] = {"enabled": False}
        self.data["logging"]["prompts"] = False
        findings, score, _ = self.assess()
        self.assertEqual((findings["RAG"].status, findings["AGT"].status), ("N/A", "N/A"))
        self.assertEqual(score, 69)  # 45 of 65 points, rounded down

    def test_critical_gap_caps_posture(self):
        self.data["rag"]["sources"][0]["acl_inheritance"] = "none"
        _, score, risk = self.assess()
        self.assertEqual((score, risk), (85, "High"))

    def test_missing_answers_earn_nothing(self):
        self.data = {"organization": "Test Org"}
        findings, score, risk = self.assess()
        self.assertEqual((score, risk), (0, "Critical"))
        self.assertTrue(all(any(gap.missing for gap in f.gaps) for f in findings.values()))


class ValidationTests(AuditTestCase):
    def test_typo_is_rejected(self):
        self.data["logging"]["promts"] = True
        self.assert_invalid("logging.promts: unknown field")

    def test_bad_values_are_rejected(self):
        self.data["logging"].update(prompts=1, retention_days=-1)
        self.data["providers"][0]["name"] = None
        with self.assertRaises(ValueError) as caught:
            self.load()
        for text in ("logging.prompts", "logging.retention_days", "providers[0].name: required"):
            self.assertIn(text, str(caught.exception))

    def test_wrong_structure_is_rejected(self):
        self.data["providers"] = "OpenAI"
        self.assert_invalid("providers: expected a list")

    def test_contradiction_is_rejected(self):
        self.data["rag"]["enabled"] = False
        self.assert_invalid("rag: enabled is false but sources are listed")

    def test_unusable_files_are_rejected(self):
        for text in ("", "- a\n- b\n", "a: [", "!!python/object/apply:os.getcwd []", "assessment_date: 2026-99-99"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                audit.load_stack(self.write(text))


class ReportTests(AuditTestCase):
    def test_user_text_is_escaped(self):
        self.data["organization"] = "Evil | Org\n# Heading <script> [link](x)"
        stack = self.load()
        report = audit.render_report(stack, *audit.assess(stack))
        self.assertIn(r"Evil \| Org \# Heading &lt;script&gt; \[link\](x)", report)
        self.assertNotIn("<script>", report)

    def test_sample_report_is_current(self):
        stack = audit.load_stack(EXAMPLE)
        report = audit.render_report(stack, *audit.assess(stack))
        self.assertEqual(report, (ROOT / "examples" / "SAMPLE_REPORT.md").read_text(encoding="utf-8"))

    def test_report_positioning_and_references(self):
        stack = audit.load_stack(EXAMPLE)
        report = audit.render_report(stack, *audit.assess(stack))
        self.assertTrue(report.startswith("# AI Security Telemetry Readiness Report\n"))
        self.assertIn("not proof of compliance", report)
        self.assertIn("docs/methodology.md", report)
        self.assertIn("LLM02:2026", report)
        self.assertIn("LLM03:2026", report)
        self.assertIn("LLM09:2026", report)
        self.assertNotIn(":2025", report)
        self.assertNotIn("Compliance & SIEM Gap Report", report)


class CommandLineTests(AuditTestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "audit.py"), *map(str, args)],
                              cwd=self.folder, capture_output=True, text=True)

    def test_exit_codes(self):
        self.assertEqual(self.run_cli(EXAMPLE).returncode, 0)
        self.assertTrue((self.folder / "AI_SECURITY_REPORT.md").exists())
        self.assertEqual(self.run_cli(EXAMPLE, "--fail-under", 50).returncode, 0)
        self.assertEqual(self.run_cli(EXAMPLE, "--fail-under", 51).returncode, 1)
        self.assertEqual(self.run_cli(EXAMPLE, "--fail-under", 101).returncode, 2)

    def test_errors_are_readable(self):
        result = self.run_cli("missing.yaml")
        self.assertEqual(result.returncode, 2)
        self.assertIn("error: cannot read", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_input_is_never_overwritten(self):
        path = self.write(yaml.safe_dump(self.data))
        before = path.read_text(encoding="utf-8")
        self.assertEqual(self.run_cli(path, "-o", path).returncode, 2)
        self.assertEqual(path.read_text(encoding="utf-8"), before)


if __name__ == "__main__":
    unittest.main()
