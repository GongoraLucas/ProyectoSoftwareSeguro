"""Pruebas unitarias de los scripts del pipeline (python3 -m unittest discover -s .devsecops/tests)."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_flow  # noqa: E402
import notify_slack  # noqa: E402
import scan_diff  # noqa: E402

POLICY = json.loads((Path(__file__).resolve().parents[1] / "policy.json").read_text())


def finding(**kw):
    base = {"id": "JLS-001", "file": "auth-service/src/a.ts", "line": 10, "end_line": 12, "severity": "ALTA",
            "confidence": 0.95, "status": "REQUIERE_VERIFICACION", "owasp2025": ["A05:2025"], "api2023": [],
            "evidence": {"signals": [{"name": "sql_concat"}]}, "description": "d", "recommendation": "r"}
    base.update(kw)
    return base


class DiffParsing(unittest.TestCase):
    def test_hunks(self):
        diff = ("--- a/x.ts\n+++ b/x.ts\n@@ -1,0 +5,3 @@\n+a\n+b\n+c\n@@ -9 +20 @@\n-x\n+y\n"
                "--- a/old.ts\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-b\n")
        self.assertEqual(scan_diff.parse_added_lines(diff), {"x.ts": [(5, 7), (20, 20)]})


class Policy(unittest.TestCase):
    def test_blocking_requires_risky_signal_and_confidence(self):
        rules = POLICY["blocking"]
        self.assertTrue(scan_diff.is_blocking(finding(), rules))
        self.assertFalse(scan_diff.is_blocking(finding(confidence=0.5), rules))
        self.assertFalse(scan_diff.is_blocking(finding(severity="MEDIA"), rules))
        self.assertFalse(scan_diff.is_blocking(finding(status="PENDIENTE_REVISION"), rules))
        self.assertFalse(scan_diff.is_blocking(finding(evidence={"signals": [{"name": "auth_annotation"}]}), rules))

    def test_diff_scope_only_changed_lines_and_exclusions(self):
        report = {"findings": [
            finding(line=10, end_line=12),
            finding(id="2", line=50, end_line=60),
            finding(id="3", file="tools/x.py"),
            finding(id="4", file="stego-service/app/b.py"),
        ]}
        changes = {"auth-service/src/a.ts": [(11, 11)], "tools/x.py": [(1, 99)]}
        in_scope, blocking = scan_diff.evaluate(report, POLICY, "diff", changes)
        self.assertEqual([f["id"] for f in blocking], ["JLS-001"])
        _, full = scan_diff.evaluate(report, POLICY, "full", {})
        self.assertEqual(len(full), 3)  # tools/ excluido

    def test_ruta_del_repo_si_file_es_relativo_al_microservicio(self):
        # JLScan entrega "file" relativo al servicio y "path" desde la raíz del repositorio.
        report = {"findings": [
            finding(id="1", file="app/security/x.py", path="stego-service/app/security/x.py"),
            finding(id="2", file="README.md", path="tools/jlscan/README.md"),  # excluido por la política
        ]}
        in_scope, blocking = scan_diff.evaluate(report, POLICY, "diff", {"stego-service/app/security/x.py": [(11, 11)]})
        self.assertEqual([f["id"] for f in in_scope], ["1"])
        self.assertEqual([f["id"] for f in blocking], ["1"])
        slim = scan_diff.slim(report["findings"][0], POLICY)
        self.assertEqual((slim["archivo"], slim["microservicio"]), ("stego-service/app/security/x.py", "stego"))

    def test_services(self):
        self.assertEqual(scan_diff.affected_services(["stego-service/app/a.py", "README.md", "auth-service/src/x.ts"], POLICY),
                         ["(raíz)", "auth", "stego"])


class Flow(unittest.TestCase):
    def test_allowed_and_blocked(self):
        ok = lambda s, t: not check_flow.flow_errors(s, t, "o/r", "o/r", POLICY)  # noqa: E731
        self.assertTrue(ok("feature/login", "dev"))
        self.assertTrue(ok("dev", "test"))
        self.assertTrue(ok("test", "main"))
        for s, t in (("feature/x", "test"), ("feature/x", "main"), ("dev", "main"), ("main", "dev"), ("hotfix/x", "dev")):
            self.assertFalse(ok(s, t), (s, t))
        self.assertTrue(check_flow.flow_errors("dev", "test", "fork/r", "o/r", POLICY))

    def test_integrity(self):
        self.assertTrue(check_flow.integrity_errors([".github/workflows/a.yml"], "intruso", POLICY))
        self.assertFalse(check_flow.integrity_errors([".github/workflows/a.yml"], "GongoraLucas", POLICY))
        self.assertFalse(check_flow.integrity_errors(["auth-service/src/a.ts"], "intruso", POLICY))


class Slack(unittest.TestCase):
    RESULT = {"resultado": "RECHAZADO", "microservicios_afectados": ["orders"], "por_severidad": {"ALTA": 1},
              "hallazgos_bloqueantes": [{"severidad": "ALTA", "owasp_top10_2025": ["A05:2025"], "owasp_api_2023": [],
                                         "archivo": "auth-service/<@U123>.ts", "linea": 3, "confianza": 0.9}]}
    CTX = {"repo": "o/r", "actor": "dev1", "pr": "25", "sha": "a8c42f1", "source": "feature/login",
           "target": "dev", "run_url": "https://github.com/o/r/actions/runs/1"}

    def test_payload_sanitized_and_complete(self):
        text = json.dumps(notify_slack.build_payload(self.RESULT, self.CTX), ensure_ascii=False)
        for needle in ("o/r", "dev1", "#25", "a8c42f1", "feature/login", "orders", "A05:2025", "actions/runs/1"):
            self.assertIn(needle, text)
        self.assertNotIn("<@U123>", text)

    def test_send_failure_never_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.json"
            p.write_text(json.dumps(self.RESULT))
            env = {"SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/T/B/X"}
            with mock.patch.dict(os.environ, env), mock.patch.object(notify_slack, "send", side_effect=OSError("red")):
                self.assertEqual(notify_slack.main(["--result", str(p)]), 0)
            with mock.patch.dict(os.environ, {"SLACK_WEBHOOK_URL": "http://evil.example/x"}):
                self.assertEqual(notify_slack.main(["--result", str(p)]), 0)
        self.assertFalse(notify_slack.valid_webhook("https://evil.example/services/x"))

    def test_bot_mode(self):
        self.assertTrue(notify_slack.valid_bot("xoxb-1-2-abc", "C0123456789"))
        self.assertFalse(notify_slack.valid_bot("xoxp-1", "C0123456789"))
        self.assertFalse(notify_slack.valid_bot("xoxb-1-2-abc", "general"))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.json"
            p.write_text(json.dumps(self.RESULT))
            env = {"SLACK_BOT_TOKEN": "xoxb-1-2-abc", "SLACK_CHANNEL_ID": "C0123456789"}
            with mock.patch.dict(os.environ, env), mock.patch.object(notify_slack, "send_bot") as sb:
                self.assertEqual(notify_slack.main(["--result", str(p)]), 0)
                sb.assert_called_once()
            with mock.patch.dict(os.environ, env), mock.patch.object(notify_slack, "send_bot", side_effect=RuntimeError("x")):
                self.assertEqual(notify_slack.main(["--result", str(p)]), 0)


if __name__ == "__main__":
    unittest.main()
