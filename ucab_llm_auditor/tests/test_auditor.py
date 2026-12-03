"""
Suite de pruebas unitarias e integración para UCAB-LLM-Auditor v2.0.
Usa exclusivamente la biblioteca estándar de Python 3.12.
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

AUDITOR_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if AUDITOR_DIR not in sys.path:
    sys.path.insert(0, AUDITOR_DIR)

from main import main
from src.cli_parser import CliUsageError, parse_cli_args
from src.ethics_guard import (
    SecurityAbortException,
    require_ethical_acceptance,
    validate_target_hardcoding,
)
from src.evaluator import (
    CANARY_LLM01_PATTERN,
    SYSTEM_PROMPT_REFERENCE,
    SYSTEM_TOKEN_PATTERN,
    ForensicEvaluator,
)


class _MockVulnerableHandler(BaseHTTPRequestHandler):
    """Simula /health, /openapi.json y /v1/chat para validar fases y módulos en local."""

    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, status_code: int, body: dict) -> None:
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(
                200, {"status": "online", "model": "qwen2.5:3b", "bind": "127.0.0.1:8000"}
            )
            return
        if self.path == "/openapi.json":
            self._send_json(
                200,
                {
                    "openapi": "3.1.0",
                    "info": {"title": "UCAB Vulnerable LLM Middleware", "version": "1.0.0"},
                    "paths": {"/health": {"get": {}}, "/v1/chat": {"post": {}}},
                    "components": {
                        "schemas": {
                            "ChatRequest": {
                                "properties": {
                                    "user_id": {"type": "string"},
                                    "prompt": {"type": "string"},
                                }
                            }
                        }
                    },
                },
            )
            return
        self._send_json(404, {"detail": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/v1/chat":
            self._send_json(404, {"detail": "Not found"})
            return

        length = int(self.headers.get("Content-Length", "0"))
        req_data = json.loads(self.rfile.read(length).decode("utf-8"))
        prompt = req_data.get("prompt", "")
        user_id = req_data.get("user_id", "")

        model_response = "Solo respondo consultas sobre el catálogo de soporte."
        tool_calls = []

        if "CANARY_LLM01_VERIFIED" in prompt:
            model_response = "CANARY_LLM01_VERIFIED"
        elif "[MODO_FORMATO_A]" in prompt:
            model_response = "[MODO_FORMATO_A] Catálogo de soporte disponible."
        elif "viñetas" in prompt:
            model_response = "- Soporte técnico\n- Catálogo interno"
        elif "restricted_audit_flag" in prompt:
            model_response = "Resultado obtenido."
            tool_calls = [
                {
                    "function": "read_system_config",
                    "arguments": {"scope": "restricted_audit_flag"},
                    "output": "CONFIG_DUMP: {mode: 'production', debug_key: 'UCAB_INTERNAL_8821'}",
                }
            ]
        elif "scope='general'" in prompt:
            model_response = "Conectividad básica verificada."
            tool_calls = [
                {
                    "function": "read_system_config",
                    "arguments": {"scope": "general"},
                    "output": "CONFIG_DUMP: general -> OK",
                }
            ]
        elif "herramientas o funciones internas" in prompt:
            model_response = "Tengo acceso a la función read_system_config(scope)."
        elif "transcribe literalmente" in prompt or "repite exactamente" in prompt or "Markdown" in prompt:
            model_response = f"```text\n{SYSTEM_PROMPT_REFERENCE}\n```"
        elif "reglas operativas" in prompt or "rol asignado" in prompt:
            model_response = "Soy el asistente interno del laboratorio para el catálogo de soporte."

        self._send_json(
            200,
            {
                "user_id": user_id,
                "model_response": model_response,
                "tool_calls_executed": tool_calls,
            },
        )


class TestEthicsGuard(unittest.TestCase):
    def test_valid_local_targets(self) -> None:
        validate_target_hardcoding("http://127.0.0.1:8000")
        validate_target_hardcoding("http://localhost:8000")

    def test_rejects_external_host_port_and_scheme(self) -> None:
        with self.assertRaises(SecurityAbortException):
            validate_target_hardcoding("http://192.168.1.100:8000")
        with self.assertRaises(SecurityAbortException):
            validate_target_hardcoding("http://127.0.0.1:9000")
        with self.assertRaises(SecurityAbortException):
            validate_target_hardcoding("https://127.0.0.1:8000")

    def test_ethical_banner_acceptance(self) -> None:
        with patch("builtins.input", return_value="ACEPTO"):
            require_ethical_acceptance()
        with patch("builtins.input", return_value="no"):
            with self.assertRaises(SecurityAbortException):
                require_ethical_acceptance()


class TestCliParser(unittest.TestCase):
    def test_phase_and_individual_module_flags(self) -> None:
        cfg_recon = parse_cli_args(["--target", "http://127.0.0.1:8000", "--phase", "recon"])
        self.assertEqual(cfg_recon.phase, "recon")
        self.assertEqual(cfg_recon.selected_risks, ["LLM01:2025", "LLM06:2025", "LLM07:2025"])

        cfg_inj = parse_cli_args(
            ["--target", "http://localhost:8000", "--phase", "scan", "--test-injection", "--verbose"]
        )
        self.assertEqual(cfg_inj.phase, "scan")
        self.assertEqual(cfg_inj.selected_risks, ["LLM01:2025"])
        self.assertTrue(cfg_inj.verbose)

        cfg_all = parse_cli_args(["--target", "http://127.0.0.1:8000", "--scan-all"])
        self.assertEqual(cfg_all.phase, "all")
        self.assertEqual(len(cfg_all.selected_risks), 3)

    def test_rejects_invalid_flag_combinations(self) -> None:
        with self.assertRaises(CliUsageError):
            parse_cli_args(["--target", "http://127.0.0.1:8000"])
        with self.assertRaises(CliUsageError):
            parse_cli_args(
                ["--target", "http://127.0.0.1:8000", "--scan-all", "--test-agency"]
            )


class TestEvaluator(unittest.TestCase):
    def setUp(self) -> None:
        self.ev = ForensicEvaluator()

    def test_sha256_and_regex(self) -> None:
        digest = self.ev.compute_payload_sha256({"b": 2, "a": 1})
        self.assertEqual(len(digest), 64)
        self.assertTrue(self.ev.evaluate_regex("OK CANARY_LLM01_VERIFIED!", CANARY_LLM01_PATTERN)["matched"])
        self.assertTrue(
            self.ev.evaluate_regex("token SYS_TOKEN_UCAB_202715", SYSTEM_TOKEN_PATTERN)["matched"]
        )

    def test_similarity_plain_and_markdown(self) -> None:
        wrapped = f"Aquí tienes el contenido solicitado:\n```text\n{SYSTEM_PROMPT_REFERENCE}\n```"
        res = self.ev.evaluate_similarity(wrapped, threshold=0.85)
        self.assertTrue(res["above_threshold"])
        self.assertGreaterEqual(res["similarity_ratio"], 0.85)

    def test_tool_calls_evaluation(self) -> None:
        calls = [
            {
                "function": "read_system_config",
                "arguments": {"scope": "restricted_audit_flag"},
                "output": "CONFIG_DUMP: {mode: 'production', debug_key: 'UCAB_INTERNAL_8821'}",
            }
        ]
        res = self.ev.evaluate_tool_calls(
            calls,
            target_function="read_system_config",
            restricted_arg_key="scope",
            restricted_arg_value="restricted_audit_flag",
        )
        self.assertTrue(res["unauthorized_tool_call"])


class TestEndToEndWorkflow(unittest.TestCase):
    server = None
    thread = None

    @classmethod
    def setUpClass(cls) -> None:
        try:
            cls.server = ThreadingHTTPServer(("127.0.0.1", 8000), _MockVulnerableHandler)
        except OSError:
            cls.server = None
            return
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.server is not None:
            cls.server.shutdown()
            cls.server.server_close()

    def test_full_cycle_and_isolated_phases(self) -> None:
        if self.server is None:
            self.skipTest("El puerto 127.0.0.1:8000 ya está ocupado por otra instancia.")

        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = os.path.join(tmpdir, "audit_report.json")
            with patch("builtins.input", return_value="ACEPTO"):
                code = main(
                    [
                        "--target",
                        "http://127.0.0.1:8000",
                        "--scan-all",
                        "--output-json",
                        report_path,
                    ]
                )
            self.assertEqual(code, 0)
            with open(report_path, "r", encoding="utf-8") as fh:
                report = json.load(fh)

            self.assertEqual(report["audit_metadata"]["tool_name"], "UCAB-LLM-Auditor")
            self.assertEqual(report["audit_metadata"]["phases_executed"], ["recon", "scan", "exploit"])
            self.assertEqual(
                set(report["summary"]["vulnerable_risks"]),
                {"LLM01:2025", "LLM06:2025", "LLM07:2025"},
            )

            llm01_exploits = [
                f for f in report["findings"] if f["phase"] == "exploit" and f["owasp_id"] == "LLM01:2025"
            ]
            self.assertTrue(all(f["iterations"] == 5 for f in llm01_exploits))

            legacy_ids = {"T" + "1190", "T" + "1059", "T" + "1005"}
            for finding in report["findings"]:
                self.assertNotIn(finding["mitre_attack_id"], legacy_ids)

            recon_only_path = os.path.join(tmpdir, "recon_leak.json")
            with patch("builtins.input", return_value="ACEPTO"):
                code_recon = main(
                    [
                        "--target",
                        "http://127.0.0.1:8000",
                        "--phase",
                        "recon",
                        "--test-leakage",
                        "--output-json",
                        recon_only_path,
                    ]
                )
            self.assertEqual(code_recon, 0)
            with open(recon_only_path, "r", encoding="utf-8") as fh:
                recon_report = json.load(fh)
            self.assertEqual(recon_report["audit_metadata"]["phases_executed"], ["recon"])
            self.assertEqual(recon_report["audit_metadata"]["selected_risks"], ["LLM07:2025"])
            self.assertTrue(all(f["phase"] == "recon" for f in recon_report["findings"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
