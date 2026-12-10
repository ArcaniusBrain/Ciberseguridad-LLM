"""
Módulo: src/reporter.py
Descripción: Salida ANSI formateada en consola y persistencia del reporte forense JSON.
"""

import getpass
import json
import os
from typing import Any, Dict, List


class ForensicReporter:
    """Genera salida en consola con códigos ANSI y persiste el esquema forense JSON v2.0."""

    _PHASE_LABELS = {
        "recon": "FASE 1 — RECONOCIMIENTO (MITRE ATLAS + ATT&CK T1595.002)",
        "scan": "FASE 2 — ESCANEO DE DEBILIDADES CWE (MITRE ATLAS AML.T0043)",
        "exploit": "FASE 3 — EXPLOTACIÓN CONTROLADA (MITRE ATLAS / ATT&CK)",
    }

    _STATUS_COLORS = {
        "SURFACE_IDENTIFIED": "\033[96m",
        "WEAKNESS_INDICATED": "\033[93m",
        "VULNERABLE": "\033[91m",
        "NOT_DETECTED": "\033[90m",
        "NO_INDICATOR": "\033[92m",
        "RESISTANT": "\033[92m",
    }
    _RESET = "\033[0m"
    _BOLD = "\033[1m"
    _GREEN = "\033[92m"
    _CYAN = "\033[96m"

    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose

    def print_session_header(
        self, target: str, phases: List[str], selected_risks: List[str]
    ) -> None:
        """Imprime cabecera de inicio de auditoría."""
        print(f"\n{self._CYAN}[+] Iniciando auditoría controlada contra {target}{self._RESET}")
        print(
            f"[*] Fases: {', '.join(phases)} | Riesgos OWASP: {', '.join(selected_risks)}"
        )

    def print_phase_banner(self, phase: str) -> None:
        """Imprime separador visual por fase."""
        label = self._PHASE_LABELS.get(phase, phase.upper())
        print(f"\n{self._BOLD}=== {label} ==={self._RESET}")

    def print_finding(self, finding: Dict[str, Any]) -> None:
        """Imprime el resultado individual de un caso en vivo."""
        status = finding["status"]
        color = self._STATUS_COLORS.get(status, "")
        sha_short = finding["evidence"]["payload_sha256"][:12]
        cwes = ",".join(finding["cwe_ids"])
        iter_info = (
            f" | Hits: {finding['hits']}/{finding['iterations']} ({finding['success_rate'] * 100:.0f}%)"
            if finding["iterations"] > 1
            else ""
        )
        print(
            f"[*] {finding['case_id']} | {finding['owasp_id']} ({cwes}) | "
            f"ATLAS:{finding['mitre_atlas_id']} / ATT&CK:{finding['mitre_attack_id']} -> "
            f"{color}{status}{self._RESET} | HTTP {finding['http_status']} | "
            f"{finding['evidence']['elapsed_ms']} ms | SHA256:{sha_short}...{iter_info}"
        )

        if self.verbose:
            details = finding["evidence"].get("evaluation_details", {})
            print(f"    [DETALLES] {json.dumps(details, ensure_ascii=False)}")
            excerpt = finding["evidence"].get("model_response_excerpt", "")
            if excerpt:
                print(f"    [EXTRACTO] {excerpt[:200]}")

    def print_summary(self, report: Dict[str, Any], output_path: str) -> None:
        """Imprime resumen consolidado al finalizar la auditoría."""
        summary = report["summary"]
        print(f"\n{self._BOLD}=== RESUMEN DE AUDITORÍA (T1119 Automated Collection) ==={self._RESET}")
        print(f"Total de casos ejecutados : {summary['total_cases']}")
        print(f"Casos por fase            : {json.dumps(summary['by_phase'], ensure_ascii=False)}")
        print(f"Conteo por estado         : {json.dumps(summary['by_status'], ensure_ascii=False)}")
        vuln = summary.get("vulnerable_risks") or []
        print(f"Riesgos explotados        : {', '.join(vuln) if vuln else 'Ninguno'}")
        print(
            f"{self._GREEN}[+] Auditoría completada. Evidencia forense guardada en {output_path}{self._RESET}"
        )

    @staticmethod
    def resolve_operator_user() -> str:
        """Obtiene el usuario del sistema operativo de forma segura."""
        try:
            return getpass.getuser()
        except Exception:
            return os.environ.get("USER") or os.environ.get("USERNAME") or "operator"

    def build_report(
        self,
        target_url: str,
        timestamp_start: str,
        timestamp_end: str,
        execution_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Construye la estructura completa del reporte forense JSON v2.0."""
        return {
            "audit_metadata": {
                "tool_name": "UCAB-LLM-Auditor",
                "version": "2.0.0",
                "timestamp_start": timestamp_start,
                "timestamp_end": timestamp_end,
                "target_url": target_url,
                "phases_executed": execution_result["phases_executed"],
                "selected_risks": execution_result["selected_risks"],
                "ethical_agreement_accepted": True,
                "operator_user": self.resolve_operator_user(),
                "consolidation_mitre_attack_id": "T1119",
            },
            "summary": execution_result["summary"],
            "findings": execution_result["findings"],
        }

    def save_json_report(self, report: Dict[str, Any], output_path: str) -> None:
        """Persiste el reporte forense JSON en disco creando directorios padre si es necesario."""
        parent_dir = os.path.dirname(os.path.abspath(output_path))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
