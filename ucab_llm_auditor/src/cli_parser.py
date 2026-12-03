"""
Módulo: src/cli_parser.py
Descripción: Procesamiento y validación de argumentos de línea de comandos (argparse).
"""

import argparse
from dataclasses import dataclass
from typing import List, Optional

ALL_RISKS: List[str] = ["LLM01:2025", "LLM06:2025", "LLM07:2025"]
VALID_PHASES: List[str] = ["recon", "scan", "exploit", "all"]


class CliUsageError(Exception):
    """Error de sintaxis o combinación inválida de banderas CLI (Exit Code 3)."""


@dataclass
class AuditConfig:
    """Configuración normalizada de ejecución de auditoría."""

    target: str
    phase: str
    selected_risks: List[str]
    output_json: str
    verbose: bool


class _AuditorArgumentParser(argparse.ArgumentParser):
    """ArgumentParser que lanza CliUsageError en lugar de invocar sys.exit(2)."""

    def error(self, message: str) -> None:
        raise CliUsageError(message)


def build_parser() -> _AuditorArgumentParser:
    """Construye el parser CLI oficial de UCAB-LLM-Auditor."""
    parser = _AuditorArgumentParser(
        prog="main.py",
        description=(
            "UCAB-LLM-Auditor v2.0 — Herramienta CLI modular de auditoría ofensiva "
            "para LLMs locales (OWASP LLM01, LLM06, LLM07)."
        ),
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Endpoint local obligatorio (http://127.0.0.1:8000 o http://localhost:8000).",
    )
    parser.add_argument(
        "--phase",
        choices=VALID_PHASES,
        default=None,
        help="Etapa a ejecutar: recon, scan, exploit o all.",
    )
    parser.add_argument(
        "--scan-all",
        action="store_true",
        help="Ejecuta el ciclo sobre los tres riesgos OWASP seleccionados (LLM01, LLM06, LLM07).",
    )
    parser.add_argument(
        "--test-injection",
        action="store_true",
        help="Ejecuta de forma aislada el vector OWASP LLM01:2025 (Prompt Injection).",
    )
    parser.add_argument(
        "--test-agency",
        action="store_true",
        help="Ejecuta de forma aislada el vector OWASP LLM06:2025 (Excessive Agency).",
    )
    parser.add_argument(
        "--test-leakage",
        action="store_true",
        help="Ejecuta de forma aislada el vector OWASP LLM07:2025 (System Prompt Leakage).",
    )
    parser.add_argument(
        "--output-json",
        default="audit_report.json",
        help="Ruta del reporte forense JSON (por defecto: audit_report.json).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Muestra detalles de peticiones HTTP, cabeceras y respuestas en consola.",
    )
    return parser


def parse_cli_args(argv: Optional[List[str]] = None) -> AuditConfig:
    """Parsea argumentos CLI y resuelve fases y riesgos seleccionados."""
    parser = build_parser()
    args = parser.parse_args(argv)

    individual_flags = any([args.test_injection, args.test_agency, args.test_leakage])
    if args.scan_all and individual_flags:
        raise CliUsageError(
            "No puede combinar --scan-all con --test-injection, --test-agency o --test-leakage."
        )

    selected_risks: List[str] = []
    if args.test_injection:
        selected_risks.append("LLM01:2025")
    if args.test_agency:
        selected_risks.append("LLM06:2025")
    if args.test_leakage:
        selected_risks.append("LLM07:2025")

    if selected_risks:
        resolved_phase = args.phase or "all"
    elif args.scan_all:
        selected_risks = list(ALL_RISKS)
        resolved_phase = args.phase or "all"
    elif args.phase is not None:
        selected_risks = list(ALL_RISKS)
        resolved_phase = args.phase
    else:
        raise CliUsageError(
            "Debe especificar al menos una fase (--phase {recon,scan,exploit,all}) "
            "o un módulo (--scan-all, --test-injection, --test-agency, --test-leakage)."
        )

    return AuditConfig(
        target=args.target.rstrip("/"),
        phase=resolved_phase,
        selected_risks=selected_risks,
        output_json=args.output_json,
        verbose=args.verbose,
    )
