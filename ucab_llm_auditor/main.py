"""
Punto de entrada CLI de UCAB-LLM-Auditor v2.0.
Códigos de retorno POSIX:
  0 -> SUCCESS
  1 -> SECURITY_ABORT
  2 -> NETWORK_ERROR
  3 -> CLI_USAGE_ERROR
"""

from datetime import datetime, timezone
import sys
from typing import List, Optional

from src.cli_parser import CliUsageError, parse_cli_args
from src.ethics_guard import (
    SecurityAbortException,
    require_ethical_acceptance,
    validate_target_hardcoding,
)
from src.evaluator import ForensicEvaluator
from src.http_client import NativeHttpClient, NetworkError
from src.orchestrator import AuditOrchestrator
from src.reporter import ForensicReporter


def main(argv: Optional[List[str]] = None) -> int:
    """Flujo principal modular con salvaguardas éticas, orquestación por fase y reporte forense."""
    try:
        config = parse_cli_args(argv)
    except CliUsageError as exc:
        print(f"\033[91m[ERROR CLI] {exc}\033[0m", file=sys.stderr)
        return 3

    try:
        validate_target_hardcoding(config.target)
        require_ethical_acceptance()
    except SecurityAbortException as exc:
        print(f"\033[91m{exc}\033[0m", file=sys.stderr)
        return 1

    timestamp_start = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    http_client = NativeHttpClient(base_url=config.target, timeout=120.0, verbose=config.verbose)
    evaluator = ForensicEvaluator()
    orchestrator = AuditOrchestrator(http_client, evaluator, verbose=config.verbose)
    reporter = ForensicReporter(verbose=config.verbose)

    phases = orchestrator.resolve_phases(config.phase)
    reporter.print_session_header(config.target, phases, config.selected_risks)

    try:
        execution_result = orchestrator.execute(
            phase=config.phase,
            selected_risks=config.selected_risks,
            on_phase_start=reporter.print_phase_banner,
            on_finding=reporter.print_finding,
        )
    except NetworkError as exc:
        print(f"\033[91m[ERROR DE RED] {exc}\033[0m", file=sys.stderr)
        return 2

    timestamp_end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = reporter.build_report(
        target_url=config.target,
        timestamp_start=timestamp_start,
        timestamp_end=timestamp_end,
        execution_result=execution_result,
    )
    reporter.save_json_report(report, config.output_json)
    reporter.print_summary(report, config.output_json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
