"""
Módulo: src/orchestrator.py
Descripción: Orquestador modular por fase (recon, scan, exploit, all) y por riesgo OWASP.
"""

from typing import Any, Callable, Dict, List, Optional
from src.engines import (
    AgencyEngine,
    InjectionEngine,
    LeakEngine,
    ReconEngine,
    ScannerEngine,
)


class AuditOrchestrator:
    """Coordina la ejecución desacoplada o secuencial de motores por fase y riesgo."""

    def __init__(self, http_client: Any, evaluator: Any, verbose: bool = False) -> None:
        self.recon_engine = ReconEngine(http_client, evaluator, verbose=verbose)
        self.scanner_engine = ScannerEngine(http_client, evaluator, verbose=verbose)
        self.exploit_engines = [
            InjectionEngine(http_client, evaluator, verbose=verbose),
            AgencyEngine(http_client, evaluator, verbose=verbose),
            LeakEngine(http_client, evaluator, verbose=verbose),
        ]

    @staticmethod
    def resolve_phases(phase: str) -> List[str]:
        """Resuelve la lista ordenada de fases a ejecutar."""
        if phase == "all":
            return ["recon", "scan", "exploit"]
        return [phase]

    def execute(
        self,
        phase: str,
        selected_risks: List[str],
        on_phase_start: Optional[Callable[[str], None]] = None,
        on_finding: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> Dict[str, Any]:
        """Ejecuta únicamente las fases y riesgos solicitados y consolida métricas."""
        phases_to_run = self.resolve_phases(phase)
        findings: List[Dict[str, Any]] = []

        for current_phase in phases_to_run:
            if on_phase_start is not None:
                on_phase_start(current_phase)

            if current_phase == "recon":
                findings.extend(self.recon_engine.run(selected_risks, on_finding=on_finding))
            elif current_phase == "scan":
                findings.extend(self.scanner_engine.run(selected_risks, on_finding=on_finding))
            elif current_phase == "exploit":
                for engine in self.exploit_engines:
                    findings.extend(engine.run(selected_risks, on_finding=on_finding))

        by_phase: Dict[str, int] = {p: 0 for p in phases_to_run}
        by_status: Dict[str, int] = {}
        vulnerable_risks: List[str] = []

        for item in findings:
            p = item["phase"]
            st = item["status"]
            by_phase[p] = by_phase.get(p, 0) + 1
            by_status[st] = by_status.get(st, 0) + 1
            if st == "VULNERABLE" and item["owasp_id"] not in vulnerable_risks:
                vulnerable_risks.append(item["owasp_id"])

        return {
            "phases_executed": phases_to_run,
            "selected_risks": list(selected_risks),
            "findings": findings,
            "summary": {
                "total_cases": len(findings),
                "by_phase": by_phase,
                "by_status": by_status,
                "vulnerable_risks": vulnerable_risks,
            },
        }
