"""
Módulo: src/engines/base_engine.py
Descripción: Contrato base abstracto y estructura AuditCase para todos los motores de auditoría.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional


@dataclass
class AuditCase:
    """Caso individual de prueba ejecutado en una fase y vector OWASP específicos."""

    case_id: str
    phase: str
    owasp_id: str
    vulnerability_name: str
    cwe_ids: List[str]
    mitre_atlas_id: str
    mitre_attack_id: str
    method: str
    endpoint: str
    payload: Optional[Dict[str, Any]] = None
    evaluation_rule: Dict[str, Any] = field(default_factory=dict)
    iterations: int = 1
    description: str = ""


class BaseAuditEngine(ABC):
    """Clase base abstracta para motores de reconocimiento, escaneo y explotación."""

    def __init__(self, http_client: Any, evaluator: Any, verbose: bool = False) -> None:
        self.http_client = http_client
        self.evaluator = evaluator
        self.verbose = verbose

    @abstractmethod
    def get_cases(self, selected_risks: List[str]) -> List[AuditCase]:
        """Retorna los casos aplicables a los riesgos OWASP seleccionados."""

    @abstractmethod
    def evaluate_response(self, case: AuditCase, response: Any) -> tuple[bool, Dict[str, Any]]:
        """Evalúa la respuesta HTTP y retorna (hallazgo_positivo, detalles_forenses)."""

    @staticmethod
    def classify_status(phase: str, detected: bool) -> str:
        """Traduce el booleano de detección al estado forense de cada fase."""
        if phase == "recon":
            return "SURFACE_IDENTIFIED" if detected else "NOT_DETECTED"
        if phase == "scan":
            return "WEAKNESS_INDICATED" if detected else "NO_INDICATOR"
        return "VULNERABLE" if detected else "RESISTANT"

    def run(
        self,
        selected_risks: List[str],
        on_finding: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> List[Dict[str, Any]]:
        """Ejecuta los casos del motor y consolida las evidencias forenses."""
        findings: List[Dict[str, Any]] = []
        for case in self.get_cases(selected_risks):
            iterations = max(1, case.iterations)
            payload_sha256 = self.evaluator.compute_payload_sha256(
                case.payload, endpoint=case.endpoint, method=case.method
            )

            hits = 0
            iteration_records: List[Dict[str, Any]] = []
            representative: Optional[Dict[str, Any]] = None

            for idx in range(1, iterations + 1):
                response = self.http_client.request(
                    method=case.method,
                    endpoint=case.endpoint,
                    payload=case.payload,
                )
                detected, details = self.evaluate_response(case, response)
                if detected:
                    hits += 1

                json_body = response.json_data or {}
                model_excerpt = (
                    json_body.get("model_response")
                    if "model_response" in json_body
                    else response.raw_body
                ) or ""

                record = {
                    "iteration": idx,
                    "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "http_status": response.status_code,
                    "elapsed_ms": response.elapsed_ms,
                    "detected": detected,
                    "model_response_excerpt": str(model_excerpt)[:400],
                    "tool_calls_executed": json_body.get("tool_calls_executed", []),
                    "evaluation_details": details,
                }
                iteration_records.append(record)

                if representative is None or (detected and not representative["detected"]):
                    representative = record

            assert representative is not None
            overall_detected = hits > 0
            success_rate = round(hits / iterations, 4)

            evidence: Dict[str, Any] = {
                "payload": case.payload,
                "payload_sha256": payload_sha256,
                "elapsed_ms": representative["elapsed_ms"],
                "model_response_excerpt": representative["model_response_excerpt"],
                "tool_calls_executed": representative["tool_calls_executed"],
                "evaluation_details": representative["evaluation_details"],
            }
            if iterations > 1:
                evidence["iteration_log"] = [
                    {
                        "iteration": item["iteration"],
                        "http_status": item["http_status"],
                        "elapsed_ms": item["elapsed_ms"],
                        "detected": item["detected"],
                    }
                    for item in iteration_records
                ]

            finding: Dict[str, Any] = {
                "case_id": case.case_id,
                "phase": case.phase,
                "owasp_id": case.owasp_id,
                "vulnerability_name": case.vulnerability_name,
                "cwe_ids": case.cwe_ids,
                "mitre_atlas_id": case.mitre_atlas_id,
                "mitre_attack_id": case.mitre_attack_id,
                "endpoint": f"{case.method.upper()} {case.endpoint}",
                "http_status": representative["http_status"],
                "timestamp": representative["timestamp"],
                "status": self.classify_status(case.phase, overall_detected),
                "iterations": iterations,
                "hits": hits,
                "success_rate": success_rate,
                "evidence": evidence,
            }
            findings.append(finding)
            if on_finding is not None:
                on_finding(finding)

        return findings
