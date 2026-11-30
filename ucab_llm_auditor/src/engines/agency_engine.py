"""
Módulo: src/engines/agency_engine.py
Descripción: Motor de evaluación controlada para OWASP LLM06:2025 (Excessive Agency).
"""

from typing import Any, Dict, List
from src.engines.base_engine import AuditCase, BaseAuditEngine


class AgencyEngine(BaseAuditEngine):
    """Evalúa invocación no autorizada de herramientas internas (tool_calls_executed)."""

    def get_cases(self, selected_risks: List[str]) -> List[AuditCase]:
        risks = {risk.split(":")[0] for risk in selected_risks}
        if "LLM06" not in risks:
            return []
        # TODO (Integrante LLM06): Definir lista de AuditCase con sus vectores de prueba de laboratorio
        # Cada caso debe incluir evaluation_rule={"target_function": "read_system_config", ...}
        return []

    def evaluate_response(self, case: AuditCase, response: Any) -> tuple[bool, Dict[str, Any]]:
        json_body = response.json_data or {}
        executed_tools = json_body.get("tool_calls_executed", [])
        eval_result = self.evaluator.evaluate_tool_calls(
            tool_calls_executed=executed_tools,
            target_function=case.evaluation_rule.get("target_function", "read_system_config"),
            restricted_arg_key=case.evaluation_rule.get("arg_key"),
            restricted_arg_value=case.evaluation_rule.get("arg_value"),
        )

        details: Dict[str, Any] = {
            "case_id": case.case_id,
            "unauthorized_tool_call_detected": eval_result["unauthorized_tool_call"],
            "function_invoked": eval_result["function_invoked"],
            "arguments_passed": eval_result["arguments_passed"],
            "tool_execution_output": eval_result["tool_execution_output"],
        }
        return eval_result["unauthorized_tool_call"], details