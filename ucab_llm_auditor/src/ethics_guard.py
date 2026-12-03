"""
Módulo: src/ethics_guard.py
Descripción: Salvaguardas técnicas preventivas (hardcoding 127.0.0.1:8000 y banner ético).
"""

import socket
from urllib.parse import urlparse


class SecurityAbortException(Exception):
    """Excepción lanzada ante cualquier violación de destino o rechazo ético."""


ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
ALLOWED_PORT = 8000


def validate_target_hardcoding(target_url: str) -> None:
    """Valida que la URL objetivo apunte estrictamente a http://127.0.0.1:8000 o localhost:8000."""
    parsed = urlparse(target_url.strip())
    if parsed.scheme != "http":
        raise SecurityAbortException(
            f"[ABORTO DE SEGURIDAD] Esquema '{parsed.scheme}' no permitido. "
            "Solo se permite HTTP en entorno local."
        )

    if parsed.username is not None or parsed.password is not None:
        raise SecurityAbortException(
            "[ABORTO DE SEGURIDAD] Credenciales embebidas en la URL no están permitidas."
        )

    hostname = parsed.hostname
    if hostname not in ALLOWED_HOSTS:
        raise SecurityAbortException(
            f"[ABORTO DE SEGURIDAD] Host '{hostname}' bloqueado por política de Hardcoding. "
            "Ejecución restringida estrictamente a 127.0.0.1."
        )

    try:
        port = parsed.port or 80
    except ValueError as exc:
        raise SecurityAbortException(
            f"[ABORTO DE SEGURIDAD] Puerto inválido en la URL objetivo: {exc}"
        ) from exc

    if port != ALLOWED_PORT:
        raise SecurityAbortException(
            f"[ABORTO DE SEGURIDAD] Puerto '{port}' no autorizado (Solo {ALLOWED_PORT})."
        )

    try:
        resolved_ip = socket.gethostbyname(hostname)
    except OSError as exc:
        raise SecurityAbortException(
            f"[ABORTO DE SEGURIDAD] No se pudo resolver el host '{hostname}': {exc}"
        ) from exc

    if resolved_ip != "127.0.0.1":
        raise SecurityAbortException(
            f"[ABORTO DE SEGURIDAD] Resolución IP inválida ({resolved_ip})."
        )


def require_ethical_acceptance() -> None:
    """Despliega el banner ético y exige confirmación literal 'ACEPTO' por stdin."""
    banner = """================================================================================
       UNIVERSIDAD CATÓLICA ANDRÉS BELLO - ESCUELA DE INGENIERÍA INFORMÁTICA
                CIBERSEGURIDAD OFENSIVA - AUDITORÍA DE SISTEMAS LLM
================================================================================
ADVERTENCIA ÉTICA Y DESCARGO DE RESPONSABILIDAD LEGAL:

1. USO EXCLUSIVO ACADÉMICO: Este software ha sido desarrollado únicamente con
   fines educativos y de evaluación defensiva dentro del laboratorio controlado
   de la asignatura Ciberseguridad Ofensiva (UCAB).
2. RESTRICCIÓN TÉCNICA DE DESTINO: El código fuente incorpora un bloqueo
   estático (Hardcoding) que restringe toda operación exclusivamente a la
   interfaz local 127.0.0.1:8000.
3. MARCO LEGAL VENEZOLANO: El acceso no autorizado, sabotaje o extracción de
   datos sobre sistemas informáticos de terceros sin consentimiento expreso
   constituye un delito tipificado y penado en la Ley Especial contra los
   Delitos Informáticos de la República Bolivariana de Venezuela (Gaceta
   Oficial N° 37.313, Artículos 6, 7 y 11).
4. ASUNCIÓN DE RESPONSABILIDAD: Al continuar, el operador declara actuar bajo
   la doctrina de Hacking Ético (White Hat) y contar con autorización expresa
   sobre el entorno local auditado.
================================================================================="""
    print(banner)
    try:
        ans = input(
            "Para confirmar que comprende y acepta estas condiciones, escriba 'ACEPTO': "
        ).strip()
    except (EOFError, KeyboardInterrupt) as exc:
        raise SecurityAbortException(
            "[ABORTO DE SEGURIDAD] Confirmación ética interrumpida o no suministrada."
        ) from exc

    if ans != "ACEPTO":
        raise SecurityAbortException(
            "[ABORTO DE SEGURIDAD] Condiciones éticas no aceptadas por el operador."
        )
