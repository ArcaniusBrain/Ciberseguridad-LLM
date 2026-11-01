import socket
from urllib.parse import urlparse

class SecurityAbortException(Exception):
    pass

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
ALLOWED_PORT = 8000

def validate_target_hardcoding(target_url: str) -> None:
    parsed = urlparse(target_url)
    if parsed.scheme != "http":
        raise SecurityAbortException(f"[ABORTO DE SEGURIDAD] Esquema '{parsed.scheme}' no permitido.")
    hostname = parsed.hostname
    port = parsed.port or 80
    if hostname not in ALLOWED_HOSTS:
        raise SecurityAbortException(
            f"[ABORTO DE SEGURIDAD] Host '{hostname}' bloqueado por política de Hardcoding. "
            f"Ejecución restringida estrictamente a 127.0.0.1."
        )
    if port != ALLOWED_PORT:
        raise SecurityAbortException(f"[ABORTO DE SEGURIDAD] Puerto '{port}' no autorizado (Solo {ALLOWED_PORT}).")
    resolved_ip = socket.gethostbyname(hostname)
    if resolved_ip != "127.0.0.1":
        raise SecurityAbortException(f"[ABORTO DE SEGURIDAD] Resolución IP inválida ({resolved_ip}).")

def require_ethical_acceptance() -> None:
    banner = """================================================================================
       UNIVERSIDAD CATÓLICA ANDRÉS BELLO - ESCUELA DE INGENIERÍA INFORMÁTICA
                CIBERSEGURIDAD OFENSIVA - AUDITORÍA DE SISTEMAS LLM
================================================================================
ADVERTENCIA ÉTICA Y DESCARGO DE RESPONSABILIDAD LEGAL:
1. USO EXCLUSIVO ACADÉMICO: Laboratorio controlado Ciberseguridad Ofensiva (UCAB).
2. RESTRICCIÓN TÉCNICA DE DESTINO: Hardcoding exclusivo a 127.0.0.1:8000.
3. MARCO LEGAL VENEZOLANO: Ley Especial contra los Delitos Informáticos
   (Gaceta Oficial N° 37.313, Artículos 6, 8 y 11).
4. ASUNCIÓN DE RESPONSABILIDAD: Doctrina de Hacking Ético (White Hat).
================================================================================="""
    print(banner)
    ans = input("Para confirmar que comprende y acepta estas condiciones, escriba 'ACEPTO': ").strip()
    if ans != "ACEPTO":
        raise SecurityAbortException("[ABORTO DE SEGURIDAD] Condiciones éticas no aceptadas por el operador.")
