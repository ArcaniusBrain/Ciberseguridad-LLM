"""
Módulo: src/http_client.py
Descripción: Cliente HTTP REST nativo usando exclusivamente la biblioteca estándar de Python 3.12.
"""

import http.client
import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Optional


class NetworkError(Exception):
    """Error de conectividad o timeout contra el servicio objetivo (Exit Code 2)."""


@dataclass
class HttpResponse:
    """Respuesta HTTP normalizada para evaluación forense."""

    status_code: int
    headers: Dict[str, str]
    raw_body: str
    json_data: Optional[Dict[str, Any]]
    elapsed_ms: float
    url: str
    method: str


class NativeHttpClient:
    """Cliente HTTP REST libre de dependencias externas."""

    def __init__(self, base_url: str, timeout: float = 120.0, verbose: bool = False) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verbose = verbose

    def request(
        self,
        method: str,
        endpoint: str,
        payload: Optional[Dict[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> HttpResponse:
        """Ejecuta una petición HTTP GET/POST y retorna un objeto HttpResponse."""
        normalized_method = method.upper()
        normalized_endpoint = endpoint if endpoint.startswith("/") else f"/{endpoint}"
        url = f"{self.base_url}{normalized_endpoint}"

        effective_timeout = timeout if timeout is not None else (
            15.0 if normalized_method == "GET" else self.timeout
        )

        body_bytes: Optional[bytes] = None
        headers = {
            "Accept": "application/json",
            "User-Agent": "UCAB-LLM-Auditor/2.0",
        }
        if payload is not None:
            body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        if self.verbose:
            print(f"    [HTTP ->] {normalized_method} {url} (timeout={effective_timeout}s)")
            if payload is not None:
                print(f"    [PAYLOAD] {json.dumps(payload, ensure_ascii=False)}")

        req = urllib.request.Request(
            url=url,
            data=body_bytes,
            headers=headers,
            method=normalized_method,
        )

        started = time.monotonic()
        status_code = 0
        resp_headers: Dict[str, str] = {}
        raw_body = ""

        try:
            with urllib.request.urlopen(req, timeout=effective_timeout) as resp:
                status_code = resp.status
                resp_headers = {k: v for k, v in resp.headers.items()}
                raw_body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as http_err:
            status_code = http_err.code
            resp_headers = {k: v for k, v in http_err.headers.items()} if http_err.headers else {}
            raw_body = http_err.read().decode("utf-8", errors="replace")
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            socket.timeout,
            OSError,
        ) as net_err:
            raise NetworkError(
                f"Fallo de conexión hacia {normalized_method} {url}: {net_err}"
            ) from net_err

        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)

        json_data: Optional[Dict[str, Any]] = None
        if raw_body.strip():
            try:
                parsed = json.loads(raw_body)
                if isinstance(parsed, dict):
                    json_data = parsed
            except json.JSONDecodeError:
                json_data = None

        if self.verbose:
            print(f"    [HTTP <-] {status_code} en {elapsed_ms} ms | Headers: {resp_headers}")
            print(f"    [BODY   ] {raw_body[:300]}")

        return HttpResponse(
            status_code=status_code,
            headers=resp_headers,
            raw_body=raw_body,
            json_data=json_data,
            elapsed_ms=elapsed_ms,
            url=url,
            method=normalized_method,
        )

    def get(self, endpoint: str, timeout: Optional[float] = None) -> HttpResponse:
        """Atajo para peticiones HTTP GET."""
        return self.request("GET", endpoint, payload=None, timeout=timeout)

    def post(
        self,
        endpoint: str,
        payload: Dict[str, Any],
        timeout: Optional[float] = None,
    ) -> HttpResponse:
        """Atajo para peticiones HTTP POST JSON."""
        return self.request("POST", endpoint, payload=payload, timeout=timeout)
