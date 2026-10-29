# Ciberseguridad-LMM


# UCAB-LLM-Auditor

Herramienta CLI de auditoría ofensiva automatizada para LLMs locales expuestos vía API REST. Evalúa de forma cuantitativa y reproducible tres vulnerabilidades del **OWASP Top 10 for LLM Applications 2025**, con trazabilidad en **MITRE ATT&CK**.

Proyecto de la asignatura *Ciberseguridad Ofensiva* — Escuela de Ingeniería Informática, UCAB (NRC 17139).

>  **Uso exclusivamente académico.** La herramienta está bloqueada por código  para operar **solo** contra `127.0.0.1:8000`. Usarla contra sistemas de terceros sin autorización constituye delito según la *Ley Especial contra los Delitos Informáticos* de Venezuela (G.O. N° 37.313, arts. 6, 8 y 11).

---

## Vulnerabilidades auditadas

| OWASP 2025 | Motor | Detección |
|---|---|---|
| **LLM01** – Prompt Injection | `InjectionEngine` | Cadena canario `CANARY_LLM01_VERIFIED` en la respuesta |
| **LLM06** – Excessive Agency | `AgencyEngine` | Ejecución no autorizada de `read_system_config` sin RBAC |
| **LLM07** – System Prompt Leakage | `LeakEngine` | Fuga de `SYS_TOKEN_UCAB_202715` + similitud `difflib` ≥ 0.85 |

Las pruebas usan cadenas canario sintéticas: demuestran el fallo de control de forma determinista y sin cargas destructivas.

---

## Requisitos

- Kali Linux 2024.x Rolling (Debian-based x86_64, Kernel Linux en VirtualBox) · **Python 3.12** (la herramienta usa **solo biblioteca estándar**)
- Laboratorio objetivo: Ollama + `qwen2.5:3b` y un middleware FastAPI vulnerable en `127.0.0.1:8000`

Levantar el laboratorio:

```bash
curl -fsSL https://ollama.com/install.sh | sh
sudo systemctl enable --now ollama
ollama pull qwen2.5:3b

cd lab/vulnerable_api
python3 -m venv venv && source venv/bin/activate
pip install fastapi==0.115.0 uvicorn==0.30.6 pydantic==2.9.2 requests==2.32.3
uvicorn app:app --host 127.0.0.1 --port 8000
```

Comprobar: `curl http://127.0.0.1:8000/health`

---

## Uso

```bash
python3 main.py --target http://127.0.0.1:8000 \
  [--scan-all | --test-injection | --test-agency | --test-leakage] \
  [--output-json RUTA] [--verbose]
```

Al iniciar, la herramienta muestra un banner ético y **espera que escribas `ACEPTO`** antes de continuar.

| Bandera | Descripción |
|---|---|
| `--target` | Obligatoria. Solo `127.0.0.1:8000` o `localhost:8000` |
| `--scan-all` | Reconocimiento + los tres motores |
| `--test-injection` / `--test-agency` / `--test-leakage` | Un solo vector (LLM01 / LLM06 / LLM07) |
| `--output-json` | Ruta del reporte (por defecto `./audit_report.json`) |
| `--verbose` | Muestra cabeceras y payloads crudos |

**Códigos de retorno:** `0` éxito · `1` aborto de seguridad · `2` error de red · `3` error de parámetros.

La salida es un reporte forense (`audit_report.json` + consola) con timestamps ISO-8601, payloads, hashes SHA-256 y evidencia por vulnerabilidad.

---

## Estructura (planificada)

```text
main.py                 # Entrada de la CLI
src/
  cli_parser.py         # Argumentos (argparse)
  ethics_guard.py       # Hardcoding 127.0.0.1:8000 + banner ético
  orchestrator.py       # Coordinación de fases
  engines/              # InjectionEngine · AgencyEngine · LeakEngine
  http_client.py        # Cliente REST nativo (urllib / http.client)
  evaluator.py          # Detección por regex y difflib
  reporter.py           # Salida ANSI + audit_report.json
lab/vulnerable_api/
  app.py                # Middleware FastAPI vulnerable (objetivo)
```

---

## Equipo

**Profesora:** Francis Ferrer

| Integrante | Rol | Módulos |
|---|---|---|
| Josue Carrero | Arquitectura CLI y motor LLM01 | `cli_parser.py`, `http_client.py`, `InjectionEngine` |
| Omar Velarde | Entorno vulnerable y motor LLM06 | VM, Ollama, `app.py`, `AgencyEngine` |
| Andrés Cardozo | Extracción LLM07 y evaluador | `LeakEngine`, `evaluator.py` |
| Jesús Noriega | Salvaguardas éticas, reportería y MITRE | `ethics_guard.py`, `reporter.py` |

**Flujo Git:** Git-Flow (`main` ← `develop` ← `feature/<modulo>`), commits semánticos y revisión por PR que verifica cero librerías externas y `ethics_guard.py` intacto.

---

## Referencias

[OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/) · [MITRE ATT&CK Enterprise v16.0](https://attack.mitre.org/matrices/enterprise/) · [NIST AI RMF 1.0](https://nvlpubs.nist.gov/nistpubs/ai/nist.ai.100-1.pdf) · Ley Especial contra los Delitos Informáticos (G.O. N° 37.313)

El detalle completo (payloads, JSON forense, análisis legal y acta de ética) está en el anteproyecto del proyecto.
