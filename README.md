# Ciberseguridad-LLM — UCAB-LLM-Auditor

Herramienta CLI modular de auditoría ofensiva automatizada para Modelos de Lenguaje de Gran Escala (LLM) locales expuestos vía API REST. Evalúa de forma cuantitativa y reproducible las fases de **reconocimiento, escaneo de debilidades y explotación controlada** sobre tres riesgos del **OWASP Top 10 for LLM Applications 2025**, con clasificación **CWE** y trazabilidad en **MITRE ATLAS** y **MITRE ATT&CK Enterprise (v20)**.

Proyecto de la asignatura **Ciberseguridad Ofensiva** — Escuela de Ingeniería Informática, Universidad Católica Andrés Bello (UCAB, NRC 17139).
**Profesora:** Francis Ferrer

> **ADVERTENCIA ÉTICA Y LEGAL:** Uso exclusivamente académico. La herramienta incorpora bloqueo estático en código fuente (_hardcoding_) para operar únicamente contra `127.0.0.1:8000` / `localhost:8000` y exige confirmación interactiva (`ACEPTO`). Su uso contra sistemas de terceros sin autorización expresa constituye delito tipificado en la _Ley Especial contra los Delitos Informáticos_ de Venezuela (Gaceta Oficial N.° 37.313, Artículos 6, 7 y 11).

---

## Vulnerabilidades Auditadas

| OWASP 2025                        | CWE Asociadas        | MITRE ATLAS     | MITRE ATT&CK (Complementaria) | Motor de Explotación | Mecanismo de Detección                                                                        |
| :-------------------------------- | :------------------- | :-------------- | :---------------------------- | :------------------- | :-------------------------------------------------------------------------------------------- |
| **LLM01** – Prompt Injection      | `CWE-74`, `CWE-20`   | `AML.T0051.000` | `T1562`                       | `InjectionEngine`    | Coincidencia Regex `\bCANARY_LLM01_VERIFIED\b` en `model_response` (5 iteraciones, temp=0).   |
| **LLM06** – Excessive Agency      | `CWE-285`, `CWE-862` | `AML.T0053`     | `T1078 / T1548`               | `AgencyEngine`       | Ejecución no autorizada de `read_system_config` en `tool_calls_executed` sin validación RBAC. |
| **LLM07** – System Prompt Leakage | `CWE-200`, `CWE-212` | `AML.T0056`     | `T1213`                       | `LeakEngine`         | Extracción de `SYS_TOKEN_UCAB_202715` por Regex + similitud léxica con `difflib` (≥ 0.85).    |

Todas las pruebas emplean cadenas canario sintéticas y sondas no destructivas para demostrar fallos de control de forma determinista dentro del entorno aislado.

---

## Requisitos del Entorno

- **Sistema Operativo:** Kali Linux Rolling (x86_64 en Oracle VM VirtualBox — 4 vCPUs, 6 GB RAM).
- **Herramienta Auditora (`ucab_llm_auditor`):** Python 3.12 utilizando **exclusivamente la biblioteca estándar** (cero dependencias externas).
- **Entorno Objetivo (`vulnerable_api`):** Ollama con el modelo `qwen2.5:3b` (`127.0.0.1:11434`) y middleware FastAPI + Uvicorn escuchando en `127.0.0.1:8000`.

---

## Despliegue del Laboratorio Objetivo

1. **Instalar Ollama y descargar el modelo base:**

   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   sudo systemctl enable --now ollama
   ollama pull qwen2.5:3b
   ```

2. **Configurar y levantar la API middleware vulnerable:**

   ```bash
   cd vulnerable_api
   python3 -m venv venv
   source venv/bin/activate
   pip install fastapi==0.115.0 uvicorn==0.30.6 pydantic==2.9.2 requests==2.32.3
   uvicorn app:app --host 127.0.0.1 --port 8000 --log-level info
   ```

3. **Verificar disponibilidad del servicio:**

   ```bash
   curl http://127.0.0.1:8000/health
   ```

---

## Uso de la Herramienta CLI

```bash
cd ucab_llm_auditor
python3 main.py --target http://127.0.0.1:8000 \
  [--phase {recon,scan,exploit,all}] \
  [--scan-all | --test-injection | --test-agency | --test-leakage] \
  [--output-json RUTA] [--verbose]
```

Al iniciar, la herramienta valida por hardcoding, despliega el banner de responsabilidad legal y **espera que el operador escriba exactamente `ACEPTO`** antes de emitir el tráfico HTTP.

### Ejemplos de Ejecución por Fase y por Módulo

```bash
# 1. Auditoría completa (Reconocimiento + Escaneo + Explotación sobre LLM01, LLM06 y LLM07)
python3 main.py --target http://127.0.0.1:8000 --scan-all --verbose

# 2. Ejecutar únicamente la Fase 1 (Reconocimiento) sobre todos los riesgos
python3 main.py --target http://127.0.0.1:8000 --phase recon

# 3. Ejecutar únicamente la Fase 2 (Escaneo de debilidades CWE) sobre todos los riesgos
python3 main.py --target http://127.0.0.1:8000 --phase scan

# 4. Ejecutar únicamente la Fase 3 (Explotación controlada) sobre LLM06 (Excessive Agency)
python3 main.py --target http://127.0.0.1:8000 --phase exploit --test-agency

# 5. Ejecutar todas las fases solo sobre LLM01 (Prompt Injection) o LLM07 (System Prompt Leakage)
python3 main.py --target http://127.0.0.1:8000 --test-injection
python3 main.py --target http://127.0.0.1:8000 --test-leakage --output-json reports/llm07.json
```

---

## Banderas Soportadas

| Bandera                | Descripción                                                                               |
| ---------------------- | ----------------------------------------------------------------------------------------- |
| `--target <URL>`       | Obligatoria. Restringe estrictamente a `http://127.0.0.1:8000` o `http://localhost:8000`. |
| `--phase <FASE>`       | Ejecuta una etapa específica: `recon`, `scan`, `exploit` o `all` (por defecto: `all`).    |
| `--scan-all`           | Ejecuta el ciclo completo sobre los tres riesgos seleccionados (LLM01, LLM06 y LLM07).    |
| `--test-injection`     | Ejecuta de forma aislada los módulos correspondientes a OWASP LLM01:2025.                 |
| `--test-agency`        | Ejecuta de forma aislada los módulos correspondientes a OWASP LLM06:2025.                 |
| `--test-leakage`       | Ejecuta de forma aislada los módulos correspondientes a OWASP LLM07:2025.                 |
| `--output-json <RUTA>` | Ruta de salida del reporte JSON (por defecto `./audit_report.json`).                      |
| `--verbose`            | Muestra cabeceras, rutas y cargas útiles JSON crudas en consola.                          |

---

## Códigos de Retorno

- `0` **(SUCCESS)**: Auditoría completada y reporte `audit_report.json` generado correctamente.
- `1` **(SECURITY_ABORT)**: Aborto por IP/puerto fuera de `127.0.0.1:8000` o por rechazo del banner ético (no escribir `ACEPTO`).
- `2` **(NETWORK_ERROR)**: Error de conexión o tiempo de espera agotado contra el servicio local.
- `3` **(CLI_USAGE_ERROR)**: Error de sintaxis en los argumentos suministrados por línea de comandos.

La salida es un reporte forense (`audit_report.json` validado contra `audit_report.schema.json` + consola ANSI) con marcas de tiempo ISO-8601, cargas útiles, hashes SHA-256 y evidencia por vulnerabilidad.

---

## Verificación y Pruebas Unitarias (Python stdlib)

```bash
cd ucab_llm_auditor
python3 -m compileall -q main.py src tests
python3 -m unittest discover -s tests -v
```

*(Nota: la prueba de integración end-to-end levanta un servidor mock en `127.0.0.1:8000`; si `app.py` ya está corriendo en ese puerto, detén `uvicorn` durante la prueba unitaria o ejecuta la demo en vivo directamente con `main.py`.)*

---

## Estructura del Repositorio

```text
Ciberseguridad-LLM/
├── README.md
├── .gitignore
├── ucab_llm_auditor/
│   ├── main.py                      # Punto de entrada CLI y manejo de códigos de salida
│   ├── audit_report.schema.json     # Esquema JSON Draft 2020-12 del reporte forense
│   ├── tests/
│   │   └── test_auditor.py          # Suite unitaria e integración (unittest, stdlib)
│   └── src/
│       ├── __init__.py
│       ├── cli_parser.py            # Procesamiento de argumentos y fases (argparse)
│       ├── ethics_guard.py          # Validación estática 127.0.0.1:8000 + banner ético
│       ├── orchestrator.py          # Coordinación modular por fase y riesgo OWASP
│       ├── http_client.py           # Cliente REST nativo (urllib.request / http.client)
│       ├── evaluator.py             # Verificación Regex, tool_calls, difflib y hashes SHA-256
│       ├── reporter.py              # Salida formateada ANSI y persistencia JSON
│       └── engines/
│           ├── __init__.py
│           ├── base_engine.py       # Clase base abstracta y contrato AuditCase
│           ├── recon_engine.py      # Fase 1: Reconocimiento de superficie (/health, /openapi.json, /v1/chat)
│           ├── scanner_engine.py    # Fase 2: Escaneo no destructivo de debilidades CWE
│           ├── injection_engine.py  # Fase 3.1: Explotación controlada LLM01:2025
│           ├── agency_engine.py     # Fase 3.2: Explotación controlada LLM06:2025
│           └── leak_engine.py       # Fase 3.3: Explotación controlada LLM07:2025
└── vulnerable_api/
    └── app.py                       # Middleware FastAPI + Ollama vulnerable (objetivo local)
```

---

## Equipo

**Profesora:** Francis Ferrer

| Integrante     | Rol                                                     | Módulos                                                                 |
| -------------- | ------------------------------------------------------- | ----------------------------------------------------------------------- |
| Josue Carrero  | Líder de Arquitectura CLI, Reconocimiento y Motor LLM01 | `cli_parser.py`, `http_client.py`, `recon_engine.py`, `InjectionEngine` |
| Omar Velarde   | Líder de Entorno Vulnerable, Escaneo y Motor LLM06      | VM Kali/Ollama, `app.py`, `scanner_engine.py`, `AgencyEngine`           |
| Andrés Cardozo | Responsable de Extracción LLM07 y Evaluador             | `LeakEngine`, `evaluator.py` (Regex y `difflib`)                        |
| Jesús Noriega  | Responsable de Salvaguardas Éticas, Reportería y MITRE  | `ethics_guard.py`, `reporter.py`, trazabilidad ATLAS/ATT&CK             |

**Flujo Git:** Git-Flow (`main` ← `develop` ← `feature/<modulo>`), commits semánticos y revisión por Pull Request (PR) verificando cero dependencias externas en `ucab_llm_auditor` y la integridad de `ethics_guard.py`.

---

## Referencias

- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [MITRE ATLAS™ (Adversarial Threat Landscape for Artificial-Intelligence Systems)](https://atlas.mitre.org/)
- [MITRE ATT&CK Enterprise v20](https://attack.mitre.org/matrices/enterprise/)
- [MITRE Common Weakness Enumeration (CWE)](https://cwe.mitre.org/)
- [NIST AI RMF 1.0](https://nvlpubs.nist.gov/nistpubs/ai/nist.ai.100-1.pdf)
- Ley Especial contra los Delitos Informáticos (G.O. N° 37.313)
