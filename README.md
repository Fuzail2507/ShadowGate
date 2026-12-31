# ShadowGate
### Async Python API Security Scanner for OWASP API Security Top 10 (API1, API2 & API9)

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org/)
[![FastAPI](https://img.shields.io/badge/Mock%20Lab-FastAPI%20%7C%20Uvicorn-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![HTTPX](https://img.shields.io/badge/Client-HTTPX%20Async-2D3748)](https://www.python-httpx.org/)
[![OpenAPI](https://img.shields.io/badge/Spec-OpenAPI%203.0%20YAML%2FJSON-6BA539?logo=openapiinitiative&logoColor=white)](https://www.openapis.org/)
[![OWASP](https://img.shields.io/badge/Focus-OWASP%20API%20Top%2010-red)](https://owasp.org/API-Security/)
[![Report](https://img.shields.io/badge/Output-JSON%20%26%20Markdown-blue)](docs/sample-report.md)

> **"YOU CAN'T SECURE WHAT YOU DON'T KNOW IS EXPOSED."**
>
> **ShadowGate** is a modular, asynchronous API security scanner designed to detect undocumented shadow endpoints, legacy zombie routes, missing authentication controls, and Broken Object Level Authorization (BOLA) vulnerabilities against OpenAPI specifications.

---

## Table of Contents
1. [Executive Summary & Purpose](#1-executive-summary--purpose)
2. [System Architecture](#2-system-architecture)
3. [Detection Modules (OWASP API Top 10)](#3-detection-modules-owasp-api-top-10)
   - [A. Improper Inventory Management (API9)](#a-improper-inventory-management-api9)
   - [B. Broken Authentication (API2)](#b-broken-authentication-api2)
   - [C. Broken Object Level Authorization (API1: BOLA)](#c-broken-object-level-authorization-api1-bola)
4. [OpenAPI Specification Loading](#4-openapi-specification-loading)
5. [Reporting & Remediation Output](#5-reporting--remediation-output)
6. [Responsible Testing & Scope Disclosures](#6-responsible-testing--scope-disclosures)
7. [Project Structure](#7-project-structure)
8. [Getting Started & Installation](#8-getting-started--installation)
9. [CLI Reference & Usage Examples](#9-cli-reference--usage-examples)
10. [Local Vulnerable Lab Endpoints](#10-local-vulnerable-lab-endpoints)
11. [Future Roadmap](#11-future-roadmap)
12. [References & Resources](#12-references--resources)

---

## 1. Executive Summary & Purpose

Modern backend architectures frequently evolve faster than their documentation. Deprecated API versions remain online, internal debug endpoints are accidentally exposed, and missing ownership or authentication checks allow unauthorized users to read sensitive records.

**ShadowGate** automates baseline offensive-security verification by comparing live HTTP responses against a documented OpenAPI contract (`YAML` or `JSON`) and replaying requests under different authentication contexts—paired with a local **FastAPI** mock lab so the entire workflow can be safely demonstrated and reproduced end to end.

---

## 2. System Architecture

```mermaid
graph TD
    subgraph Input ["Configuration & Inputs"]
        CLI["CLI Arguments (--target, --spec, --out-dir)"]
        Spec["OpenAPI Spec (YAML / JSON)"]
    end

    subgraph Engine ["ShadowGate Async Scanner Engine (scanner/)"]
        Main["main.py (Orchestrator & Spec Loader)"]
        Inv["inventory.py (API9 Shadow & Zombie Checks)"]
        Auth["auth_check.py (API2 Unauthenticated Access)"]
        Bola["bola_check.py (API1 Cross-User Replay)"]
        Rep["report.py (Severity Mapping & Remediation)"]
    end

    subgraph Target ["Target API Environment"]
        Mock["lab/mock_api.py (FastAPI + Uvicorn)"]
    end

    subgraph Output ["Generated Artifacts"]
        JSON["reports/latest.json"]
        MD["reports/latest.md"]
        Sample["docs/sample-report.md"]
    end

    CLI --> Main
    Spec --> Main
    Main --> Inv
    Main --> Auth
    Main --> Bola
    Inv <-->|Async HTTPX| Mock
    Auth <-->|Async HTTPX| Mock
    Bola <-->|Async HTTPX| Mock
    Inv --> Rep
    Auth --> Rep
    Bola --> Rep
    Rep --> JSON
    Rep --> MD
    MD -.->|Snapshot| Sample
```

---

## 3. Detection Modules (OWASP API Top 10)

### A. Improper Inventory Management (`API9`)
* **Module:** `scanner/inventory.py`
* Compiles documented OpenAPI route templates (e.g., `/api/v2/orders/{order_id}`) into regex patterns and probes candidate paths against the live target.
* **Classification:**
  * **`API9_ZOMBIE` (MEDIUM):** Legacy API versions (such as `/api/v1/...`) that are absent from the current spec but still respond with `HTTP 200`.
  * **`API9_SHADOW` (MEDIUM):** Undocumented internal or debug routes (such as `/api/internal/debug-users`) that are exposed and responding with `HTTP 200`.

### B. Broken Authentication (`API2`)
* **Module:** `scanner/auth_check.py`
* Sends unauthenticated `GET` requests (no `Authorization` header or token) to endpoints designated as protected.
* **Classification:**
  * **`API2_BROKEN_AUTH` (HIGH):** Flagged whenever a protected endpoint returns `HTTP 200` instead of rejecting the request with `401 Unauthorized` or `403 Forbidden`.

### C. Broken Object Level Authorization (`API1: BOLA`)
* **Module:** `scanner/bola_check.py`
* Tests horizontal privilege escalation by requesting another user's resource (e.g., Alice's order `/api/v2/orders/101`) using an attacker's session token (`token-bob` / `bob`).
* **Classification:**
  * **`API1_BOLA` (HIGH):** Flagged when the response exposes a record whose `owner` field does not match the authenticated actor.

---

## 4. OpenAPI Specification Loading

ShadowGate supports dynamic inventory ingestion via the `--spec` flag using **PyYAML** (`yaml.safe_load`) for `.yaml`/`.yml` files and Python's standard `json` module for `.json` files. If `--spec` is omitted, the scanner falls back to a default baseline route list.

Example specification (`lab/openapi.yaml`):
```yaml
openapi: 3.0.3
info:
  title: ShadowGate Mock API
  version: 2.0.0
paths:
  /api/v2/orders/{order_id}:
    get:
      summary: Get an order by ID
      responses:
        "200":
          description: OK
```

---

## 5. Reporting & Remediation Output

Every scan produces two local artifacts in `--out-dir` (gitignored by default so local runs stay clean):
1. **`latest.json`** — Machine-readable structured findings for CI/CD integration or further processing.
2. **`latest.md`** — Human-readable Markdown report with severity tags, affected paths, evidence details, and deduplicated remediation guidance.

A committed reference snapshot is available in [`docs/sample-report.md`](docs/sample-report.md):

| Severity | Finding | Path | Details |
| :--- | :--- | :--- | :--- |
| HIGH | `API1_BOLA` | `/api/v2/orders/101` | `bob` accessed `alice`'s record |
| HIGH | `API2_BROKEN_AUTH` | `/api/internal/debug-users` | `HTTP 200` |
| MEDIUM | `API9_ZOMBIE` | `/api/v1/orders/101` | `HTTP 200` |
| MEDIUM | `API9_SHADOW` | `/api/internal/debug-users` | `HTTP 200` |

---

## 6. Responsible Testing & Scope Disclosures

> [!WARNING]
> **Authorized Use Only:** ShadowGate is built strictly for educational learning, defensive auditing, and portfolio demonstration. Only run this scanner against local lab environments, intentionally vulnerable practice apps, or APIs for which you have explicit written permission.

* **No Exploit Payloads:** Checks rely on non-destructive `GET` requests and controlled test tokens.
* **Prototype Scope:** Current checks focus on read-only REST endpoints; production environments require rate-limiting awareness, multi-method coverage (`POST`/`PUT`/`DELETE`), and full session lifecycle handling.

---

## 7. Project Structure

```text
ShadowGate/
├── docs/
│   └── sample-report.md     # Committed snapshot of a 4-finding scan report
├── lab/
│   ├── mock_api.py          # Intentionally vulnerable FastAPI target
│   └── openapi.yaml         # OpenAPI 3.0.3 contract for API9 baseline comparison
├── scanner/
│   ├── __init__.py
│   ├── auth_check.py        # API2 missing-authentication check
│   ├── bola_check.py        # API1 cross-user BOLA replay check
│   ├── inventory.py         # API9 route regex compilation & shadow/zombie checks
│   ├── report.py            # Severity mapping & Markdown report generator
│   └── main.py              # CLI entrypoint, OpenAPI loader & async runner
├── reports/                 # Generated locally (gitignored)
├── .gitignore
├── requirements.txt
└── README.md
```

---

## 8. Getting Started & Installation

### Prerequisites
* **Python:** 3.10 or higher
* **Git:** For cloning the repository

### Setup (Windows PowerShell)
```powershell
# Clone the repository
git clone https://github.com/Fuzail2507/ShadowGate.git
cd ShadowGate

# Create and activate virtual environment   
python -m venv .venv
.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

*(Dependencies include `httpx`, `fastapi`, `uvicorn`, and `pyyaml`.)*

---

## 9. CLI Reference & Usage Examples

### 1. Start the Local Mock Lab (Terminal 1)
```powershell
uvicorn lab.mock_api:app --port 8000
```

### 2. Run ShadowGate (Terminal 2)
```powershell
python -m scanner.main --target http://127.0.0.1:8000 --spec lab\openapi.yaml --out-dir reports
```

### CLI Options
| Flag | Default | Description |
| :--- | :--- | :--- |
| `--target` | `http://127.0.0.1:8000` | Base URL of the target API |
| `--spec` | `None` | Path to an OpenAPI YAML or JSON specification |
| `--out-dir` | `reports` | Directory where `latest.json` and `latest.md` are written |

---

## 10. Local Vulnerable Lab Endpoints

| Endpoint | Status in `openapi.yaml` | Intentional Vulnerability |
| :--- | :--- | :--- |
| `/api/v2/orders/{order_id}` | Documented | `API1_BOLA` — Does not verify `order.owner == current_user` |
| `/api/v1/orders/{order_id}` | Undocumented | `API9_ZOMBIE` — Deprecated v1 route still active |
| `/api/internal/debug-users` | Undocumented | `API9_SHADOW` & `API2_BROKEN_AUTH` — Exposed without auth |

---

## 11. Future Roadmap
* **Dynamic Probe Configuration:** Load `PROBE_PATHS` and `PROTECTED_PATHS` directly from a YAML config or OpenAPI security schemes instead of constants in `scanner/main.py`.
* **HTTP Method Expansion:** Extend checks beyond `GET` to cover `POST`, `PUT`, `PATCH`, and `DELETE`.
* **Automated Test Suite:** Add `pytest` unit tests for route regex matching, OpenAPI loading, and report generation.
* **CI/CD Exit Codes:** Return a non-zero exit code when `HIGH` severity findings are detected.

---

## 12. References & Resources
1. **OWASP API Security Top 10 (2023):** [https://owasp.org/API-Security/](https://owasp.org/API-Security/)
2. **OpenAPI Specification 3.0:** [https://swagger.io/specification/](https://swagger.io/specification/)
3. **FastAPI Documentation:** [https://fastapi.tiangolo.com/](https://fastapi.tiangolo.com/)
4. **HTTPX Async Client:** [https://www.python-httpx.org/](https://www.python-httpx.org/)