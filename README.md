# ShadowGate

An async Python API security scanner focused on **OWASP API Security Top 10**:
- **API9 (Improper Inventory Management):** Flags undocumented shadow routes and legacy zombie endpoints.
- **API1 (Broken Object Level Authorization / BOLA):** Replays object IDs across user tokens to catch missing ownership checks.

## Project Structure

```text
ShadowGate/
├── lab/
│   └── mock_api.py          # Local FastAPI target with intentional API1 & API9 flaws
├── scanner/
│   ├── __init__.py
│   ├── inventory.py         # Route compilation & shadow/zombie checks
│   ├── bola_check.py        # Cross-session authorization check
│   ├── report.py            # Markdown report generator
│   └── main.py              # CLI runner + JSON/Markdown export
└── reports/                 # Generated locally (gitignored)
