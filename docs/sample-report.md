# ShadowGate Scan Report

- **Target:** `http://127.0.0.1:8000`
- **Total Findings:** 4

| Severity | Finding | Path | Details |
| :--- | :--- | :--- | :--- |
| MEDIUM | `API9_ZOMBIE` | `/api/v1/orders/101` | HTTP 200 |
| MEDIUM | `API9_SHADOW` | `/api/internal/debug-users` | HTTP 200 |
| HIGH | `API2_BROKEN_AUTH` | `/api/internal/debug-users` | HTTP 200 |
| HIGH | `API1_BOLA` | `/api/v2/orders/101` | bob accessed alice's record |

## Recommended Fixes

- **API9_ZOMBIE:** Decommission legacy API versions or enforce strict deprecation and auth controls.
- **API9_SHADOW:** Remove unapproved debug routes from public exposure or register them in your API inventory.
- **API2_BROKEN_AUTH:** Require valid authentication on protected routes and reject missing or invalid tokens with 401/403.
- **API1_BOLA:** Check object ownership in the backend (e.g., confirm order.owner == current_user) before returning data.
