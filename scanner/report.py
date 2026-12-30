from pathlib import Path

SEVERITY = {
    "API1_BOLA": "HIGH",
    "API2_BROKEN_AUTH": "HIGH",
    "API9_ZOMBIE": "MEDIUM",
    "API9_SHADOW": "MEDIUM",
}

REMEDIATION = {
    "API1_BOLA": "Check object ownership in the backend (e.g., confirm order.owner == current_user) before returning data.",
    "API2_BROKEN_AUTH": "Require valid authentication on protected routes and reject missing or invalid tokens with 401/403.",
    "API9_ZOMBIE": "Decommission legacy API versions or enforce strict deprecation and auth controls.",
    "API9_SHADOW": "Remove unapproved debug routes from public exposure or register them in your API inventory.",
}


def write_markdown_report(target: str, findings: list[dict], out_path: Path) -> None:
    lines = [
        "# ShadowGate Scan Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Total Findings:** {len(findings)}",
        "",
        "| Severity | Finding | Path | Details |",
        "| :--- | :--- | :--- | :--- |",
    ]

    for f in findings:
        sev = SEVERITY.get(f["type"], "LOW")
        if f["type"] == "API1_BOLA":
            detail = f"{f['actor']} accessed {f['exposed_owner']}'s record"
        else:
            detail = f"HTTP {f.get('status')}"
        lines.append(f"| {sev} | `{f['type']}` | `{f['path']}` | {detail} |")

    lines.extend(["", "## Recommended Fixes", ""])
    seen: list[str] = []
    for f in findings:
        if f["type"] not in seen:
            seen.append(f["type"])
            lines.append(f"- **{f['type']}:** {REMEDIATION.get(f['type'], 'Review access controls.')}")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
