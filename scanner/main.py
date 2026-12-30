import argparse
import asyncio
import json
from pathlib import Path
import httpx
from scanner.bola_check import check_bola
from scanner.inventory import check_inventory, compile_routes
from scanner.report import write_markdown_report

DEFAULT_TARGET = "http://127.0.0.1:8000"
DOCUMENTED_PATHS = ["/api/v2/orders/{order_id}"]
PROBE_PATHS = [
    "/api/v2/orders/101",
    "/api/v1/orders/101",
    "/api/internal/debug-users",
]


async def run_scan(target: str) -> dict:
    routes = compile_routes(DOCUMENTED_PATHS)
    findings: list[dict] = []

    async with httpx.AsyncClient(base_url=target, timeout=5.0) as client:
        findings.extend(await check_inventory(client, routes, PROBE_PATHS))
        findings.extend(
            await check_bola(
                client,
                path="/api/v2/orders/101",
                attacker_token="token-bob",
                attacker_user="bob",
            )
        )

    return {"target": target, "findings": findings}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the ShadowGate API security scanner.")
    parser.add_argument("--target", default=DEFAULT_TARGET, help="Base URL of the target API.")
    parser.add_argument("--out-dir", default="reports", help="Directory for JSON and Markdown reports.")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    report = asyncio.run(run_scan(args.target))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    write_markdown_report(args.target, report["findings"], out_dir / "latest.md")
    print(json.dumps(report, indent=2))
