import re
from dataclasses import dataclass
import httpx


@dataclass(frozen=True)
class RouteSpec:
    method: str
    path: str
    pattern: re.Pattern[str]


def compile_routes(paths: list[str]) -> list[RouteSpec]:
    routes: list[RouteSpec] = []
    for path in paths:
        regex_str = "^" + re.sub(r"\{[^/]+\}", r"[^/]+", path) + "$"
        routes.append(RouteSpec(method="GET", path=path, pattern=re.compile(regex_str)))
    return routes


async def check_inventory(
    client: httpx.AsyncClient,
    documented_routes: list[RouteSpec],
    probe_paths: list[str],
) -> list[dict]:
    findings: list[dict] = []
    for path in probe_paths:
        resp = await client.get(path)
        if resp.status_code >= 404:
            continue
        matched = any(r.method == "GET" and r.pattern.match(path) for r in documented_routes)
        if "/v1/" in path:
            findings.append({"type": "API9_ZOMBIE", "path": path, "status": resp.status_code})
        elif not matched:
            findings.append({"type": "API9_SHADOW", "path": path, "status": resp.status_code})
    return findings
