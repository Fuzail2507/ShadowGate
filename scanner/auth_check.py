import httpx


async def check_missing_auth(
    client: httpx.AsyncClient,
    protected_paths: list[str],
) -> list[dict]:
    findings: list[dict] = []
    for path in protected_paths:
        resp = await client.get(path)
        if resp.status_code == 200:
            findings.append(
                {
                    "type": "API2_BROKEN_AUTH",
                    "path": path,
                    "status": resp.status_code,
                }
            )
    return findings
