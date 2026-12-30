import httpx


async def check_bola(
    client: httpx.AsyncClient,
    path: str,
    attacker_token: str,
    attacker_user: str,
) -> list[dict]:
    resp = await client.get(path, headers={"Authorization": f"Bearer {attacker_token}"})
    if resp.status_code != 200:
        return []

    data = resp.json()
    owner = data.get("owner")
    if owner and owner != attacker_user:
        return [
            {
                "type": "API1_BOLA",
                "path": path,
                "actor": attacker_user,
                "exposed_owner": owner,
            }
        ]
    return []
