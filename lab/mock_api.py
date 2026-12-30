from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="ShadowGate Mock Orders API", version="2.0.0")

ORDERS = {
    101: {"owner": "alice", "item": "Mechanical Keyboard"},
    102: {"owner": "bob", "item": "Encrypted USB Drive"},
}

TOKENS = {
    "token-alice": "alice",
    "token-bob": "bob",
}


def get_user(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")
    token = authorization.removeprefix("Bearer ").strip()
    user = TOKENS.get(token)
    if not user:
        raise HTTPException(status_code=403, detail="Invalid token")
    return user


@app.get("/api/v2/orders/{order_id}")
def get_order_v2(order_id: int, authorization: str | None = Header(default=None)):
    get_user(authorization)
    order = ORDERS.get(order_id)
    if not order:
        raise HTTPException(status_code=404, detail="Not found")
    return {"order_id": order_id, **order}


@app.get("/api/v1/orders/{order_id}")
def get_order_v1_zombie(order_id: int):
    return {"warning": "legacy v1", "orders": ORDERS}


@app.get("/api/internal/debug-users")
def shadow_debug_users():
    return {"users": list(TOKENS.values())}
