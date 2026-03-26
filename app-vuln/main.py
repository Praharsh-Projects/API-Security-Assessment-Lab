import base64
import json
import time
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="API Security Lab - Vulnerable", version="1.0.0")

USERS = [
    {"id": 1, "username": "alice", "password": "alice123", "role": "user", "password_hash": "hash-alice", "ssn": "111-22-3333"},
    {"id": 2, "username": "bob", "password": "bob123", "role": "user", "password_hash": "hash-bob", "ssn": "222-33-4444"},
    {"id": 3, "username": "admin", "password": "admin123", "role": "admin", "password_hash": "hash-admin", "ssn": "999-88-7777"},
]

ACCOUNTS = [
    {"id": 1, "owner_id": 1, "balance": 1500.0, "account_number": "ACCT-0001"},
    {"id": 2, "owner_id": 2, "balance": 7400.0, "account_number": "ACCT-0002"},
]

TRANSACTIONS: list[dict[str, Any]] = []


class LoginRequest(BaseModel):
    username: str
    password: str


class TransactionRequest(BaseModel):
    account_id: int
    amount: float
    metadata_filter: str | None = None


def _encode_weak_token(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("utf-8")


def _decode_weak_token(token: str) -> dict[str, Any]:
    decoded = base64.urlsafe_b64decode(token.encode("utf-8")).decode("utf-8")
    return json.loads(decoded)


def get_current_user(authorization: str = Header(default="")) -> dict[str, Any]:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")

    token = authorization.split(" ", 1)[1]
    try:
        payload = _decode_weak_token(token)
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid token") from exc

    user = next((item for item in USERS if item["id"] == payload.get("user_id")), None)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "vulnerable"}


@app.post("/auth/login")
def login(payload: LoginRequest) -> dict[str, str]:
    user = next((item for item in USERS if item["username"] == payload.username and item["password"] == payload.password), None)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = _encode_weak_token({
        "user_id": user["id"],
        "role": user["role"],
        "issued_at": int(time.time()),
        # no signature, no expiry
    })
    return {"access_token": token, "token_type": "bearer"}


@app.get("/users")
def list_users(_: dict[str, Any] = Depends(get_current_user)) -> list[dict[str, Any]]:
    # Vulnerability: sensitive data exposure (password_hash, ssn)
    return USERS


@app.get("/users/{user_id}")
def get_user(user_id: int, _: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    user = next((item for item in USERS if item["id"] == user_id), None)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


@app.get("/accounts/{account_id}")
def get_account(account_id: int, _: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    # Vulnerability: IDOR (no ownership verification)
    account = next((item for item in ACCOUNTS if item["id"] == account_id), None)
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")
    return account


@app.post("/transactions")
def create_transaction(payload: TransactionRequest, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    # Vulnerability: weak input validation (negative amount allowed)
    # Vulnerability: unsafe expression execution simulation
    if payload.metadata_filter:
        eval(payload.metadata_filter, {}, {"amount": payload.amount, "account_id": payload.account_id})

    tx = {
        "id": len(TRANSACTIONS) + 1,
        "actor": user["username"],
        "account_id": payload.account_id,
        "amount": payload.amount,
    }
    TRANSACTIONS.append(tx)
    return tx


@app.get("/admin")
def admin_panel(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    # Vulnerability: broken access control (any authenticated user can access)
    return {
        "message": "Sensitive admin data exposed",
        "requested_by": user["username"],
        "user_count": len(USERS),
        "transactions": len(TRANSACTIONS),
    }


@app.get("/reporting")
def reporting(_: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    return {
        "accounts": ACCOUNTS,
        "transactions": TRANSACTIONS,
        "raw_user_data": USERS,
    }
