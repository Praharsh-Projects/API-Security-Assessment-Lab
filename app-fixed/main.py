import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

app = FastAPI(title="API Security Lab - Fixed", version="1.0.0")

JWT_SECRET = os.getenv("JWT_SECRET", "change-me-secure-secret")
JWT_ALG = "HS256"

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
RATE_BUCKETS: dict[str, list[datetime]] = {}


class LoginRequest(BaseModel):
    username: str
    password: str


class TransactionRequest(BaseModel):
    account_id: int
    amount: float
    metadata_filter: str | None = None


def _sanitize_user(user: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
    }


def _issue_token(user: dict[str, Any]) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]),
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=30)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def _parse_token(token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid or expired token") from exc

    user_id = int(payload.get("sub", 0))
    user = next((item for item in USERS if item["id"] == user_id), None)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def get_current_user(authorization: str = Header(default="")) -> dict[str, Any]:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")
    token = authorization.split(" ", 1)[1]
    return _parse_token(token)


def require_admin(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return user


def enforce_rate_limit(request: Request, user: dict[str, Any]) -> None:
    window_seconds = 60
    limit = 5
    key = f"{user['id']}:{request.url.path}"
    now = datetime.now(timezone.utc)
    RATE_BUCKETS.setdefault(key, [])
    RATE_BUCKETS[key] = [ts for ts in RATE_BUCKETS[key] if (now - ts).total_seconds() < window_seconds]
    if len(RATE_BUCKETS[key]) >= limit:
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    RATE_BUCKETS[key].append(now)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "fixed"}


@app.post("/auth/login")
def login(payload: LoginRequest) -> dict[str, str]:
    user = next((item for item in USERS if item["username"] == payload.username and item["password"] == payload.password), None)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"access_token": _issue_token(user), "token_type": "bearer"}


@app.get("/users")
def list_users(user: dict[str, Any] = Depends(get_current_user)) -> list[dict[str, Any]]:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admin can list users")
    return [_sanitize_user(item) for item in USERS]


@app.get("/users/{user_id}")
def get_user(user_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user["id"] != user_id and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Access denied")

    target = next((item for item in USERS if item["id"] == user_id), None)
    if not target:
        raise HTTPException(status_code=404, detail="User not found")
    return _sanitize_user(target)


@app.get("/accounts/{account_id}")
def get_account(account_id: int, user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    account = next((item for item in ACCOUNTS if item["id"] == account_id), None)
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")

    if account["owner_id"] != user["id"] and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Access denied")

    return account


@app.post("/transactions")
def create_transaction(
    payload: TransactionRequest,
    request: Request,
    user: dict[str, Any] = Depends(get_current_user),
) -> dict[str, Any]:
    enforce_rate_limit(request, user)

    if payload.amount <= 0 or payload.amount > 100000:
        raise HTTPException(status_code=400, detail="Invalid amount")

    if payload.metadata_filter and not re.fullmatch(r"[a-zA-Z0-9_ ,.-]{0,100}", payload.metadata_filter):
        raise HTTPException(status_code=400, detail="Invalid metadata_filter")

    account = next((item for item in ACCOUNTS if item["id"] == payload.account_id), None)
    if not account:
        raise HTTPException(status_code=404, detail="Account not found")

    if account["owner_id"] != user["id"] and user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Access denied")

    tx = {
        "id": len(TRANSACTIONS) + 1,
        "actor": user["username"],
        "account_id": payload.account_id,
        "amount": payload.amount,
    }
    TRANSACTIONS.append(tx)
    return tx


@app.get("/admin")
def admin_panel(_: dict[str, Any] = Depends(require_admin)) -> dict[str, Any]:
    return {
        "message": "Admin analytics",
        "user_count": len(USERS),
        "transactions": len(TRANSACTIONS),
    }


@app.get("/reporting")
def reporting(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin privileges required")

    return {
        "accounts": ACCOUNTS,
        "transactions": TRANSACTIONS,
        "users": [_sanitize_user(item) for item in USERS],
    }
