import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient


def load_app(module_path: Path):
    spec = importlib.util.spec_from_file_location("vuln_main", module_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[attr-defined]
    return module.app


def auth_token(client: TestClient, username: str, password: str) -> str:
    response = client.post("/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200
    return response.json()["access_token"]


def test_vulnerabilities_present() -> None:
    app = load_app(Path(__file__).resolve().parents[1] / "app-vuln" / "main.py")
    client = TestClient(app)

    alice = auth_token(client, "alice", "alice123")

    idor = client.get("/accounts/2", headers={"Authorization": f"Bearer {alice}"})
    assert idor.status_code == 200
    assert idor.json()["owner_id"] == 2

    admin_access = client.get("/admin", headers={"Authorization": f"Bearer {alice}"})
    assert admin_access.status_code == 200

    users = client.get("/users", headers={"Authorization": f"Bearer {alice}"})
    assert users.status_code == 200
    assert "password_hash" in users.json()[0]

    bad_tx = client.post(
        "/transactions",
        headers={"Authorization": f"Bearer {alice}"},
        json={"account_id": 1, "amount": -100, "metadata_filter": "amount < 0"},
    )
    assert bad_tx.status_code == 200
