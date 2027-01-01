import json
import os
import secrets
import sqlite3
import threading
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel

try:
    from detector import classify_scenario as _external_classify_scenario
except ImportError:
    _external_classify_scenario = None

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("DB_PATH", str(BASE_DIR / "api_shield.db")))
POLICY_PATH = Path(os.getenv("POLICY_PATH", str(BASE_DIR / "runtime_policy.json")))
DASHBOARD_PATH = BASE_DIR / "dashboard.html"

ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("ADMIN_PASS", "")
IMPORT_PASS = os.getenv("IMPORT_PASS", "")
EXPORT_PASS = os.getenv("EXPORT_PASS", IMPORT_PASS)

app = FastAPI(title="API Shield AI", version="1.2.1")

_policy_lock = threading.RLock()
_db_lock = threading.Lock()


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db() -> None:
    with _db_lock:
        conn = get_db_connection()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    path TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS imported_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.commit()
        finally:
            conn.close()


DEFAULT_POLICY: dict[str, Any] = {
    "rate_limit_max_req": 60,
    "block_duration_sec": 60,
    "ml_anomaly_threshold": 0.75,
    "enable_attack_lab": True,
}


def load_policy() -> dict[str, Any]:
    with _policy_lock:
        if not POLICY_PATH.exists():
            save_policy(DEFAULT_POLICY)
            return dict(DEFAULT_POLICY)
        try:
            data = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
            merged = dict(DEFAULT_POLICY)
            if isinstance(data, dict):
                merged.update(data)
            return merged
        except Exception:
            return dict(DEFAULT_POLICY)


def save_policy(policy: dict[str, Any]) -> None:
    with _policy_lock:
        tmp_path = POLICY_PATH.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
        os.replace(tmp_path, POLICY_PATH)


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    load_policy()


def verify_attack_lab_creds(username: str | None, password: str | None) -> None:
    if not ADMIN_PASS:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Attack Lab authentication is not configured on the server",
        )
    user_ok = username is not None and secrets.compare_digest(username, ADMIN_USER)
    pass_ok = password is not None and secrets.compare_digest(password, ADMIN_PASS)
    if not (user_ok and pass_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Attack Lab username or password",
        )


def verify_import_pass(password: str | None) -> None:
    if not IMPORT_PASS:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Import authentication is not configured on the server",
        )
    if not password or not secrets.compare_digest(password, IMPORT_PASS):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid import password",
        )


def verify_export_pass(password: str | None) -> None:
    if not EXPORT_PASS:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Export authentication is not configured on the server",
        )
    if not password or not secrets.compare_digest(password, EXPORT_PASS):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid export password",
        )


def require_attack_lab_auth(
    x_admin_user: str | None = Header(default=None),
    x_admin_pass: str | None = Header(default=None),
) -> bool:
    verify_attack_lab_creds(x_admin_user, x_admin_pass)
    return True


def require_import_auth(
    x_import_pass: str | None = Header(default=None),
) -> bool:
    verify_import_pass(x_import_pass)
    return True


def require_export_auth(
    x_export_pass: str | None = Header(default=None),
) -> bool:
    verify_export_pass(x_export_pass)
    return True


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


class AttackLabAuthRequest(BaseModel):
    username: str
    password: str


class PasswordOnlyAuthRequest(BaseModel):
    password: str


class AttackLabRunRequest(BaseModel):
    scenario: str = "RATE_ABUSE"
    target_path: str = "/api/v1/test"
    intensity: int = 10


class ImportRequest(BaseModel):
    source: str = "manual_upload"
    records: list[dict[str, Any]] = []


class PolicyPatchRequest(BaseModel):
    rate_limit_max_req: int | None = None
    block_duration_sec: int | None = None
    ml_anomaly_threshold: float | None = None
    enable_attack_lab: bool | None = None


def record_alert(alert_type: str, severity: str, path: str, detail: str) -> None:
    with _db_lock:
        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO alerts (alert_type, severity, path, detail) VALUES (?, ?, ?, ?)",
                (alert_type, severity, path, detail),
            )
            conn.commit()
        finally:
            conn.close()


def run_detection(scenario: str, target_path: str, intensity: int, ml_threshold: float) -> dict[str, Any]:
    if _external_classify_scenario is not None:
        res = _external_classify_scenario(
            scenario=scenario,
            target_path=target_path,
            intensity=intensity,
            ml_threshold=ml_threshold,
        )
        return {
            "alert_type": res.alert_type,
            "severity": res.severity,
            "action": res.action,
            "risk_score": res.risk_score,
            "detail": res.detail,
        }

    normalized = (scenario or "RATE_ABUSE").upper().strip()
    safe_intensity = max(1, int(intensity))
    severity = "HIGH" if normalized in {"BOLA_ACCESS", "BRUTE_FORCE", "SQLI"} else "MEDIUM"
    action = "BLOCK_AND_ALERT" if severity == "HIGH" else "THROTTLE_AND_LOG"
    risk_score = round(min(0.99, 0.55 + (safe_intensity / 100.0) * 0.4), 2)
    detail = f"Simulated {normalized} on {target_path} (intensity={safe_intensity}, score={risk_score})"
    return {
        "alert_type": normalized,
        "severity": severity,
        "action": action,
        "risk_score": risk_score,
        "detail": detail,
    }


@app.get("/", include_in_schema=False)
def root_redirect() -> RedirectResponse:
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_307_TEMPORARY_REDIRECT)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "api-shield-ai"}


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard() -> HTMLResponse:
    if not DASHBOARD_PATH.exists():
        return HTMLResponse("<h1>dashboard.html not found</h1>", status_code=404)
    return HTMLResponse(DASHBOARD_PATH.read_text(encoding="utf-8"))


@app.get("/api/settings")
def get_settings() -> dict[str, Any]:
    return load_policy()


@app.patch("/api/settings")
def patch_settings(
    payload: PolicyPatchRequest,
    _: bool = Depends(require_attack_lab_auth),
) -> dict[str, Any]:
    policy = load_policy()
    updates = payload.model_dump(exclude_none=True)
    policy.update(updates)
    save_policy(policy)
    return {"updated": True, "policy": policy}


@app.get("/alerts")
def list_alerts(limit: int = 50) -> list[dict[str, Any]]:
    safe_limit = max(1, min(limit, 500))
    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT id, alert_type, severity, path, detail, created_at FROM alerts ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.post("/api/auth/attack-lab/verify")
def verify_attack_lab_endpoint(body: AttackLabAuthRequest) -> dict[str, Any]:
    verify_attack_lab_creds(body.username, body.password)
    return {"authenticated": True, "scope": "attack_lab"}


@app.post("/api/auth/import/verify")
def verify_import_endpoint(body: PasswordOnlyAuthRequest) -> dict[str, Any]:
    verify_import_pass(body.password)
    return {"authenticated": True, "scope": "import"}


@app.post("/api/auth/export/verify")
def verify_export_endpoint(body: PasswordOnlyAuthRequest) -> dict[str, Any]:
    verify_export_pass(body.password)
    return {"authenticated": True, "scope": "export"}


@app.post("/api/attack-lab/run")
def run_attack_lab(
    body: AttackLabRunRequest,
    _: bool = Depends(require_attack_lab_auth),
) -> dict[str, Any]:
    policy = load_policy()
    if not policy.get("enable_attack_lab", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Attack Lab is disabled by runtime policy",
        )

    detection = run_detection(
        scenario=body.scenario,
        target_path=body.target_path,
        intensity=body.intensity,
        ml_threshold=float(policy.get("ml_anomaly_threshold", 0.75)),
    )
    record_alert(
        detection["alert_type"],
        detection["severity"],
        body.target_path,
        detection["detail"],
    )

    return {
        "status": "completed",
        "scenario": detection["alert_type"],
        "severity": detection["severity"],
        "action": detection["action"],
        "risk_score": detection["risk_score"],
        "target_path": body.target_path,
        "intensity": body.intensity,
        "alert_recorded": True,
    }


@app.post("/api/import")
def import_records(
    body: ImportRequest,
    _: bool = Depends(require_import_auth),
) -> dict[str, Any]:
    with _db_lock:
        conn = get_db_connection()
        try:
            for rec in body.records:
                conn.execute(
                    "INSERT INTO imported_records (source, payload_json) VALUES (?, ?)",
                    (body.source, json.dumps(rec)),
                )
            conn.commit()
        finally:
            conn.close()

    return {
        "status": "imported",
        "source": body.source,
        "count": len(body.records),
    }


@app.get("/api/export")
def export_alerts_csv(_: bool = Depends(require_export_auth)) -> PlainTextResponse:
    conn = get_db_connection()
    try:
        rows = conn.execute(
            "SELECT id, alert_type, severity, path, detail, created_at FROM alerts ORDER BY id DESC"
        ).fetchall()
    finally:
        conn.close()

    lines = ["id,alert_type,severity,path,detail,created_at"]
    for r in rows:
        safe_detail = str(r["detail"]).replace('"', '""')
        lines.append(
            f'{r["id"]},{r["alert_type"]},{r["severity"]},{r["path"]},"{safe_detail}",{r["created_at"]}'
        )
    csv_body = "\n".join(lines) + "\n"
    return PlainTextResponse(
        content=csv_body,
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="api_shield_alerts.csv"'},
    )