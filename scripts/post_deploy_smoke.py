from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
import uuid
from http.client import HTTPException


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _req(
    method: str, url: str, key: str = "", body: dict | None = None, idem: str = ""
) -> tuple[int, object]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Accept": "application/json", "User-Agent": "PostLineOs-DeploySmoke/1.0"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if body is not None:
        headers["Content-Type"] = "application/json"
    if idem:
        headers["Idempotency-Key"] = idem
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        response = opener.open(req, timeout=20)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        try:
            return response.status, json.loads(response.read())
        except ValueError:
            return response.status, None


def _smoke(origin: str, mode: str, send_enabled: bool, report: dict[str, object]) -> None:
    try:
        status, health = _req("GET", origin + "/v1/ready")
    except (OSError, ValueError, HTTPException):
        report["error"] = "Could not read the readiness response"
        return
    report["health_status"] = status
    report["health"] = health if health in ({"status": "ok"}, {"status": "unavailable"}) else None
    if status != 200 or health != {"status": "ok"}:
        report["error"] = "PostLineOs is not ready"
        return

    api_key = _env("POSTLINE_API_KEY")
    if api_key:
        try:
            status, setup = _req("GET", origin + "/v1/setup/status", key=api_key)
        except (OSError, ValueError, HTTPException):
            report["error"] = "Could not read the authenticated setup response"
            return
        report["setup_http_status"] = status
        if status != 200 or not isinstance(setup, dict):
            report["error"] = "Authenticated setup check failed"
            return
        score = setup.get("readiness_score")
        label = setup.get("readiness_label")
        report["setup"] = {
            "readiness_score": score if type(score) is int and 0 <= score <= 100 else None,
            "readiness_label": label if label in ("live-ready", "sandbox-ready", "starting") else None,
            "live_sending": setup.get("live_sending") is True,
            "live_pilot_ready": setup.get("live_pilot_ready") is True,
        }
    else:
        report["setup"] = "skipped (POSTLINE_API_KEY not provided)"

    results: list[dict[str, object]] = []
    report["send_results"] = results
    if not send_enabled:
        return
    if mode not in {"sandbox", "live"}:
        report["error"] = "POST_DEPLOY_SEND_MODE must be sandbox or live"
        return
    sender = _env("POST_DEPLOY_SENDER")
    recipients = [r.strip() for r in _env("POST_DEPLOY_RECIPIENTS").replace(";", ",").split(",") if r.strip()]
    if not api_key or not sender or not recipients:
        report["error"] = "POST_DEPLOY_SEND requires POSTLINE_API_KEY, POST_DEPLOY_SENDER, POST_DEPLOY_RECIPIENTS"
        return
    try:
        max_n = int(_env("POST_DEPLOY_MAX_RECIPIENTS", "5") or "5")
    except ValueError:
        report["error"] = "POST_DEPLOY_MAX_RECIPIENTS must be an integer"
        return
    recipients = recipients[:max(1, max_n)]
    report["recipients_count"] = len(recipients)
    subject = _env("POST_DEPLOY_SUBJECT", "PostLineOs post-deploy test")
    text = _env("POST_DEPLOY_TEXT", "This is a PostLineOs post-deploy test message.")
    prefix = _env("POST_DEPLOY_IDEMPOTENCY_PREFIX", "post-deploy")
    expected = "sandboxed" if mode == "sandbox" else "queued"
    for i, recipient in enumerate(recipients, start=1):
        try:
            code, payload = _req(
                "POST",
                origin + "/v1/messages",
                key=api_key,
                idem=f"{prefix}-{uuid.uuid4()}",
                body={"sender": sender, "recipient": recipient, "subject": subject, "text": text, "mode": mode},
            )
        except (OSError, ValueError, HTTPException):
            report["error"] = "Could not read the test send response"
            return
        result: dict[str, object] = {"recipient_index": i, "http_status": code}
        results.append(result)
        if code != 202 or not isinstance(payload, dict) or payload.get("status") != expected:
            report["error"] = "Test send was not accepted; check send mode and operator configuration"
            return
        result["status"] = expected


def main() -> int:
    origin = _env("POSTLINE_ORIGIN", _env("SAAS_PUBLIC_ORIGIN", "http://127.0.0.1:8000")).rstrip("/")
    mode = _env("POST_DEPLOY_SEND_MODE", "sandbox").lower() or "sandbox"
    send_enabled = _env("POST_DEPLOY_SEND", "false").lower() in {"1", "true", "yes"}
    report: dict[str, object] = {
        "send_enabled": send_enabled,
        "mode": mode if mode in {"sandbox", "live"} else "invalid",
    }
    _smoke(origin, mode, send_enabled, report)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return int("error" in report)


if __name__ == "__main__":
    raise SystemExit(main())
