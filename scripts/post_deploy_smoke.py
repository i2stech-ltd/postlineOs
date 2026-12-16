from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
import uuid


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _req(method: str, url: str, key: str = "", body: dict | None = None, idem: str = "") -> tuple[int, object]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Accept": "application/json", "User-Agent": "POSTLINE-OS-DeploySmoke/1.0"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if body is not None:
        headers["Content-Type"] = "application/json"
    if idem:
        headers["Idempotency-Key"] = idem
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw)
        except Exception:
            payload = {"detail": raw}
        return exc.code, payload


def main() -> int:
    origin = _env("POSTLINE_ORIGIN", _env("SAAS_PUBLIC_ORIGIN", "http://127.0.0.1:8000")).rstrip("/")
    api_key = _env("POSTLINE_API_KEY")
    mode = _env("POST_DEPLOY_SEND_MODE", "sandbox").lower() or "sandbox"
    sender = _env("POST_DEPLOY_SENDER")
    recipients = [r.strip() for r in _env("POST_DEPLOY_RECIPIENTS").replace(";", ",").split(",") if r.strip()]
    subject = _env("POST_DEPLOY_SUBJECT", "POSTLINE OS post-deploy test")
    text = _env("POST_DEPLOY_TEXT", "This is a POSTLINE OS post-deploy test message.")
    send_enabled = _env("POST_DEPLOY_SEND", "false").lower() in {"1", "true", "yes"}

    report: dict[str, object] = {"origin": origin, "send_enabled": send_enabled, "mode": mode}

    status, health = _req("GET", origin + "/v1/health")
    report["health_status"] = status
    report["health"] = health
    if status != 200 or not isinstance(health, dict) or health.get("status") != "ok":
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 1

    if api_key:
        s_status, setup = _req("GET", origin + "/v1/setup/status", key=api_key)
        report["setup_http_status"] = s_status
        if isinstance(setup, dict):
            report["setup"] = {
                "readiness_score": setup.get("readiness_score"),
                "readiness_label": setup.get("readiness_label"),
                "missing": setup.get("missing"),
                "live_sending": setup.get("live_sending"),
                "live_pilot_ready": setup.get("live_pilot_ready"),
            }
        else:
            report["setup"] = setup
        if s_status != 200:
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 1
    else:
        report["setup"] = "skipped (POSTLINE_API_KEY not provided)"

    results = []
    if send_enabled:
        if mode not in {"sandbox", "live"}:
            report["error"] = "POST_DEPLOY_SEND_MODE must be sandbox or live"
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 1
        if not api_key or not sender or not recipients:
            report["error"] = "POST_DEPLOY_SEND requires POSTLINE_API_KEY, POST_DEPLOY_SENDER, POST_DEPLOY_RECIPIENTS"
            print(json.dumps(report, indent=2, ensure_ascii=False))
            return 1
        # safety: keep small by default
        max_n = int(_env("POST_DEPLOY_MAX_RECIPIENTS", "5") or "5")
        recipients = recipients[:max(1, max_n)]
        report["recipients_count"] = len(recipients)
        for i, recipient in enumerate(recipients, start=1):
            idem = _env("POST_DEPLOY_IDEMPOTENCY_PREFIX", "post-deploy") + f"-{uuid.uuid4()}"
            code, payload = _req(
                "POST",
                origin + "/v1/messages",
                key=api_key,
                idem=idem,
                body={"sender": sender, "recipient": recipient, "subject": subject, "text": text, "mode": mode},
            )
            results.append({"recipient": recipient, "http_status": code, "result": payload})
            if code >= 400:
                report["send_results"] = results
                report["error"] = "One or more test sends failed (gates/config may block live sends by design)."
                print(json.dumps(report, indent=2, ensure_ascii=False))
                return 1
    report["send_results"] = results
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
