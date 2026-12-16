from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def _request(method: str, origin: str, path: str, key: str | None, body: dict | None = None) -> object:
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Accept": "application/json", "User-Agent": "POSTLINE-OS-CLI/1.0"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(origin.rstrip("/") + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            raw = response.read()
            if not raw:
                return {"status": response.status}
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise SystemExit(f"{exc.code} {detail}") from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="postline-os", description="POSTLINE OS headless CLI")
    parser.add_argument("--origin", default=os.environ.get("POSTLINE_ORIGIN", "http://127.0.0.1:8000"))
    parser.add_argument("--key", default=os.environ.get("POSTLINE_API_KEY"))
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("health")
    sub.add_parser("setup")
    sub.add_parser("stats")
    sub.add_parser("templates")
    sub.add_parser("workflows")

    runw = sub.add_parser("run-workflow")
    runw.add_argument("--id", required=True)

    proc = sub.add_parser("process-delivery")
    proc.add_argument("--limit", type=int, default=10)

    send = sub.add_parser("send")
    send.add_argument("--sender", required=True)
    send.add_argument("--recipient", required=True)
    send.add_argument("--subject", required=True)
    send.add_argument("--text", required=True)
    send.add_argument("--mode", default="sandbox", choices=["sandbox", "live"])
    send.add_argument("--idempotency-key", required=True)

    draft = sub.add_parser("ai-draft")
    draft.add_argument("--purpose", required=True, choices=["transactional", "marketing"])
    draft.add_argument("--goal", required=True)
    draft.add_argument("--audience", default="")
    draft.add_argument("--details", default="")
    draft.add_argument("--tone", default="concise")

    args = parser.parse_args(argv)
    if args.command == "health":
        result = _request("GET", args.origin, "/v1/health", None)
    elif args.command == "setup":
        result = _request("GET", args.origin, "/v1/setup/status", args.key)
    elif args.command == "stats":
        result = _request("GET", args.origin, "/v1/stats", args.key)
    elif args.command == "templates":
        result = _request("GET", args.origin, "/v1/templates", args.key)
    elif args.command == "workflows":
        result = _request("GET", args.origin, "/v1/workflows", args.key)
    elif args.command == "run-workflow":
        result = _request("POST", args.origin, f"/v1/workflows/{args.id}/run", args.key)
    elif args.command == "process-delivery":
        from saas.delivery import process_queued_messages
        rows = process_queued_messages(limit=args.limit)
        result = {"processed": len(rows), "results": rows}
    elif args.command == "send":
        req = urllib.request.Request(
            args.origin.rstrip("/") + "/v1/messages",
            data=json.dumps({
                "sender": args.sender,
                "recipient": args.recipient,
                "subject": args.subject,
                "text": args.text,
                "mode": args.mode,
            }).encode("utf-8"),
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {args.key}",
                "Idempotency-Key": args.idempotency_key,
                "User-Agent": "POSTLINE-OS-CLI/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as response:
                result = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            raise SystemExit(f"{exc.code} {exc.read().decode('utf-8', 'replace')}") from None
    else:
        result = _request("POST", args.origin, "/v1/ai/draft", args.key, {
            "purpose": args.purpose,
            "goal": args.goal,
            "audience": args.audience,
            "details": args.details,
            "tone": args.tone,
        })
    json.dump(result, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
