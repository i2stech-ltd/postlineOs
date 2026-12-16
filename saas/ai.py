"""Bounded AI assistance for the POSTLINE OS control plane.

Every generator is deterministic unless an operator explicitly configures an
OpenAI-compatible HTTP provider. Remote output is treated as untrusted text:
safety checks, stream isolation, and variable contracts are always recomputed
locally, and nothing here sends mail.
"""

from __future__ import annotations

import html
import ipaddress
import json
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

from .config import Settings, normalize_domain

Task = Literal["draft", "preflight", "dns", "analytics", "inbox"]

_LINK_RE = re.compile(r"""(?:src|href)=["']([^"']+)["']""", re.IGNORECASE)
_TEXT_URL_RE = re.compile(r"""https?://[^\s<>"']+""", re.IGNORECASE)
_IMAGE_RE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
_VARIABLE_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_BOT_RE = re.compile(
    r"bot|spider|crawler|scan|preview|googleimage|facebookexternalhit|slurp|curl|python-requests",
    re.IGNORECASE,
)
_MAX_REMOTE_BYTES = 1_000_000


class AIError(Exception):
    """Operator-facing AI configuration or provider failure."""


@dataclass(frozen=True, slots=True)
class AIResult:
    provider: str
    model: str
    fallback: bool
    data: dict[str, Any]


def _clip(value: object, limit: int) -> str:
    text = "" if value is None else str(value).strip()
    return text[:limit]


def _safe_line(value: object, limit: int, fallback: str) -> str:
    text = _clip(value, limit)
    return " ".join(text.split()) or fallback


def _finding(severity: str, code: str, message: str) -> dict[str, str]:
    return {"severity": severity, "code": code, "message": message[:300]}


def _subjects(goal: str, audience: str) -> list[str]:
    goal = goal.rstrip(".")
    options = [
        goal[:78],
        f"{goal}: {audience[:40]}" if audience else f"{goal} update",
        f"About {goal.lower()[:68]}",
    ]
    deduplicated: list[str] = []
    for option in options:
        option = option.strip()
        if option and option not in deduplicated:
            deduplicated.append(option[:78])
    return deduplicated[:3]


def _preflight_local(payload: dict[str, Any]) -> dict[str, Any]:
    subject = _clip(payload.get("subject"), 200)
    body_html = _clip(payload.get("html"), 20000)
    body_text = _clip(payload.get("text"), 20000)
    stream = payload.get("stream") or payload.get("purpose") or "transactional"
    if stream not in {"transactional", "marketing"}:
        stream = "transactional"
    raw_variables = payload.get("variables")
    variables = raw_variables if isinstance(raw_variables, list) else []
    findings: list[dict[str, str]] = []

    urls = list(_LINK_RE.findall(body_html)) + _TEXT_URL_RE.findall(body_text)
    for url in urls:
        if url.startswith("http://") and "{{" not in url:
            findings.append(
                _finding("error", "insecure_link", "Links must use HTTPS before publishing.")
            )
            break

    for image in _IMAGE_RE.findall(body_html):
        if "alt=" not in image.lower():
            findings.append(
                _finding("warning", "image_alt", "Every image needs descriptive alt text.")
            )
            break
        size = re.search(r"""data-size=["'](\d+)["']""", image, re.IGNORECASE)
        if size and int(size[1]) > 1_048_576:
            findings.append(
                _finding("warning", "image_weight", "Keep images at or below 1 MB.")
            )

    compact = body_html.replace(" ", "").replace("\n", "").lower()
    if "display:flex" in compact:
        findings.append(
            _finding("warning", "outlook_css", "display:flex is unreliable in Outlook.")
        )
    if not body_text.strip():
        findings.append(
            _finding("warning", "plain_text", "Add a plain-text alternative.")
        )
    if len(subject.encode("utf-8")) > 78:
        findings.append(
            _finding("warning", "subject_length", "Keep the subject under 79 bytes.")
        )

    combined = f"{body_html}\n{body_text}"
    if stream == "marketing" and "{{unsubscribe_url}}" not in combined:
        findings.append(
            _finding(
                "error",
                "missing_unsubscribe",
                "Marketing email requires an unsubscribe placeholder.",
            )
        )
    if stream == "transactional" and any(
        token in combined.lower()
        for token in ("{{unsubscribe_url}}", "open_track", "click_track")
    ):
        findings.append(
            _finding(
                "error",
                "transactional_tracking",
                "Transactional email must not include unsubscribe or tracking tokens.",
            )
        )

    declared: set[str] = set()
    for variable in variables:
        if not isinstance(variable, dict):
            continue
        name = variable.get("name")
        if isinstance(name, str) and name:
            declared.add(name)
        if variable.get("required") and not _clip(variable.get("fallback"), 200):
            findings.append(
                _finding(
                    "error",
                    "missing_fallback",
                    f"Required variable {name or '?'} needs a fallback value.",
                )
            )
    undeclared = sorted(set(_VARIABLE_RE.findall(combined)) - declared)
    if undeclared:
        findings.append(
            _finding(
                "warning",
                "undeclared_variable",
                f"Undeclared variable: {', '.join(undeclared[:5])}.",
            )
        )

    errors = sum(item["severity"] == "error" for item in findings)
    warnings = sum(item["severity"] == "warning" for item in findings)
    score = max(0, 100 - errors * 25 - warnings * 8)
    return {
        "findings": findings,
        "score": score,
        "ready": errors == 0,
        "severity_counts": {"error": errors, "warning": warnings},
    }


def _draft_local(payload: dict[str, Any]) -> dict[str, Any]:
    purpose = payload.get("purpose")
    if purpose not in {"transactional", "marketing"}:
        raise AIError("Choose transactional or marketing")
    goal = _safe_line(payload.get("goal"), 120, "your account")
    audience = _clip(payload.get("audience"), 120)
    details = _clip(payload.get("details"), 4000)
    brand = _clip(payload.get("brand"), 500)
    tone = _clip(payload.get("tone"), 30) or "concise"

    variables: list[dict[str, Any]] = [
        {"name": "first_name", "fallback": "there", "required": False},
        {"name": "sender_name", "fallback": "the Postline team", "required": False},
    ]
    if purpose == "marketing":
        variables.append({"name": "unsubscribe_url", "fallback": "", "required": True})

    subjects = _subjects(goal, audience)
    preview = _safe_line(payload.get("preview_text"), 120, f"Details about {goal}.")
    greeting = "Hello {{first_name}}," if tone != "formal" else "Dear {{first_name}},"
    body_lines = [details] if details else [f"This is a short note about {goal}."]
    signature = "Best,\n{{sender_name}}"
    if tone == "formal":
        signature = "Kind regards,\n{{sender_name}}"
    text = "\n\n".join([greeting, *body_lines, signature])
    if purpose == "marketing":
        text += "\n\nTo opt out, use {{unsubscribe_url}}."

    escaped_goal = html.escape(goal)
    escaped_details = html.escape(details or f"This is a short note about {escaped_goal}.")
    escaped_brand = html.escape(brand) if brand else "Postline"
    html_body = (
        '<div style="font-family:Arial,sans-serif;font-size:15px;line-height:1.55;color:#1c2b32">'
        f"<p>{greeting.replace('{{', '{{').replace('}}', '}}')}</p>"
        f"<p>{escaped_details}</p>"
        "<p style=\"color:#505d60\">"
        f"Sent by {escaped_brand}.</p>"
    )
    if purpose == "marketing":
        html_body += '<p style="font-size:12px"><a href="{{unsubscribe_url}}">Unsubscribe</a></p>'
    html_body += "</div>"

    draft = {
        "subjects": subjects,
        "preview_text": preview[:120],
        "text": text[:16384],
        "html": html_body[:20000],
        "variables": variables,
        "stream": purpose,
        "approval_required": True,
    }
    draft["checks"] = _preflight_local(
        {
            "subject": subjects[0],
            "html": html_body,
            "text": text,
            "stream": purpose,
            "variables": variables,
        }
    )
    return draft


def _dns_local(payload: dict[str, Any]) -> dict[str, Any]:
    domain = normalize_domain(_clip(payload.get("domain"), 253))
    records = payload.get("records")
    records = records if isinstance(records, list) else []
    checks: list[dict[str, str]] = []
    clean: list[dict[str, str]] = []
    for record in records[:40]:
        if not isinstance(record, dict):
            continue
        record_type = _clip(record.get("type"), 10).upper()
        name = _clip(record.get("name"), 253).lower().rstrip(".")
        value = _clip(record.get("value"), 1000)
        if not record_type or not name or not value:
            continue
        clean.append({"type": record_type, "name": name, "value": value})
        if record.get("proxied") and record_type == "CNAME":
            checks.append(
                _finding("warning", "proxied_cname", f"{name} is proxied; mail records must not be proxied.")
            )
        if value.startswith('"') or value.endswith('"'):
            checks.append(
                _finding("warning", "quoted_value", f"{name} has extra quotes around its value.")
            )

    dmarc = [item for item in clean if item["name"].startswith("_dmarc.")]
    if any(item["type"] == "CNAME" for item in dmarc) and any(
        item["type"] == "TXT" for item in dmarc
    ):
        checks.append(
            _finding(
                "error",
                "dmarc_conflict",
                "A DMARC CNAME and TXT record cannot coexist; receivers may ignore DMARC.",
            )
        )
    spf = [
        item
        for item in clean
        if item["type"] == "TXT" and "v=spf1" in item["value"].lower()
    ]
    if len(spf) > 1:
        checks.append(
            _finding("error", "duplicate_spf", "Multiple SPF records invalidate SPF. Merge them into one TXT record.")
        )
    if any(item["type"] == "CNAME" and item["name"] == domain for item in clean):
        checks.append(
            _finding("error", "root_cname", "A CNAME at the domain root conflicts with MX, TXT, and SPF records.")
        )

    if not checks:
        checks.append(
            _finding("info", "no_conflict", "No common DNS conflict was found in the supplied records.")
        )
    actions = [
        "Publish one SPF TXT record that includes every authorized sender.",
        "Use either a DMARC TXT record or a CNAME delegation, never both.",
        "Re-run verification after DNS propagation, then enable alerts for future drift.",
    ]
    summary = (
        f"Reviewed {len(clean)} supplied record{'s' if len(clean) != 1 else ''} for {domain}. "
        "Diagnostics are advisory; authoritative DNS remains the source of truth."
    )
    return {"domain": domain, "summary": summary, "checks": checks, "actions": actions}


def _analytics_local(payload: dict[str, Any]) -> dict[str, Any]:
    question = _safe_line(payload.get("question"), 400, "").lower()
    if not question:
        raise AIError("Enter a question")
    if "human click" in question:
        metric = "human_clicks"
    elif "human open" in question:
        metric = "human_opens"
    elif "machine" in question or "scanner" in question or "bot" in question:
        metric = "machine_events"
    elif "suppress" in question:
        metric = "suppressed"
    elif "domain" in question and "verified" in question:
        metric = "verified_domains"
    elif "non-sandbox" in question or "live" in question:
        metric = "non_sandbox"
    else:
        metric = "messages"

    if "24" in question or "today" in question:
        range_days = 1
    elif "week" in question or "7" in question:
        range_days = 7
    elif "90" in question:
        range_days = 90
    elif "30" in question or "month" in question:
        range_days = 30
    elif "day" in question:
        range_days = 1
    else:
        range_days = 30

    group_by = None
    if "status" in question:
        group_by = "status"
    elif "recipient" in question or "to " in question:
        group_by = "recipient"
    elif "sender" in question or "from " in question:
        group_by = "sender"

    stream = None
    if "marketing" in question:
        stream = "marketing"
    elif "transactional" in question:
        stream = "transactional"

    return {
        "query": {
            "metric": metric,
            "range_days": range_days,
            "group_by": group_by,
            "stream": stream,
        },
        "interpretation": (
            f"Counting {metric.replace('_', ' ')} over {range_days} day"
            f"{'s' if range_days != 1 else ''}"
            + (f", grouped by {group_by}" if group_by else "")
            + (f", for {stream} streams" if stream else "")
            + "."
        ),
        "answer_required": True,
    }


def _inbox_local(payload: dict[str, Any]) -> dict[str, Any]:
    thread = _clip(payload.get("thread_text"), 8000)
    intent = _safe_line(payload.get("intent"), 200, "acknowledge the thread")
    tone = _clip(payload.get("tone"), 30) or "concise"
    lines = [line.strip() for line in thread.splitlines() if line.strip()]
    context = _clip(lines[-1] if lines else intent, 160)
    greeting = "Hello {{first_name}}," if tone != "formal" else "Dear {{first_name}},"
    body = (
        f"Thanks for the note about {context}. I have reviewed the details and will "
        "follow up with the next step shortly."
    )
    signature = "Best,\n{{sender_name}}"
    draft = "\n\n".join([greeting, body, signature])
    return {
        "draft": draft[:4000],
        "variables": [
            {"name": "first_name", "fallback": "there", "required": False},
            {"name": "sender_name", "fallback": "the team", "required": False},
        ],
        "checks": [
            _finding(
                "info",
                "human_review",
                "Review every fact before sending. This draft is never sent automatically.",
            )
        ],
        "approval_required": True,
    }


_LOCAL_TASKS = {
    "draft": _draft_local,
    "preflight": _preflight_local,
    "dns": _dns_local,
    "analytics": _analytics_local,
    "inbox": _inbox_local,
}


def _remote_endpoint(settings: Settings) -> str:
    if settings.ai_provider != "http":
        raise AIError("AI provider is not configured")
    if not settings.ai_api_key or not settings.ai_model:
        raise AIError("AI API key and model are required for the HTTP provider")
    parts = urlsplit(settings.ai_base_url)
    host = parts.hostname
    if (
        parts.scheme != "https"
        or not host
        or parts.username
        or parts.password
        or parts.port not in (None, 443)
        or parts.path not in ("", "/", "/v1")
        or parts.query
        or parts.fragment
    ):
        raise AIError("AI base URL must be an HTTPS origin or /v1 path without credentials")
    local_origin = urlsplit(settings.public_origin).hostname in {
        "localhost",
        "127.0.0.1",
        "::1",
    }
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_loopback or not local_origin:
            raise AIError("AI provider host must be a DNS name for non-local deployments")
        addresses = {address}
    else:
        try:
            resolved = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise AIError("AI provider host could not be resolved") from exc
        try:
            addresses = {ipaddress.ip_address(info[4][0]) for info in resolved}
        except ValueError as exc:
            raise AIError("AI provider host resolved to an invalid address") from exc
        if not addresses:
            raise AIError("AI provider host could not be resolved")
        if local_origin:
            if not all(item.is_loopback for item in addresses):
                raise AIError("Local deployments require a loopback AI provider host")
        elif any(
            item.is_global is False
            for item in addresses
        ):
            raise AIError("AI provider host must resolve to public addresses")
    return settings.ai_base_url.rstrip("/") + "/chat/completions"


def _remote_generate(settings: Settings, task: Task, payload: dict[str, Any]) -> dict[str, Any]:
    endpoint = _remote_endpoint(settings)
    body = json.dumps(
        {
            "model": settings.ai_model,
            "temperature": 0.2,
            "max_tokens": 1400,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are POSTLINE OS bounded email workspace assistant. "
                        "Return only a JSON object. Never claim an email was sent, "
                        "never invent facts, and never provide filter-evasion advice."
                    ),
                },
                {
                    "role": "user",
                    "content": json.dumps({"task": task, "payload": payload}, separators=(",", ":")),
                },
            ],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    request = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": f"Bearer {settings.ai_api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "POSTLINE-OS-AI/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read(_MAX_REMOTE_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise AIError("AI provider could not be reached") from exc
    if len(raw) > _MAX_REMOTE_BYTES:
        raise AIError("AI provider response was too large")
    try:
        parsed = json.loads(raw)
        content = parsed["choices"][0]["message"]["content"]
        result = json.loads(content) if isinstance(content, str) else content
    except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
        raise AIError("AI provider returned invalid JSON") from exc
    if not isinstance(result, dict):
        raise AIError("AI provider returned an unexpected shape")
    return result


def _normalize_remote(
    task: Task, remote: dict[str, Any], local: dict[str, Any], payload: dict[str, Any]
) -> dict[str, Any]:
    """Allow creative text overrides but recompute every safety decision locally."""
    if task == "draft":
        subjects = remote.get("subjects")
        if isinstance(subjects, list):
            local["subjects"] = [
                _safe_line(item, 78, subject)
                for item, subject in zip(subjects[:3], local["subjects"])
            ] or local["subjects"]
        for key in ("preview_text", "text"):
            value = remote.get(key)
            if isinstance(value, str) and value.strip():
                local[key] = _clip(value, 4000 if key == "text" else 120)
        local["checks"] = _preflight_local({**payload, **local, "stream": local["stream"]})
    elif task == "analytics":
        interpretation = remote.get("interpretation")
        if isinstance(interpretation, str) and interpretation.strip():
            local["interpretation"] = _clip(interpretation, 300)
    elif task == "inbox":
        draft = remote.get("draft")
        if isinstance(draft, str) and draft.strip():
            local["draft"] = _clip(draft, 4000)
    return local


class AIEngine:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    @property
    def status(self) -> dict[str, object]:
        remote = self.settings.ai_provider == "http"
        return {
            "provider": "http" if remote else "local",
            "model": self.settings.ai_model if remote else "postline-rules-v1",
            "capabilities": ["draft", "preflight", "dns", "analytics", "inbox"],
            "remote_configured": bool(remote and self.settings.ai_api_key),
        }

    def generate(self, task: Task, payload: dict[str, Any]) -> AIResult:
        if task not in _LOCAL_TASKS:
            raise AIError("Unsupported AI task")
        local = _LOCAL_TASKS[task](payload)
        if task in {"preflight", "dns"} or self.settings.ai_provider != "http":
            return AIResult(
                provider="local",
                model="postline-rules-v1",
                fallback=False,
                data=local,
            )
        try:
            remote = _remote_generate(self.settings, task, payload)
            merged = _normalize_remote(task, remote, local, payload)
            return AIResult(
                provider="http",
                model=self.settings.ai_model,
                fallback=False,
                data=merged,
            )
        except AIError:
            return AIResult(
                provider="local-fallback",
                model="postline-rules-v1",
                fallback=True,
                data=local,
            )


def classify_actor(user_agent: str) -> Literal["human", "machine"]:
    return "machine" if _BOT_RE.search(user_agent or "") else "human"
