from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

CF_API = "https://api.cloudflare.com/client/v4"
_MAX_TENANT_RESPONSE_BYTES = 256 * 1024


class CFError(RuntimeError):
    pass


_SECRET = re.compile(r"[A-Za-z0-9_-]{1,256}")
_ACCOUNT_EMAIL = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"
)


@dataclass(frozen=True, repr=False)
class CloudflareAuth:
    token: str = ""
    global_key: str = ""
    email: str = ""

    def __post_init__(self) -> None:
        if all(
            isinstance(value, str)
            for value in (self.token, self.global_key, self.email)
        ):
            if _SECRET.fullmatch(self.token) and not (self.global_key or self.email):
                return
            if (
                not self.token
                and _SECRET.fullmatch(self.global_key)
                and len(self.email) <= 254
                and _ACCOUNT_EMAIL.fullmatch(self.email)
            ):
                return
        raise ValueError(
            "Use only a Cloudflare API token or a Global API Key with its account email"
        )

    def headers(self) -> dict[str, str]:
        if self.token:
            return {"Authorization": f"Bearer {self.token}"}
        return {"X-Auth-Key": self.global_key, "X-Auth-Email": self.email}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _tenant_response(request: urllib.request.Request) -> dict:
    try:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect()
        )
        with opener.open(request, timeout=4) as response:
            body = response.read(_MAX_TENANT_RESPONSE_BYTES + 1)
        if len(body) <= _MAX_TENANT_RESPONSE_BYTES:
            result = json.loads(body)
            if isinstance(result, dict) and result.get("success") is True:
                return result
    except urllib.error.HTTPError as error:
        error.close()
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        pass
    raise CFError("Cloudflare API request failed")


def cf_request(
    method: str,
    endpoint: str,
    token: str | CloudflareAuth,
    payload=None,
    *,
    tenant_safe=False,
):
    url = CF_API + endpoint
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "turnkey-mailer/1.0",
    }
    if isinstance(token, CloudflareAuth):
        if not tenant_safe:
            raise CFError("Operator credentials require the restricted API transport")
        headers.update(token.headers())
    else:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    if tenant_safe:
        return _tenant_response(req)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        raise CFError(
            f"Cloudflare API {method} {endpoint} failed: {e.code} {body}"
        ) from e
