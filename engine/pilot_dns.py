from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, IPv6Network
from typing import cast
from urllib.parse import urlencode

import dns.exception
import dns.name
import dns.rdata
import dns.resolver
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from dns.rdtypes.ANY.MX import MX
from dns.rdtypes.ANY.PTR import PTR
from dns.rdtypes.ANY.TXT import TXT
from dns.rdtypes.IN.A import A
from dns.rdtypes.IN.AAAA import AAAA

from .cloudflare_client import CFError, CloudflareAuth, cf_request
from .direct_smtp import _LABEL, _hostname, _key_tags, _public_ip

__all__ = ["PilotDNSError", "ensure_ptr", "provision_dns", "verify_mx"]

_ZONE_ID = re.compile(r"[0-9a-fA-F]{32}")
_TOKEN = re.compile(r"[!-~]{1,512}")
_SERVER_ID = re.compile(r"[1-9][0-9]{0,18}")
_QUOTED_TXT = re.compile(r'(?:"(?:[^"\\\r\n]|\\[^\r\n])*"[ \t]*)+')
_SPF = re.compile(rb"^\s*v=spf1(?:\s|$)", re.IGNORECASE)
_DKIM = re.compile(rb"(?:^|;)\s*(?:v\s*=\s*DKIM1(?:\s|;|$)|p\s*=)", re.IGNORECASE)
_DMARC = re.compile(rb"^\s*v\s*=\s*DMARC1(?:\s|;|$)", re.IGNORECASE)
_DMARC_VALUE = "v=DMARC1; p=reject; adkim=s; aspf=s"
_MX_PRIORITY = 10
_DNS_TIMEOUT = 3.0
_HTTP_TIMEOUT = 4.0
_PAGE_SIZE = 50
_MAX_PAGES = 4
_MAX_RESPONSE_BYTES = 256 * 1024
_GLOBAL_UNICAST = IPv6Network("2000::/3")
_HETZNER_API = "https://api.hetzner.cloud/v1"


class PilotDNSError(RuntimeError):
    pass


def _cf(
    method: str,
    path: str,
    auth: CloudflareAuth,
    payload: dict[str, object] | None = None,
) -> dict[str, object]:
    try:
        result = cf_request(method, path, auth, payload, tenant_safe=True)
    except (CFError, ValueError):
        raise PilotDNSError(
            "Cloudflare request failed; check zone access and DNS permissions"
        ) from None
    if not isinstance(result, dict) or result.get("success") is not True:
        raise PilotDNSError("Cloudflare did not confirm a successful request")
    return result


def _txt_bytes(content: str) -> bytes:
    quoted = content.lstrip(" \t")
    if not quoted.startswith('"'):
        return content.encode("utf-8")
    if not _QUOTED_TXT.fullmatch(quoted):
        raise ValueError
    parsed = cast(TXT, dns.rdata.from_text("IN", "TXT", quoted))
    return b"".join(parsed.strings)


def _public_dkim_text(content: str) -> str:
    try:
        if not isinstance(content, str) or len(content) > 4096:
            raise ValueError
        value = _txt_bytes(content)
        der = _key_tags(value)
        key = serialization.load_der_public_key(der)
        if (
            not isinstance(key, RSAPublicKey)
            or key.key_size != 2048
            or der
            not in (
                key.public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                ),
                key.public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.PKCS1
                ),
            )
        ):
            raise ValueError
        return value.decode("ascii")
    except (ValueError, dns.exception.DNSException, UnsupportedAlgorithm):
        raise PilotDNSError(
            "DKIM TXT must contain a valid 2048-bit RSA public key"
        ) from None


@dataclass(frozen=True)
class _Record:
    kind: str
    name: str
    content: str
    txt_policy: re.Pattern[bytes] | None = None
    priority: int = _MX_PRIORITY

    def payload(self) -> dict[str, object]:
        content = self.content
        if self.kind == "TXT":
            content = " ".join(
                f'"{content[start : start + 255]}"'
                for start in range(0, len(content), 255)
            )
        record: dict[str, object] = {
            "type": self.kind,
            "name": self.name,
            "content": content,
            "ttl": 300,
        }
        if self.kind == "A":
            record["proxied"] = False
        if self.kind == "MX":
            record["priority"] = self.priority
        return record

    def matches(self, record: dict[str, object], content: str) -> bool:
        if record.get("type") != self.kind or record.get("proxied", False) is not False:
            return False
        if self.kind == "A":
            return (
                record.get("proxied") is False
                and record.get("private_routing", False) is False
                and content == self.content
            )
        if self.kind == "MX":
            return (
                record.get("priority") == self.priority
                and content.lower().removesuffix(".") == self.content
            )
        return _txt_bytes(content) == self.content.encode("ascii")


def _record_list(path: str, auth: CloudflareAuth, name: str) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    ids: set[str] = set()
    pagination: tuple[int, int] | None = None
    failure = PilotDNSError(f"Cloudflare returned an incomplete record list for {name}")
    for page in range(1, _MAX_PAGES + 1):
        query = urlencode({"name": name, "page": page, "per_page": _PAGE_SIZE})
        result = _cf("GET", f"{path}?{query}", auth)
        items, info = result.get("result"), result.get("result_info")
        if not isinstance(items, list) or not isinstance(info, dict):
            raise failure
        per_page, total = info.get("per_page"), info.get("total_count")
        if (
            type(per_page) is not int
            or not 1 <= per_page <= _PAGE_SIZE
            or type(total) is not int
            or not 0 <= total <= _MAX_PAGES * per_page
            or type(info.get("page")) is not int
            or info["page"] != page
            or type(info.get("count")) is not int
            or info["count"] != len(items)
            or len(items) != min(per_page, total - len(records))
            or (pagination is not None and pagination != (per_page, total))
        ):
            raise failure
        pages = (total + per_page - 1) // per_page
        if "total_pages" in info and (
            type(info["total_pages"]) is not int
            or info["total_pages"] not in (pages, max(1, pages))
        ):
            raise failure
        pagination = per_page, total
        for record in items:
            if not isinstance(record, dict):
                raise failure
            record_id, owner = record.get("id"), record.get("name")
            if (
                not isinstance(record_id, str)
                or not record_id
                or record_id in ids
                or not isinstance(owner, str)
                or owner.lower().removesuffix(".") != name
                or not isinstance(record.get("type"), str)
                or not isinstance(record.get("content"), str)
            ):
                raise failure
            ids.add(record_id)
            records.append(record)
        if len(records) == total:
            return records
    raise failure


def _missing(
    path: str, auth: CloudflareAuth, desired: tuple[_Record, ...]
) -> list[_Record]:
    missing: list[_Record] = []
    for name in dict.fromkeys(record.name for record in desired):
        expected = {record.kind: record for record in desired if record.name == name}
        found: set[str] = set()
        for existing in _record_list(path, auth, name):
            kind = cast(str, existing["type"])
            content = cast(str, existing["content"])
            wanted = expected.get(kind)
            try:
                if kind == "TXT":
                    value = _txt_bytes(content)
                    if wanted is None or (
                        wanted.txt_policy and not wanted.txt_policy.search(value)
                    ):
                        continue
                if (
                    wanted is not None
                    and kind not in found
                    and wanted.matches(existing, content)
                ):
                    found.add(kind)
                    continue
            except (ValueError, dns.exception.DNSException):
                raise PilotDNSError(
                    f"Cloudflare returned invalid TXT content for {name}"
                ) from None
            raise PilotDNSError(
                f"Conflicting DNS record at {name}; resolve it before retrying"
            )
        missing.extend(record for kind, record in expected.items() if kind not in found)
    return missing


def _create(path: str, auth: CloudflareAuth, wanted: _Record) -> None:
    record = _cf("POST", path, auth, wanted.payload()).get("result")
    try:
        if isinstance(record, dict):
            name, content, record_id = (
                record.get("name"),
                record.get("content"),
                record.get("id"),
            )
            if (
                isinstance(record_id, str)
                and record_id
                and isinstance(name, str)
                and name.lower().removesuffix(".") == wanted.name
                and isinstance(content, str)
                and wanted.matches(record, content)
            ):
                return
    except (ValueError, dns.exception.DNSException):
        pass
    raise PilotDNSError(
        f"Cloudflare did not confirm the requested {wanted.kind} record at {wanted.name}"
    )


def _route_inputs(
    sender_domain: str, inbound_mx: str, source_ip: str
) -> tuple[str, str, IPv4Address]:
    try:
        domain, mx = _hostname(sender_domain), _hostname(inbound_mx)
        source = _public_ip(source_ip)
    except (TypeError, ValueError):
        raise PilotDNSError(
            "Enter valid sender and inbound MX hostnames and a public source IPv4 address"
        ) from None
    if mx == domain or mx.endswith("." + domain):
        raise PilotDNSError(
            "The inbound MX must be outside the dedicated sending domain"
        )
    return domain, mx, source


def _resolver() -> dns.resolver.Resolver:
    try:
        return dns.resolver.Resolver()
    except (dns.exception.DNSException, OSError):
        raise PilotDNSError(
            "DNS resolver unavailable; check the resolver and retry"
        ) from None


def _lookup(
    resolver: dns.resolver.Resolver,
    owner: str,
    kind: str,
    *,
    allow_nxdomain: bool = False,
) -> tuple[dns.rdata.Rdata, ...]:
    name = dns.name.from_text(owner + ".")
    try:
        answer = resolver.resolve(
            name, kind, lifetime=_DNS_TIMEOUT, search=False, raise_on_no_answer=False
        )
    except dns.resolver.NXDOMAIN:
        if allow_nxdomain:
            return ()
        raise PilotDNSError(f"DNS name {owner} does not exist") from None
    except (dns.exception.DNSException, OSError):
        raise PilotDNSError(
            f"DNS {kind} lookup failed for {owner}; check the resolver and retry"
        ) from None
    if answer.canonical_name != name or (
        answer.rrset is not None and answer.rrset.name != name
    ):
        raise PilotDNSError(
            f"DNS {kind} for {owner} must be a direct record, not an alias"
        )
    return tuple(answer.rrset or ())


def _verify_mx_host(
    resolver: dns.resolver.Resolver, mx: str, source: IPv4Address
) -> None:
    ipv4 = _lookup(resolver, mx, "A")
    ipv6 = _lookup(resolver, mx, "AAAA")
    if not ipv4 and not ipv6:
        raise PilotDNSError("The inbound MX has no direct public A or AAAA record")
    try:
        for record in ipv4:
            if not isinstance(record, A):
                raise TypeError
            if _public_ip(record.address) == source:
                raise ValueError
        for record in ipv6:
            if not isinstance(record, AAAA):
                raise TypeError
            addr = IPv6Address(record.address)
            if (
                not addr.is_global
                or addr not in _GLOBAL_UNICAST
                or addr.sixtofour is not None
            ):
                raise ValueError
    except (TypeError, ValueError):
        raise PilotDNSError(
            "The inbound MX must resolve only to public addresses other than the sending IP"
        ) from None


def verify_mx(*, sender_domain: str, inbound_mx: str, source_ip: str) -> None:
    domain, mx, source = _route_inputs(sender_domain, inbound_mx, source_ip)
    resolver = _resolver()
    records = _lookup(resolver, domain, "MX")
    target = dns.name.from_text(mx + ".")
    if not records or any(
        not isinstance(record, MX) or record.exchange != target for record in records
    ):
        raise PilotDNSError(
            "The sending domain's public MX must point only to the selected inbound host"
        )
    _verify_mx_host(resolver, mx, source)


def provision_dns(
    *,
    zone_id: str,
    sender_domain: str,
    ehlo: str,
    source_ip: str,
    selector: str,
    dkim_txt: str,
    inbound_mx: str | None,
    cf_token: str = "",
    cf_global_key: str = "",
    cf_email: str = "",
) -> str:
    if inbound_mx is None:
        try:
            domain, source = _hostname(sender_domain), _public_ip(source_ip)
        except ValueError:
            raise PilotDNSError(
                "Enter a valid sender hostname and a public source IPv4 address"
            ) from None
        mx = ""
    else:
        domain, mx, source = _route_inputs(sender_domain, inbound_mx, source_ip)
    if not _ZONE_ID.fullmatch(zone_id):
        raise PilotDNSError("Enter a valid Cloudflare zone ID")
    try:
        auth = CloudflareAuth(cf_token, cf_global_key, cf_email)
    except ValueError as error:
        raise PilotDNSError(str(error)) from None
    if not _LABEL.fullmatch(selector):
        raise PilotDNSError("The DKIM selector must be one DNS label")
    dkim_owner = f"{selector.lower()}._domainkey.{domain}"
    try:
        mta = _hostname(ehlo)
        if mta != "mta." + domain or len(dkim_owner) > 253:
            raise ValueError
    except ValueError:
        raise PilotDNSError(
            "EHLO must be mta.<sender_domain> and the DKIM name must fit DNS limits"
        ) from None
    public_key = _public_dkim_text(dkim_txt)
    zone_id = zone_id.lower()
    zone_path = f"/zones/{zone_id}"
    zone = _cf("GET", zone_path, auth).get("result")
    if (
        not isinstance(zone, dict)
        or zone.get("id") != zone_id
        or zone.get("status") != "active"
    ):
        raise PilotDNSError(
            "Select the exact active Cloudflare zone for the sending subdomain"
        )
    try:
        zone_name = _hostname(zone.get("name"))
    except ValueError:
        raise PilotDNSError("Cloudflare returned an invalid zone hostname") from None
    if not domain.endswith("." + zone_name):
        raise PilotDNSError(
            "The sender must be a dedicated subdomain of the selected Cloudflare zone, not its apex"
        )

    path = zone_path + "/dns_records"
    priority = _MX_PRIORITY
    if inbound_mx is None:
        existing = [
            record
            for record in _record_list(path, auth, domain)
            if record["type"] == "MX"
        ]
        if len(existing) != 1:
            raise PilotDNSError(
                f"No single existing return MX at {domain}; set POSTLINE_RETURN_MX to an authorized inbound host"
            )
        content, preference = existing[0]["content"], existing[0].get("priority")
        if (
            not isinstance(content, str)
            or type(preference) is not int
            or not 0 <= preference <= 65535
        ):
            raise PilotDNSError(f"Invalid existing return MX at {domain}")
        _, mx, _ = _route_inputs(domain, content, str(source))
        priority = preference
    bounce_record = _Record("MX", domain, mx, priority=priority)
    records = (
        _Record("A", mta, str(source)),
        _Record("TXT", domain, f"v=spf1 ip4:{source} -all", _SPF),
        _Record("TXT", dkim_owner, public_key, _DKIM),
        _Record("TXT", f"_dmarc.{domain}", _DMARC_VALUE, _DMARC),
        bounce_record,
    )
    missing = _missing(path, auth, records)
    if inbound_mx is None and bounce_record in missing:
        raise PilotDNSError(f"The existing return MX at {domain} changed; retry setup")
    _verify_mx_host(_resolver(), mx, source)
    for wanted in records:
        if wanted in missing:
            _create(path, auth, wanted)
    return mx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def _hetzner(
    method: str, path: str, token: str, payload: dict[str, str] | None = None
) -> dict[str, object]:
    request = urllib.request.Request(
        _HETZNER_API + path,
        data=json.dumps(payload).encode("ascii") if payload is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method=method,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=_HTTP_TIMEOUT) as response:
            if response.status not in (200, 201):
                raise ValueError
            body = response.read(_MAX_RESPONSE_BYTES + 1)
        if len(body) <= _MAX_RESPONSE_BYTES:
            result = json.loads(body)
            if isinstance(result, dict) and "error" not in result:
                return result
    except urllib.error.HTTPError as error:
        error.close()
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        pass
    raise PilotDNSError(
        "Hetzner API request failed; check credentials and server access, or set PTR in the provider panel"
    )


def ensure_ptr(
    *, source_ip: str, ehlo: str, hetzner_server_id: str = "", hetzner_token: str = ""
) -> None:
    try:
        source, host = _public_ip(source_ip), _hostname(ehlo)
    except (TypeError, ValueError):
        raise PilotDNSError(
            "Enter a public source IPv4 address and a valid EHLO hostname"
        ) from None
    records = _lookup(_resolver(), source.reverse_pointer, "PTR", allow_nxdomain=True)
    if (
        len(records) == 1
        and isinstance(records[0], PTR)
        and records[0].target == dns.name.from_text(host + ".")
    ):
        return
    if not hetzner_server_id and not hetzner_token:
        raise PilotDNSError(
            f"Set reverse DNS for {source} to {host} in your VPS provider's panel, then retry"
        )
    if not _SERVER_ID.fullmatch(hetzner_server_id) or not _TOKEN.fullmatch(
        hetzner_token
    ):
        raise PilotDNSError(
            "Provide both a valid Hetzner Cloud server ID and API token, or set PTR in the provider panel"
        )

    path = f"/servers/{hetzner_server_id}"
    server = _hetzner("GET", path, hetzner_token).get("server")
    public_net = server.get("public_net") if isinstance(server, dict) else None
    ipv4 = public_net.get("ipv4") if isinstance(public_net, dict) else None
    if (
        not isinstance(server, dict)
        or type(server.get("id")) is not int
        or server["id"] != int(hetzner_server_id)
        or not isinstance(ipv4, dict)
        or ipv4.get("ip") != str(source)
    ):
        raise PilotDNSError(
            "Hetzner did not verify this server owns the configured primary public IPv4 address"
        )
    action = _hetzner(
        "POST",
        path + "/actions/change_dns_ptr",
        hetzner_token,
        {"ip": str(source), "dns_ptr": host},
    ).get("action")
    if (
        not isinstance(action, dict)
        or type(action.get("id")) is not int
        or action["id"] <= 0
        or action.get("status") not in ("running", "success")
    ):
        raise PilotDNSError(
            "Hetzner did not accept the PTR change; check the action in the provider panel"
        )
