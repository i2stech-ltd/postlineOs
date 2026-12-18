from __future__ import annotations

import base64
import io
import json
import unittest
import urllib.error
import urllib.request
from dataclasses import dataclass
from email.message import Message
from typing import ClassVar, cast
from unittest.mock import MagicMock, Mock, patch
from urllib.parse import parse_qs, urlsplit

import dns.exception
import dns.name
import dns.rdata
import dns.resolver
import dns.rrset
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from dns.rdtypes.ANY.TXT import TXT

from engine import pilot_dns
from engine.cloudflare_client import CFError, CloudflareAuth, cf_request
from engine.pilot_dns import PilotDNSError, ensure_ptr, provision_dns, verify_mx

_ZONE = "f7" * 16
_ZONE_PATH = f"/zones/{_ZONE}"
_RECORDS_PATH = _ZONE_PATH + "/dns_records"
_DOMAIN = "pilot.example.com"
_EHLO = "mta." + _DOMAIN
_DKIM = "p1._domainkey." + _DOMAIN
_DMARC = "_dmarc." + _DOMAIN
_INBOUND = "inbound.mail.example.net"
_SOURCE = "8.8.4.4"
_REVERSE = "4.4.8.8.in-addr.arpa"
_SPF_VALUE = f"v=spf1 ip4:{_SOURCE} -all"
_DMARC_VALUE = "v=DMARC1; p=reject; adkim=s; aspf=s"
_CF_TOKEN = "cloudflare-secret-fixture"
_HETZNER_TOKEN = "hetzner-secret-fixture"
_HETZNER_URL = "https://api.hetzner.cloud/v1/servers/123"


@dataclass
class DNSAnswer:
    canonical_name: dns.name.Name
    rrset: dns.rrset.RRset | None = None


class MockNetworkCase(unittest.TestCase):
    def setUp(self) -> None:
        self.dns_answers: dict[tuple[str, str], DNSAnswer | Exception] = {}
        self.resolver = Mock()
        self.resolver.resolve.side_effect = self.resolve
        self.resolver_factory = self.enterContext(
            patch.object(pilot_dns.dns.resolver, "Resolver", return_value=self.resolver)
        )
        self.cf = self.enterContext(patch.object(pilot_dns, "cf_request"))
        self.opener_factory = self.enterContext(
            patch.object(urllib.request, "build_opener")
        )
        self.opener = self.opener_factory.return_value
        self.opener.open.side_effect = AssertionError("Unexpected provider request")

    def answer(self, owner: str, kind: str, *values: str) -> None:
        fqdn = dns.name.from_text(owner + ".")
        key = owner, kind
        rrset = dns.rrset.from_text(fqdn, 60, "IN", kind, *values) if values else None
        self.dns_answers[key] = DNSAnswer(fqdn, rrset)

    def resolve(
        self,
        name: dns.name.Name,
        kind: str,
        *,
        lifetime: float,
        search: bool,
        raise_on_no_answer: bool,
    ) -> DNSAnswer:
        self.assertTrue(name.is_absolute())
        self.assertFalse(search)
        self.assertFalse(raise_on_no_answer)
        self.assertGreater(lifetime, 0)
        self.assertLessEqual(lifetime, 3)
        result = self.dns_answers[name.to_text().removesuffix("."), kind]
        if isinstance(result, Exception):
            raise result
        return result


class CloudflareAuthTest(unittest.TestCase):
    def test_both_modes_use_only_their_own_headers_on_the_restricted_transport(
        self,
    ) -> None:
        key = "cfk_fixture"
        email = "operator@example.com"
        for auth, headers in (
            (CloudflareAuth(token=_CF_TOKEN), {"authorization": f"Bearer {_CF_TOKEN}"}),
            (
                CloudflareAuth(global_key=key, email=email),
                {"x-auth-key": key, "x-auth-email": email},
            ),
        ):
            with (
                self.subTest(headers=tuple(headers)),
                patch.object(urllib.request, "build_opener") as factory,
            ):
                opened = factory.return_value.open
                opened.return_value.__enter__.return_value.read.return_value = (
                    b'{"success":true}'
                )
                cf_request("GET", _ZONE_PATH, auth, tenant_safe=True)
                request = opened.call_args.args[0]
                self.assertEqual(
                    urlsplit(request.full_url).hostname, "api.cloudflare.com"
                )
                self.assertEqual(
                    {
                        name.lower(): value
                        for name, value in request.header_items()
                        if name.lower()
                        in {"authorization", "x-auth-key", "x-auth-email"}
                    },
                    headers,
                )
                self.assertEqual(factory.call_args.args[0].proxies, {})
                self.assertIsNone(
                    factory.call_args.args[1].redirect_request(
                        None, None, 302, "", {}, "https://example.net"
                    )
                )
                with self.assertRaises(CFError):
                    cf_request("GET", _ZONE_PATH, auth)
                opened.assert_called_once()

    def test_missing_mixed_and_unsafe_credentials_are_rejected(self) -> None:
        for token, key, email in (
            ("", "", ""),
            (_CF_TOKEN, "legacy", "operator@example.com"),
            (_CF_TOKEN, "", "operator@example.com"),
            ("", "legacy", ""),
            ("", "", "operator@example.com"),
            ("wrong\r\nvalue", "", ""),
            ("", "legacy", "operator@example.com\r\nSpurious: test"),
        ):
            with self.assertRaisesRegex(ValueError, "Use only a Cloudflare API token"):
                CloudflareAuth(token, key, email)


class ProvisionDNSTest(MockNetworkCase):
    key: ClassVar[rsa.RSAPrivateKey]
    dkim_text: ClassVar[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        der = cls.key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        cls.dkim_text = "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode("ascii")

    def setUp(self) -> None:
        super().setUp()
        self.zone: dict[str, object] = {
            "name": "example.com",
            "id": _ZONE,
            "status": "active",
        }
        self.existing: dict[str, list[dict[str, object]]] = {}
        self.reads: list[tuple[str, int]] = []
        self.writes: list[dict[str, object]] = []
        self.page_size = 50
        self.record_counter = 0
        self.auth = CloudflareAuth(token=_CF_TOKEN)
        self.cf.side_effect = self.cloudflare
        self.answer(_INBOUND, "A", "1.1.1.1")
        self.answer(_INBOUND, "AAAA")

    def add_record(
        self, name: str, kind: str, content: str, **attributes: object
    ) -> None:
        self.record_counter += 1
        record = {
            "id": str(self.record_counter),
            "name": name,
            "type": kind,
            "content": content,
            **attributes,
        }
        self.existing.setdefault(name, []).append(record)

    def cloudflare(
        self,
        method: str,
        path: str,
        auth: CloudflareAuth,
        payload: dict[str, object] | None = None,
        *,
        tenant_safe: bool,
    ) -> dict[str, object]:
        self.assertTrue(tenant_safe)
        self.assertEqual(auth, self.auth)
        if method == "GET" and path == _ZONE_PATH:
            self.assertIsNone(payload)
            return {"success": True, "result": self.zone}
        url = urlsplit(path)
        self.assertEqual(url.path, _RECORDS_PATH)
        if method == "GET":
            self.assertIsNone(payload)
            params = parse_qs(url.query, strict_parsing=True)
            self.assertEqual(set(params), {"name", "page", "per_page"})
            name, page = params["name"][0], int(params["page"][0])
            self.assertLessEqual(int(params["per_page"][0]), 50)
            self.reads.append((name, page))
            records = self.existing.get(name, [])
            per_page = self.page_size
            batch = records[(page - 1) * per_page : page * per_page]
            return {
                "success": True,
                "result": batch,
                "result_info": {
                    "count": len(batch),
                    "total_count": len(records),
                    "per_page": per_page,
                    "page": page,
                    "total_pages": (len(records) + per_page - 1) // per_page,
                },
            }
        self.assertEqual(method, "POST")
        assert payload is not None
        self.assertFalse(url.query)
        self.assertEqual(
            {name for name, _ in self.reads}, {_EHLO, _DOMAIN, _DKIM, _DMARC}
        )
        self.writes.append(payload)
        name = cast(str, payload["name"])
        record = {**payload, "id": f"created-{len(self.writes)}"}
        self.existing.setdefault(name, []).append(record)
        return {"success": True, "result": record}

    def provision(self, *, inbound_mx: str | None = _INBOUND, **overrides: str) -> str:
        inputs = {
            "zone_id": _ZONE,
            "cf_token": _CF_TOKEN,
            "sender_domain": _DOMAIN,
            "ehlo": _EHLO,
            "source_ip": _SOURCE,
            "selector": "p1",
            "dkim_txt": self.dkim_text,
        }
        return provision_dns(inbound_mx=inbound_mx, **(inputs | overrides))

    def test_reuses_existing_return_mx_with_no_mx_writes(self) -> None:
        self.add_record(_DOMAIN, "MX", _INBOUND.upper() + ".", priority=20)
        self.assertEqual(self.provision(inbound_mx=None), _INBOUND)
        self.assertEqual(len(self.writes), 4)
        self.assertTrue(all(item["type"] != "MX" for item in self.writes))
        self.writes.clear()
        self.assertEqual(self.provision(inbound_mx=None), _INBOUND)
        self.assertEqual(self.writes, [])

    def test_auto_return_mx_does_not_guess_missing_or_ambiguous_destinations(
        self,
    ) -> None:
        self.add_record("example.com", "MX", _INBOUND, priority=10)
        with self.assertRaisesRegex(PilotDNSError, "POSTLINE_RETURN_MX"):
            self.provision(inbound_mx=None)
        self.add_record(_DOMAIN, "MX", _INBOUND, priority=10)
        self.add_record(_DOMAIN, "MX", "second.example.net", priority=20)
        with self.assertRaisesRegex(PilotDNSError, "POSTLINE_RETURN_MX"):
            self.provision(inbound_mx=None)
        self.assertEqual(self.writes, [])

    def test_auto_return_mx_cannot_recreate_a_disappearing_record(self) -> None:
        result = [{"name": _DOMAIN, "type": "MX", "content": _INBOUND, "priority": 10}]
        with (
            patch.object(
                pilot_dns, "_record_list", side_effect=[result, [], [], [], []]
            ),
            self.assertRaisesRegex(PilotDNSError, "changed; retry setup"),
        ):
            self.provision(inbound_mx=None)
        self.assertEqual(self.writes, [])

    def test_global_key_uses_the_same_single_zone_dns_plan(self) -> None:
        self.auth = CloudflareAuth(
            global_key="cfk_fixture", email="operator@example.com"
        )
        self.provision(
            cf_token="", cf_global_key=self.auth.global_key, cf_email=self.auth.email
        )
        self.assertEqual(len(self.writes), 5)
        self.assertEqual({record["type"] for record in self.writes}, {"A", "MX", "TXT"})
        self.assertTrue(
            all(
                request.args[1].startswith(_ZONE_PATH)
                for request in self.cf.call_args_list
            )
        )

    def test_creates_only_expected_records_then_reruns_without_changes(self) -> None:
        self.add_record(_DOMAIN, "TXT", '"verification=keep existing"')
        self.add_record(_EHLO, "TXT", "another token")
        self.provision(
            sender_domain=_DOMAIN.upper() + ".",
            inbound_mx=_INBOUND.upper() + ".",
            selector="P1",
        )
        payloads = {(item["name"], item["type"]): item for item in self.writes}
        self.assertEqual(len(self.writes), 5)
        self.assertEqual(
            payloads[_EHLO, "A"],
            {
                "name": _EHLO,
                "type": "A",
                "content": _SOURCE,
                "proxied": False,
                "ttl": 300,
            },
        )
        self.assertEqual(
            payloads[_DOMAIN, "MX"],
            {
                "name": _DOMAIN,
                "type": "MX",
                "content": _INBOUND,
                "priority": 10,
                "ttl": 300,
            },
        )
        self.assertEqual(payloads[_DOMAIN, "TXT"]["content"], f'"{_SPF_VALUE}"')
        self.assertEqual(payloads[_DMARC, "TXT"]["content"], f'"{_DMARC_VALUE}"')
        dkim = cast(
            TXT,
            dns.rdata.from_text(
                "IN", "TXT", cast(str, payloads[_DKIM, "TXT"]["content"])
            ),
        )
        self.assertGreater(len(dkim.strings), 1)
        self.assertTrue(all(len(chunk) <= 255 for chunk in dkim.strings))
        self.assertEqual(b"".join(dkim.strings), self.dkim_text.encode("ascii"))
        self.writes.clear()
        self.provision()
        self.assertEqual(self.writes, [])
        self.opener_factory.assert_not_called()

    def test_matches_alternate_txt_chunking_and_preserves_unrelated_strings(
        self,
    ) -> None:
        dkim_chunks = f'"{self.dkim_text[:210]}" "{self.dkim_text[210:]}"'
        self.add_record(_DKIM, "TXT", dkim_chunks)
        self.add_record(_DKIM, "TXT", '"verification=keep"')
        self.add_record(_DMARC, "TXT", _DMARC_VALUE)
        self.add_record(_DMARC, "TXT", '"verification=keep"')
        self.add_record(_DOMAIN, "TXT", f'"v=spf1 " "ip4:{_SOURCE} -all"')
        self.add_record(_DOMAIN, "MX", _INBOUND.upper() + ".", priority=10)
        self.add_record(_EHLO, "A", _SOURCE, proxied=False)
        self.provision(dkim_txt=dkim_chunks)
        self.assertEqual(self.writes, [])

    def test_conflicting_records_at_each_owner_block_every_write(self) -> None:
        cases: tuple[tuple[str, str, str, dict[str, object]], ...] = (
            (_EHLO, "A", _SOURCE, {"proxied": True}),
            (_EHLO, "A", _SOURCE, {"proxied": False, "private_routing": True}),
            (_EHLO, "A", "1.1.1.1", {"proxied": False}),
            (_EHLO, "AAAA", "2606:4700::1111", {}),
            (_DOMAIN, "MX", _INBOUND, {"priority": 20}),
            (_DOMAIN, "MX", "other.example.net", {"priority": 10}),
            (_DOMAIN, "TXT", '"v=spf1 include:example.net -all"', {}),
            (_DKIM, "TXT", '"p="', {}),
            (_DMARC, "TXT", '"v=dmarc1; p=none"', {}),
            (_DMARC, "CNAME", "example.net", {}),
            (_DOMAIN, "NS", "ns.example.net", {}),
        )
        for name, kind, value, attributes in cases:
            with self.subTest(name=name, kind=kind, value=value):
                self.existing.clear()
                self.add_record(name, kind, value, **attributes)
                with self.assertRaisesRegex(PilotDNSError, "Conflicting"):
                    self.provision()
                self.assertEqual(self.writes, [])

    def test_late_page_is_checked_even_after_matching_spf(self) -> None:
        self.page_size = 2
        self.add_record(_DOMAIN, "TXT", _SPF_VALUE)
        self.add_record(_DOMAIN, "TXT", "ownership")
        self.add_record(_DOMAIN, "TXT", '"v=spf1 ~all"')
        with self.assertRaisesRegex(PilotDNSError, "Conflicting"):
            self.provision()
        self.assertIn((_DOMAIN, 2), self.reads)
        self.assertEqual(self.writes, [])

    def test_complete_paginated_scan_can_create_missing_records(self) -> None:
        self.page_size = 2
        for i in range(5):
            self.add_record(_DOMAIN, "TXT", f"verification-{i}")
        self.provision()
        self.assertIn((_DOMAIN, 3), self.reads)
        self.assertEqual(len(self.writes), 5)

    def test_incomplete_or_inconsistent_results_fail_closed(self) -> None:
        invalid_responses: tuple[dict[str, object], ...] = (
            {},
            {"success": True, "result": []},
            {
                "success": True,
                "result": [],
                "result_info": {"page": 1, "per_page": 2, "count": 0, "total_count": 1},
            },
            {
                "success": True,
                "result": [],
                "result_info": {
                    "page": 1,
                    "per_page": 2,
                    "count": 0,
                    "total_count": 10,
                },
            },
            {
                "success": True,
                "result": [],
                "result_info": {"page": 2, "per_page": 2, "count": 0, "total_count": 0},
            },
            {
                "success": True,
                "result": [],
                "result_info": {
                    "page": 1,
                    "per_page": 2,
                    "count": 0,
                    "total_count": 0,
                    "total_pages": 2,
                },
            },
        )
        first = {"success": True, "result": self.zone}
        for response in invalid_responses:
            with self.subTest(response=response):
                self.cf.reset_mock(side_effect=True)
                self.cf.side_effect = [first, response]
                with self.assertRaises(PilotDNSError):
                    self.provision()
                self.assertEqual(self.cf.call_count, 2)
                self.assertTrue(
                    all(call.args[0] == "GET" for call in self.cf.call_args_list)
                )

    def test_rejects_a_record_from_the_wrong_owner_or_repeated_page(self) -> None:
        self.add_record(_EHLO, "TXT", "token")
        record = self.existing[_EHLO][0]
        record["name"] = "outside.example.org"
        with self.assertRaisesRegex(PilotDNSError, "incomplete"):
            self.provision()
        record["name"] = _EHLO
        self.existing[_EHLO].append(record)
        self.page_size = 1
        with self.assertRaisesRegex(PilotDNSError, "incomplete"):
            self.provision()
        self.assertEqual(self.writes, [])

    def test_invalid_zone_ehlo_or_key_fails_before_records_are_read(self) -> None:
        for overrides in (
            {"zone_id": "../dns_records"},
            {"cf_token": _CF_TOKEN + "\r\nX-Injected: a"},
            {"ehlo": "other." + _DOMAIN},
            {"selector": "p1.bad"},
            {"inbound_mx": _EHLO},
            {"source_ip": "10.0.0.1"},
            {"dkim_txt": '"v=DKIM1; p=invalid"'},
            {"dkim_txt": self.dkim_text + "; n=unapproved"},
        ):
            with self.subTest(field=next(iter(overrides))):
                with self.assertRaises(PilotDNSError) as failure:
                    self.provision(**overrides)
                self.assertNotIn(_CF_TOKEN, str(failure.exception))
                self.cf.assert_not_called()
        private = self.key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with self.assertRaises(PilotDNSError):
            self.provision(
                dkim_txt="v=DKIM1; p=" + base64.b64encode(private).decode("ascii")
            )
        self.cf.assert_not_called()
        for zone in (
            {"id": _ZONE, "status": "pending", "name": "example.com"},
            {"id": "a" * 32, "status": "active", "name": "example.com"},
            {"id": _ZONE, "status": "active", "name": _DOMAIN},
            {"id": _ZONE, "status": "active", "name": "ample.com"},
        ):
            with self.subTest(zone=zone):
                self.zone = dict(zone)
                with self.assertRaises(PilotDNSError):
                    self.provision()
                self.assertEqual(self.reads, [])
                self.resolver_factory.assert_not_called()

    def test_cannot_write_mx_pointing_to_the_sending_ip(self) -> None:
        self.answer(_INBOUND, "A", "1.1.1.1", _SOURCE)
        with self.assertRaisesRegex(PilotDNSError, "sending IP"):
            self.provision()
        self.assertFalse(self.writes)

    def test_failed_write_is_sanitized_and_stops_later_writes(self) -> None:
        self.cf.side_effect = lambda method, *args, **kwargs: (
            self.cloudflare(method, *args, **kwargs)
            if method == "GET"
            else self.reject_write()
        )
        with self.assertRaises(PilotDNSError) as failure:
            self.provision()
        self.assertNotIn(_CF_TOKEN, str(failure.exception))
        self.assertTrue(failure.exception.__suppress_context__)
        self.assertEqual(
            [call.args[0] for call in self.cf.call_args_list].count("POST"), 1
        )

    def reject_write(self) -> None:
        raise CFError(f"Unexpected private fixture detail: {_CF_TOKEN}")

    def test_incomplete_create_confirmation_stops_later_writes(self) -> None:
        def incomplete(
            method: str, *args: object, **kwargs: object
        ) -> dict[str, object]:
            if method == "POST":
                return {"success": True, "result": {"type": "A"}}
            return real_response(method, *args, **kwargs)

        real_response = Mock(side_effect=self.cloudflare)
        self.cf.side_effect = incomplete
        with self.assertRaisesRegex(PilotDNSError, "did not confirm"):
            self.provision()
        self.assertEqual(
            [call.args[0] for call in self.cf.call_args_list].count("POST"), 1
        )


class VerifyMXTest(MockNetworkCase):
    def setUp(self) -> None:
        super().setUp()
        self.answer(_DOMAIN, "MX", f"10 {_INBOUND.upper()}.")
        self.answer(_INBOUND, "A", "1.1.1.1")
        self.answer(_INBOUND, "AAAA")

    def verify(self) -> None:
        verify_mx(sender_domain=_DOMAIN, inbound_mx=_INBOUND, source_ip=_SOURCE)

    def test_accepts_direct_ipv4_or_ipv6_only_and_queries_three_names_types(
        self,
    ) -> None:
        self.verify()
        self.resolver.resolve.reset_mock()
        self.answer(_INBOUND, "A")
        self.answer(_INBOUND, "AAAA", "2606:4700::1111")
        self.verify()
        self.assertEqual(
            [call.args for call in self.resolver.resolve.call_args_list],
            [
                (dns.name.from_text(_DOMAIN + "."), "MX"),
                (dns.name.from_text(_INBOUND + "."), "A"),
                (dns.name.from_text(_INBOUND + "."), "AAAA"),
            ],
        )
        self.cf.assert_not_called()
        self.opener_factory.assert_not_called()

    def test_rejects_missing_null_or_additional_mx(self) -> None:
        for records in ((), ("0 .",), (f"10 {_INBOUND}.", "20 backup.example.net.")):
            with self.subTest(records=records):
                self.answer(_DOMAIN, "MX", *records)
                with self.assertRaisesRegex(PilotDNSError, "only to the selected"):
                    self.verify()

    def test_rejects_aliases_in_mx_owner_or_target_even_with_nodata(self) -> None:
        alternate = dns.name.from_text("other.example.net.")
        for owner, kind in ((_DOMAIN, "MX"), (_INBOUND, "A"), (_INBOUND, "AAAA")):
            key = owner, kind
            with self.subTest(key=key):
                original = self.dns_answers[key]
                self.dns_answers[key] = DNSAnswer(alternate)
                with self.assertRaisesRegex(PilotDNSError, "direct record"):
                    self.verify()
                self.dns_answers[key] = original

    def test_rejects_no_address_or_any_nonpublic_or_source_address(self) -> None:
        self.answer(_INBOUND, "A")
        with self.assertRaisesRegex(PilotDNSError, "no direct public"):
            self.verify()
        for kind, address in (
            ("A", _SOURCE),
            ("A", "127.0.0.1"),
            ("A", "224.0.0.1"),
            ("AAAA", "::ffff:8.8.4.4"),
            ("AAAA", "2002:0808:0404::1"),
            ("AAAA", "2001:db8::1"),
            ("AAAA", "fe80::1"),
            ("AAAA", "ff02::1"),
        ):
            with self.subTest(address=address):
                self.answer(_INBOUND, "A", "1.1.1.1")
                self.answer(_INBOUND, "AAAA", "2606:4700::1111")
                self.answer(_INBOUND, kind, address)
                with self.assertRaisesRegex(
                    PilotDNSError, "public addresses other than"
                ):
                    self.verify()

    def test_dns_timeout_is_not_treated_as_no_aaaa(self) -> None:
        self.dns_answers[_INBOUND, "AAAA"] = dns.exception.Timeout()
        with self.assertRaisesRegex(PilotDNSError, "lookup failed"):
            self.verify()


class EnsurePTRTest(MockNetworkCase):
    def setUp(self) -> None:
        super().setUp()
        self.answer(_REVERSE, "PTR", "old.example.net.")

    def ensure(self, **overrides: str) -> None:
        params = {
            "source_ip": _SOURCE,
            "ehlo": _EHLO,
            "hetzner_server_id": "123",
            "hetzner_token": _HETZNER_TOKEN,
        }
        ensure_ptr(**(params | overrides))

    def response(
        self, data: object, body: bytes | None = None, status: int = 200
    ) -> MagicMock:
        response = MagicMock()
        response.status = status
        response.__enter__.return_value = response
        response.read.return_value = (
            json.dumps(data).encode("ascii") if body is None else body
        )
        return response

    def ownership(self, *, server_id: int = 123, ip: str = _SOURCE) -> MagicMock:
        return self.response(
            {"server": {"id": server_id, "public_net": {"ipv4": {"ip": ip}}}}
        )

    def test_matching_public_ptr_needs_no_api_or_provider_credentials(self) -> None:
        self.answer(_REVERSE, "PTR", _EHLO.upper() + ".")
        ensure_ptr(source_ip=_SOURCE, ehlo=_EHLO + ".")
        self.opener_factory.assert_not_called()
        self.cf.assert_not_called()
        self.resolver.resolve.assert_called_once()

    def test_mismatch_or_multiple_ptrs_without_provider_is_actionable(self) -> None:
        for values in (
            (),
            ("other.example.net.",),
            (_EHLO + ".", "other.example.net."),
        ):
            with self.subTest(values=values):
                self.answer(_REVERSE, "PTR", *values)
                with self.assertRaisesRegex(PilotDNSError, "provider's panel"):
                    ensure_ptr(source_ip=_SOURCE, ehlo=_EHLO)
        self.opener_factory.assert_not_called()
        self.cf.assert_not_called()

    def test_hetzner_checks_ownership_and_requests_change_without_polling(self) -> None:
        self.dns_answers[_REVERSE, "PTR"] = dns.resolver.NXDOMAIN()
        self.opener.open.side_effect = [
            self.ownership(),
            self.response({"action": {"id": 42, "status": "running"}}, status=201),
        ]
        self.ensure()
        calls = self.opener.open.call_args_list
        self.assertEqual([call.args[0].get_method() for call in calls], ["GET", "POST"])
        self.assertEqual(
            [call.args[0].full_url for call in calls],
            [_HETZNER_URL, _HETZNER_URL + "/actions/change_dns_ptr"],
        )
        self.assertEqual(
            json.loads(calls[1].args[0].data), {"ip": _SOURCE, "dns_ptr": _EHLO}
        )
        for call in calls:
            self.assertEqual(
                call.args[0].get_header("Authorization"), f"Bearer {_HETZNER_TOKEN}"
            )
            self.assertLessEqual(call.kwargs["timeout"], 4)
        for call in self.opener_factory.call_args_list:
            proxy, redirect = call.args
            self.assertEqual(proxy.proxies, {})
            self.assertIsNone(
                redirect.redirect_request(
                    calls[1].args[0], None, 307, "", {}, "https://other.example/"
                )
            )
        self.resolver.resolve.assert_called_once()
        self.cf.assert_not_called()

    def test_malformed_credentials_or_temp_dns_failure_do_not_invoke_provider(
        self,
    ) -> None:
        for params in (
            {"hetzner_server_id": "123/extra"},
            {"hetzner_token": ""},
            {"hetzner_token": "bad\r\nheader"},
        ):
            with self.assertRaisesRegex(PilotDNSError, "valid Hetzner"):
                self.ensure(**params)
        self.dns_answers[_REVERSE, "PTR"] = dns.exception.Timeout()
        with self.assertRaisesRegex(PilotDNSError, "lookup failed"):
            self.ensure()
        self.opener_factory.assert_not_called()

    def test_wrong_server_ip_or_id_never_posts(self) -> None:
        for response in (
            self.ownership(ip="1.1.1.1"),
            self.ownership(server_id=124),
            self.response({"server": {}}),
        ):
            with self.subTest(response=response):
                self.opener.open.reset_mock()
                self.opener.open.side_effect = [response]
                with self.assertRaisesRegex(PilotDNSError, "did not verify"):
                    self.ensure()
                self.opener.open.assert_called_once()
                self.assertEqual(self.opener.open.call_args.args[0].get_method(), "GET")

    def test_unconfirmed_ptr_change_fails_instead_of_allowing_polling(self) -> None:
        for action in (
            {},
            {"id": 42, "status": "error"},
            {"id": 0, "status": "running"},
        ):
            with self.subTest(action=action):
                self.opener.open.side_effect = [
                    self.ownership(),
                    self.response({"action": action}),
                ]
                with self.assertRaisesRegex(PilotDNSError, "did not accept"):
                    self.ensure()

    def test_provider_http_and_body_errors_do_not_expose_secrets(self) -> None:
        for response in (
            urllib.error.HTTPError(
                _HETZNER_URL,
                307,
                _HETZNER_TOKEN,
                Message(),
                io.BytesIO(_HETZNER_TOKEN.encode("ascii")),
            ),
            self.response({}, body=_HETZNER_TOKEN.encode("ascii")),
            self.response({}, body=b" " * (256 * 1024 + 1)),
        ):
            self.opener.open.side_effect = [response]
            with self.assertRaisesRegex(
                PilotDNSError, "Hetzner API request failed"
            ) as failure:
                self.ensure()
            self.assertNotIn(_HETZNER_TOKEN, str(failure.exception))
            self.assertIsNone(failure.exception.__context__)


if __name__ == "__main__":
    unittest.main()
