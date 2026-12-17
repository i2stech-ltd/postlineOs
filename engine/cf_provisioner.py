#!/usr/bin/env python3
"""Idempotent Cloudflare DNS provisioning + preflight checks for turnkey-mailer.

Creates/updates: A(mail), MX(send), MX(bounce), SPF(send/bounce), DKIM, DMARC.
Optional: set reverse DNS (PTR) via supported VPS provider APIs.

Stdlib only. Safe to re-run.
"""
from __future__ import annotations

import argparse
import json
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

_ENGINE_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _ENGINE_DIR.parent
for _p in (str(_ROOT_DIR), str(_ENGINE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from engine.common import (
        ROOT,
        bounce_domain,
        env_bool,
        get_public_ip,
        load_env,
        mail_host,
        sending_domain,
    )
    from engine.branding import display_brand
    from engine.cloudflare_client import CFError, cf_request
except ImportError:
    from common import (
        ROOT,
        bounce_domain,
        env_bool,
        get_public_ip,
        load_env,
        mail_host,
        sending_domain,
    )
    from branding import display_brand
    from cloudflare_client import CFError, cf_request


def get_zone_name(zone_id: str, token: str) -> str:
    res = cf_request("GET", f"/zones/{zone_id}", token)
    if not res.get("success"):
        raise CFError(f"Unable to fetch zone: {res}")
    return res["result"]["name"]


def upsert_record(zone_id: str, token: str, rtype: str, name: str, content: str, *, priority=None, proxied=False, ttl=3600, data=None):
    params = urllib.parse.urlencode({"type": rtype, "name": name, "per_page": 100})
    existing = cf_request("GET", f"/zones/{zone_id}/dns_records?{params}", token)
    if not existing.get("success"):
        raise CFError(f"Cloudflare list failed for {rtype} {name}: {existing}")

    payload = {"type": rtype, "name": name, "ttl": ttl}
    if data is not None:
        payload["data"] = data
    else:
        payload["content"] = content
    if rtype in ("A", "AAAA", "CNAME"):
        payload["proxied"] = bool(proxied)
    if priority is not None:
        payload["priority"] = int(priority)

    results = existing.get("result", [])
    if results:
        rec_id = results[0]["id"]
        res = cf_request("PUT", f"/zones/{zone_id}/dns_records/{rec_id}", token, payload)
        action = "UPDATED"
    else:
        res = cf_request("POST", f"/zones/{zone_id}/dns_records", token, payload)
        action = "CREATED"
    if not res.get("success"):
        raise CFError(f"Cloudflare upsert failed for {rtype} {name}: {res}")
    show = content if data is None else json.dumps(data, ensure_ascii=False)
    print(f"[{action}] {rtype:<5} {name} -> {show}")
    # clean up accidental duplicates (keep first)
    for extra in results[1:]:
        try:
            cf_request("DELETE", f"/zones/{zone_id}/dns_records/{extra['id']}", token)
            print(f"[CLEANED] duplicate {rtype} {name} ({extra['id']})")
        except Exception as e:
            print(f"[WARN] could not delete duplicate {rtype} {name}: {e}")


def read_dkim_value() -> str:
    """Reads the pre-formatted DKIM DNS record value from the generated file."""
    # The dkim_key_gen.py script saves the exact DNS value here.
    dns_record_path = ROOT / "dkim_keys" / "dkim.dns"
    if not dns_record_path.exists():
        raise FileNotFoundError(
            f"DKIM DNS record not found at {dns_record_path}. "
            "Run `python3 engine/dkim_key_gen.py` first."
        )
    return dns_record_path.read_text(encoding="utf-8").strip()


def re_findall(pattern, text):
    import re
    return re.findall(pattern, text)


def re_search(pattern, text):
    import re
    return re.search(pattern, text)


def re_sub(pattern, repl, text):
    import re
    return re.sub(pattern, repl, text)


def dns_query(name: str, rtype: str) -> list[str]:
    # use dig if available; otherwise return empty (non-fatal preflight info)
    try:
        out = subprocess.check_output(["dig", "+short", rtype, name], text=True, timeout=10)
        lines = [l.strip().strip('"') for l in out.splitlines() if l.strip()]
        return lines
    except Exception:
        return []


def _tcp_connect(host: str, port: int, timeout: int = 5) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, "connected"
    except Exception as e:
        return False, str(e)


def preflight(env: dict, ip: str) -> int:
    sd = sending_domain(env)
    mh = mail_host(env)
    bd = bounce_domain(env)
    mta_sts_host = f"mta-sts.{sd}"
    ok = True

    print("\n=== PREFLIGHT CHECKS ===")

    # --- Network / transport checks (OSI L3/L4) ---
    ptr_host = None
    try:
        ptr_host = socket.gethostbyaddr(ip)[0]
        if ptr_host.lower() == mh.lower():
            print(f"[PASS] PTR {ip} -> {ptr_host}")
        else:
            print(f"[FAIL] PTR {ip} -> {ptr_host} (expected {mh})")
            ok = False
    except Exception as e:
        print(f"[FAIL] PTR lookup failed for {ip}: {e}")
        ok = False

    try:
        fwd = socket.gethostbyname(mh)
        if fwd == ip:
            print(f"[PASS] FCrDNS A/forward match {mh} -> {fwd}")
        else:
            print(f"[FAIL] Forward DNS {mh} -> {fwd} (expected {ip})")
            ok = False
    except Exception as e:
        print(f"[FAIL] Forward DNS lookup failed for {mh}: {e}")
        ok = False

    for port in (25, 587):
        can_connect, detail = _tcp_connect("smtp.gmail.com", port, timeout=5)
        if can_connect:
            print(f"[PASS] Outbound TCP/{port} reachable (smtp.gmail.com)")
        else:
            # 587 is useful but not mandatory for direct MX delivery; 25 is critical.
            level = "FAIL" if port == 25 else "WARN"
            if level == "FAIL":
                ok = False
            print(f"[{level}] Outbound TCP/{port} check failed: {detail}")

    # --- DNS/authentication checks (OSI L7 app dependencies) ---
    checks = [
        ("A", mh, ip, True),
        ("MX", sd, mh, True),
        ("MX", bd, mh, True),
        ("TXT", sd, "v=spf1", True),
        ("TXT", bd, "v=spf1", True),
        ("TXT", f"default._domainkey.{sd}", "v=DKIM1", True),
        ("TXT", f"_dmarc.{sd}", "v=DMARC1", True),
    ]
    if env_bool(env, "ENABLE_MTA_STS", True):
        checks.extend([
            ("A", mta_sts_host, ip, True),
            ("TXT", f"_mta-sts.{sd}", "v=stsv1", True),
            ("TXT", f"_smtp._tls.{sd}", "v=tlsrptv1", True),
        ])

    for rtype, name, needle, required in checks:
        vals = dns_query(name, rtype)
        if not vals:
            level = "FAIL" if required else "WARN"
            if required:
                ok = False
            print(f"[{level}] {rtype} {name}: no record found")
            continue
        hay = " ".join(vals).lower()
        if needle.lower() in hay:
            print(f"[PASS] {rtype} {name} contains expected value")
        else:
            level = "FAIL" if required else "WARN"
            if required:
                ok = False
            print(f"[{level}] {rtype} {name} returned: {vals} (expected to contain '{needle}')")

    # --- TLS posture checks (L5/L6) ---
    cert_path = Path(f"/etc/letsencrypt/live/{mh}/fullchain.pem")
    if cert_path.exists():
        print(f"[PASS] TLS certificate present: {cert_path}")
    else:
        print(f"[WARN] TLS certificate not found at {cert_path} (run deploy/certbot and ensure port 80 is reachable)")

    if env_bool(env, "ENABLE_MTA_STS", True):
        try:
            req = urllib.request.Request(f"https://{mta_sts_host}/.well-known/mta-sts.txt", headers={"User-Agent": "turnkey-mailer/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                if "version: STSv1" in body and f"mx: {mh}" in body:
                    print(f"[PASS] MTA-STS policy served at https://{mta_sts_host}/.well-known/mta-sts.txt")
                else:
                    print("[WARN] MTA-STS policy fetched but content looks unexpected")
                    ok = False
        except Exception as e:
            print(f"[WARN] MTA-STS policy fetch failed: {e}")

    # --- Application-layer sanity (SMTP banner) ---
    try:
        import smtplib
        with smtplib.SMTP("127.0.0.1", 25, timeout=8) as smtp:
            code, banner = smtp.ehlo()
            if 200 <= code < 300:
                print(f"[PASS] Local Postfix SMTP EHLO ok ({code})")
            else:
                print(f"[WARN] Local Postfix EHLO returned {code}")
    except Exception as e:
        print(f"[WARN] Local SMTP EHLO check failed: {e}")

    print(f"[INFO] Mail host: {mh}")
    print(f"[INFO] Sending domain: {sd}")
    print(f"[INFO] Bounce domain: {bd}")
    return 0 if ok else 1


def set_ptr_hetzner(token: str, server_id: str, ip: str, ptr: str):
    # Hetzner Cloud API
    url = f"https://api.hetzner.cloud/v1/servers/{server_id}/actions/change_dns_ptr"
    payload = json.dumps({"ip": ip, "dns_ptr": ptr}).encode()
    req = urllib.request.Request(url, data=payload, method="POST", headers={
        "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        json.loads(resp.read().decode())
    print(f"[PTR] Hetzner PTR set for {ip} -> {ptr}")


def set_ptr_vultr(token: str, instance_id: str, ip: str, ptr: str):
    url = f"https://api.vultr.com/v2/instances/{instance_id}/ipv4"
    # Vultr requires listing and matching IP; use generic reverse endpoint
    payload = json.dumps({"ip": ip, "reverse": ptr}).encode()
    req = urllib.request.Request(url, data=payload, method="POST", headers={
        "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
        print(f"[PTR] Vultr PTR set for {ip} -> {ptr}")
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', errors='replace')
        raise RuntimeError(f"Vultr PTR API error {e.code}: {body}") from e


def set_ptr_digitalocean(token: str, droplet_ip: str, ptr: str):
    # DO uses floating IP PTR endpoint for floating IPs; for droplet IPs use /v2/droplets? not supported directly.
    # We try the floating IP endpoint; if not floating, instruct manual.
    url = f"https://api.digitalocean.com/v2/floating_ips/{droplet_ip}"
    payload = json.dumps({"type": "assign", "droplet_id": 0}).encode()  # not used; we try PTR-specific
    # actual PTR endpoint:
    url = f"https://api.digitalocean.com/v2/floating_ips/{droplet_ip}/actions"
    payload = json.dumps({"type": "set_reverse_dns", "ip": droplet_ip, "ptr": ptr}).encode()
    req = urllib.request.Request(url, data=payload, method="POST", headers={
        "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp.read()
        print(f"[PTR] DigitalOcean PTR set for {droplet_ip} -> {ptr}")
    except Exception as e:
        print(f"[WARN] DigitalOcean automatic PTR failed (often only supported for Floating IPs): {e}")
        print("[ACTION] Set PTR in your provider panel to:", ptr)


def set_ptr_linode(token: str, linode_id: str, ip: str, ptr: str):
    url = f"https://api.linode.com/v4/linode/instances/{linode_id}/ips/{ip}"
    payload = json.dumps({"rdns": ptr}).encode()
    req = urllib.request.Request(url, data=payload, method="PUT", headers={
        "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        resp.read()
    print(f"[PTR] Linode PTR set for {ip} -> {ptr}")


def maybe_set_ptr(env: dict, ip: str, ptr: str) -> None:
    provider = (env.get("PTR_PROVIDER") or "").strip().lower()
    token = (env.get("PTR_API_TOKEN") or "").strip()
    rec_id = (env.get("PTR_RECORD_ID") or "").strip()

    if not provider or not token or not rec_id:
        print("\n[ACTION REQUIRED] Automatic PTR setup was skipped or failed.")
        print(f"You MUST manually set the Reverse DNS (PTR) for your IP ({ip}) to point to your mail host ({ptr}).")
        print("This is done in your VPS provider's control panel (Hetzner, Vultr, etc.).")
        print("Failure to do this will severely impact your email deliverability.")
        return

    print(f"\n[PTR] Attempting to automatically set PTR record via {provider.capitalize()} API...")
    try:
        if provider == "hetzner":
            set_ptr_hetzner(token, rec_id, ip, ptr)
        elif provider == "vultr":
            set_ptr_vultr(token, rec_id, ip, ptr)
        elif provider == "digitalocean":
            set_ptr_digitalocean(token, ip, ptr)
        elif provider == "linode":
            set_ptr_linode(token, rec_id, ip, ptr)
        else:
            print(f"[WARN] Unsupported PTR_PROVIDER '{provider}'. Supported: hetzner,vultr,digitalocean,linode")
            # This case should ideally not be hit due to the install.sh wizard

    except Exception as e:
        print(f"[ERROR] Automatic PTR setup failed: {e}")
        print(f"[ACTION REQUIRED] Manually set PTR for {ip} -> {ptr}")


def upsert_spf_record(zone_id: str, token: str, name: str, mail_host: str):
    # allow our mailer (by A record) and reject all others
    content = f'v=spf1 a:{mail_host} -all'
    upsert_record(zone_id, token, "TXT", name, content, ttl=3600)


def upsert_all(env: dict, ip: str, subdomain: str):
    """Upsert all DNS records."""
    # Get the Cloudflare credentials
    token = env["CF_API_TOKEN"]
    zone_id = env["CF_ZONE_ID"]
    root_domain = env["ROOT_DOMAIN"]

    # Set the mail host
    mail_host = f"{subdomain}.{root_domain}"

    # Upsert the records
    upsert_a_record(zone_id, token, mail_host, ip)
    upsert_mx_record(zone_id, token, root_domain, mail_host)
    upsert_spf_record(zone_id, token, root_domain, mail_host)
    upsert_dkim_record(zone_id, token, f"default._domainkey.{subdomain}", read_dkim_value())
    upsert_dmarc_record(zone_id, token, f"_dmarc.{root_domain}", env["DMARC_POLICY"], env["DMARC_RUA_EMAIL"])
    upsert_tlsrpt_record(zone_id, token, f"_smtp._tls.{root_domain}", env["TLSRPT_EMAIL"])
    if env.get("ENABLE_MTA_STS", "false").lower() == "true":
        upsert_mta_sts_record(zone_id, token, f"_mta-sts.{root_domain}", env["MTA_STS_MODE"], env["MTA_STS_MAX_AGE"])

    # Optional PTR automation
    maybe_set_ptr(env, ip, mail_host)

    print("\n[OK] DNS records upserted.")
    print(f"[ACTION REQUIRED] Ensure VPS Reverse DNS (PTR) for {ip} is set to: {mail_host}")
    print("Run preflight after propagation: python3 engine/cf_provisioner.py --preflight-only")
    preflight(env, ip)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--preflight-only", action="store_true")
    ap.add_argument("--config", default=str(ROOT / "config.env"))
    ap.add_argument("--subdomain", help="The sending subdomain to provision (e.g., m2)")
    args = ap.parse_args()

    env = load_env(args.config)
    if args.subdomain:
        env["SENDING_SUBDOMAIN"] = args.subdomain

    required = ["CF_API_TOKEN", "CF_ZONE_ID", "ROOT_DOMAIN", "DMARC_RUA_EMAIL"]
    missing = [k for k in required if not env.get(k) or env.get(k, "").startswith("your_")]
    if missing:
        print("[ERROR] Missing/placeholder config values:", ", ".join(missing))
        print("Edit config.env before running.")
        sys.exit(2)

    zone_id = env["CF_ZONE_ID"].strip()
    token = env["CF_API_TOKEN"].strip()
    sd = sending_domain(env)
    mh = mail_host(env)
    bd = bounce_domain(env)
    ip = get_public_ip()

    print(f"Public IP: {ip}")
    print(f"Sending domain: {sd}")
    print(f"Mail host: {mh}")

    if args.preflight_only:
        rc = preflight(env, ip)
        sys.exit(rc)

    zone_name = get_zone_name(zone_id, token)
    root = env["ROOT_DOMAIN"].strip().lower()
    if root != zone_name.lower() and not root.endswith("." + zone_name.lower()):
        print(f"[ERROR] ROOT_DOMAIN ({root}) does not match Cloudflare zone ({zone_name}).")
        sys.exit(2)

    # Upsert core records
    upsert_record(zone_id, token, "A", mh, ip, proxied=False)
    upsert_record(zone_id, token, "MX", sd, mh, priority=10, proxied=False)
    upsert_record(zone_id, token, "MX", bd, mh, priority=10, proxied=False)

    upsert_spf_record(zone_id, token, sd, mh)
    upsert_spf_record(zone_id, token, bd, mh)

    dkim_val = read_dkim_value(sd)
    upsert_record(zone_id, token, "TXT", f"default._domainkey.{sd}", dkim_val)

    dmarc_policy = env.get("DMARC_POLICY", "quarantine").strip().lower()
    if dmarc_policy not in {"none", "quarantine", "reject"}:
        dmarc_policy = "quarantine"
    rua = env.get("DMARC_RUA_EMAIL", f"dmarc@{sd}").strip()
    dmarc_val = f"v=DMARC1; p={dmarc_policy}; rua=mailto:{rua}; adkim=s; aspf=s; pct=100; fo=1"
    upsert_record(zone_id, token, "TXT", f"_dmarc.{sd}", dmarc_val)

    # MTA-STS + TLS-RPT (recommended hardening)
    if env_bool(env, "ENABLE_MTA_STS", True):
        mta_sts_host = f"mta-sts.{sd}"
        tlsrpt = (env.get("TLSRPT_EMAIL") or rua).strip()
        sts_mode = (env.get("MTA_STS_MODE") or "testing").strip().lower()
        if sts_mode not in {"testing", "enforce", "none"}:
            sts_mode = "testing"
        sts_max_age = str(env_int(env, "MTA_STS_MAX_AGE", 86400))
        sts_id = time.strftime("%Y%m%d%H%M%S", time.gmtime())
        upsert_record(zone_id, token, "A", mta_sts_host, ip, proxied=False)
        upsert_record(zone_id, token, "TXT", f"_mta-sts.{sd}", f"v=STSv1; id={sts_id}")
        upsert_record(zone_id, token, "TXT", f"_smtp._tls.{sd}", f"v=TLSRPTv1; rua=mailto:{tlsrpt}")
        print(f"[INFO] MTA-STS mode configured for policy file: {sts_mode} (max_age={sts_max_age})")
    else:
        print("[INFO] ENABLE_MTA_STS=false; skipping MTA-STS/TLS-RPT DNS records")

    # Optional PTR automation
    maybe_set_ptr(env, ip, mh)

    print("\n[OK] DNS records upserted.")
    print(f"[ACTION REQUIRED] Ensure VPS Reverse DNS (PTR) for {ip} is set to: {mh}")
    print("Run preflight after propagation: python3 engine/cf_provisioner.py --preflight-only")
    preflight(env, ip)
    preflight(env, ip)


if __name__ == "__main__":
    main()