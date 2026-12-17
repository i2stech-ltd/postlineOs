#!/usr/bin/env python3
"""Async-ish SMTP dispatcher for turnkey-mailer (stdlib only).

Features:
- Reads config.env + recipients.csv + templates/template.html
- Personalizes {{first_name}}, {{company}}, {{email}}, {{sender_name}}, {{unsubscribe_url}}
- Injects required headers (From/Reply-To/Message-ID/Date/List-Unsubscribe/List-Unsubscribe-Post)
- VERP return-path (bounce+token@bounces.<domain>) for bounce attribution
- MX-grouped sending, per-MX concurrency, global rate cap
- SQLite suppression/delivery tracking
- DRY_RUN mode for validation
- Preflight gate (PTR/DNS best-effort)

This is a pragmatic single-VPS dispatcher (no external deps). It uses threads for per-MX concurrency.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import csv
import queue
import random
import smtplib
import socket
import ssl
import subprocess
import sys
import time
import uuid
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from pathlib import Path

# Add both package and script paths so this works as `python engine/sender_worker.py`
# and as `python -m engine.sender_worker`.
_ENGINE_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _ENGINE_DIR.parent
for _p in (str(_ROOT_DIR), str(_ENGINE_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from engine.common import (
        ROOT,
        bounce_domain,
        build_message,
        db_connect,
        ensure_dirs,
        env_bool,
        env_int,
        from_address,
        get_public_ip,
        get_unsub_email,
        html_to_text,
        is_suppressed,
        load_env,
        log_line,
        mail_host,
        make_unsub_token,
        now_iso,
        record_delivery,
        render_template,
        reply_to_address,
        sending_domain,
        suppress,
    )
    from engine.branding import display_brand
except ImportError:
    from common import (
        ROOT,
        bounce_domain,
        build_message,
        db_connect,
        ensure_dirs,
        env_bool,
        env_int,
        from_address,
        get_public_ip,
        get_unsub_email,
        html_to_text,
        is_suppressed,
        load_env,
        log_line,
        mail_host,
        make_unsub_token,
        now_iso,
        record_delivery,
        render_template,
        reply_to_address,
        sending_domain,
        suppress,
    )
    from branding import display_brand


import re
import dns.resolver




def is_valid_email_syntax(email: str) -> bool:
    """Basic email syntax check using a regular expression."""
    if not re.match(r"(^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$)", email):
        return False
    return True


def is_deliverable_domain(domain: str, cache: dict) -> bool:
    """Check if a domain is likely to receive email.

    1. Checks for Null MX record (explicitly non-receiving).
    2. Checks for MX records.
    3. Falls back to checking for A/AAAA records.
    """
    domain = domain.lower().strip()
    if domain in cache:
        return cache[domain]

    try:
        # Check for Null MX record first (0 .)
        mx_answers = dns.resolver.resolve(domain, 'MX')
        if len(mx_answers) == 1 and mx_answers[0].preference == 0 and str(mx_answers[0].exchange) == '.':
            cache[domain] = False
            return False
        if mx_answers:
            cache[domain] = True
            return True
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        # No MX records found, proceed to A/AAAA fallback
        pass
    except Exception as e:
        # Other DNS errors during MX lookup are treated as a temporary failure
        print(f"[WARN] MX validation check failed for {domain}: {e}")
        cache[domain] = False # To be safe, treat as undeliverable
        return False

    # Fallback to A/AAAA record check
    try:
        # Check for A record
        dns.resolver.resolve(domain, 'A')
        cache[domain] = True
        return True
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        pass # No A record, try AAAA

    try:
        # Check for AAAA record
        dns.resolver.resolve(domain, 'AAAA')
        cache[domain] = True
        return True
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        pass # No AAAA record either

    # If all checks fail, the domain is considered undeliverable
    cache[domain] = False
    return False


def read_recipients_from_data(data_dir: Path) -> list[dict]:
    """Reads recipients from data/recipients.csv or data/recipients.txt.

    Falls back to project-root recipients files for convenience.
    """
    recipients = []
    candidates_csv = [data_dir / "recipients.csv", ROOT / "recipients.csv"]
    candidates_txt = [data_dir / "recipients.txt", ROOT / "recipients.txt"]
    csv_file = next((p for p in candidates_csv if p.exists()), candidates_csv[0])
    txt_file = next((p for p in candidates_txt if p.exists()), candidates_txt[0])

    if csv_file.exists():
        print(f"[INFO] Loading recipients from {csv_file}...")
        try:
            with open(csv_file, 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    if row.get("email", "").strip():
                        recipients.append(row)
            print(f"[INFO] Loaded {len(recipients)} recipients.")
        except Exception as e:
            print(f"[ERROR] Could not parse {csv_file}: {e}")
        return recipients

    if txt_file.exists():
        print(f"[INFO] Loading recipients from {txt_file}...")
        with open(txt_file, 'r', encoding='utf-8') as f:
            for line in f:
                email = line.strip()
                if email and "@" in email:
                    # For .txt files, we create a dictionary with just the email.
                    # The template engine will use default fallbacks for other variables.
                    recipients.append({"email": email})
        print(f"[INFO] Loaded {len(recipients)} recipients.")
        return recipients

    return recipients


def mx_lookup(domain: str, cache: dict) -> str:
    """Looks up the highest priority MX record for a domain."""
    domain = domain.lower().strip()
    if domain in cache:
        return cache[domain]
    host = domain  # Fallback to domain itself
    try:
        answers = dns.resolver.resolve(domain, 'MX')
        mxs = sorted([(r.preference, r.exchange.to_text().rstrip('.')) for r in answers])
        if mxs:
            host = mxs[0][1]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        # This is a common case for domains that don't receive email
        pass
    except Exception as e:
        # Log other DNS errors, but don't crash
        print(f"[WARN] MX lookup failed for {domain}: {e}")
    cache[domain] = host
    return host


def group_by_mx(recipients: list[dict], cache: dict) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = {}
    for r in recipients:
        email = r.get("email", "").strip()
        if "@" not in email:
            continue
        domain = email.split("@", 1)[1].lower()
        mx = mx_lookup(domain, cache)
        groups.setdefault(mx, []).append(r)
    return groups


def _tcp_connect(host: str, port: int, timeout: int = 5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def preflight_or_warn(env: dict, strict: bool = False) -> bool:
    ip = get_public_ip()
    mh = mail_host(env)
    sd = sending_domain(env)
    ok = True

    # L3/L4: outbound SMTP reachability (TCP/25). UDP is not used for SMTP delivery.
    if _tcp_connect("smtp.gmail.com", 25, timeout=5):
        print("[PREFLIGHT OK] Outbound TCP/25 reachable")
    else:
        print("[PREFLIGHT WARN] Outbound TCP/25 blocked/unreachable (critical for direct delivery)")
        ok = False

    # L7/DNS: PTR + forward-confirmed reverse DNS
    try:
        ptr = socket.gethostbyaddr(ip)[0]
        if ptr.lower() == mh.lower():
            print(f"[PREFLIGHT OK] PTR {ip} -> {ptr}")
        else:
            print(f"[PREFLIGHT WARN] PTR {ip} -> {ptr} (expected {mh})")
            ok = False
    except Exception as e:
        print(f"[PREFLIGHT WARN] PTR lookup failed: {e}")
        ok = False

    try:
        fwd = socket.gethostbyname(mh)
        if fwd == ip:
            print(f"[PREFLIGHT OK] Forward DNS {mh} -> {fwd}")
        else:
            print(f"[PREFLIGHT WARN] Forward DNS {mh} -> {fwd} (expected {ip})")
            ok = False
    except Exception as e:
        print(f"[PREFLIGHT WARN] Forward DNS lookup failed for {mh}: {e}")
        ok = False

    # DNS auth records
    for rtype, name in [("A", mh), ("MX", sd), ("TXT", sd), ("TXT", f"_dmarc.{sd}"), ("TXT", f"default._domainkey.{sd}"), ("MX", f"bounces.{sd}")]:
        try:
            dns.resolver.resolve(name, rtype)
            print(f"[PREFLIGHT OK] {rtype} {name} has records")
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            print(f"[PREFLIGHT WARN] {rtype} {name} has no visible record yet")
            ok = False
        except Exception as e:
            print(f"[PREFLIGHT INFO] DNS lookup for {rtype} {name} failed: {e}")

    if strict and not ok:
        return False
    return True





def send_one(env: dict, recipient: dict, html_template: str, conn, smtp_host: str, smtp_port: int, timeout: int, dry_run: bool, log_path: Path, validation_cache: dict, source_ip: str) -> tuple[bool, str]:
    to_email = recipient["email"].strip().lower()

    # --- Pre-send Validation Shield ---
    if not is_valid_email_syntax(to_email):
        log_line(log_path, f"INVALID_SYNTAX to={to_email}")
        suppress(conn, to_email, "invalid_syntax", "pre-send", "Invalid email format")
        return False, "invalid_syntax"

    domain = to_email.split('@', 1)[1]
    if not is_deliverable_domain(domain, validation_cache):
        log_line(log_path, f"UNDELIVERABLE to={to_email}")
        suppress(conn, to_email, "undeliverable_domain", "pre-send", "Domain is not configured to receive email")
        return False, "undeliverable_domain"
    # --- End Validation Shield ---

    if is_suppressed(conn, to_email):
        return False, "suppressed"

    msg, return_path, message_id = build_message(env, recipient, html_template, conn)

    if dry_run:
        record_delivery(conn, to_email, "dry_run", "validated", message_id)
        log_line(log_path, f"DRY_RUN to={to_email} return_path={return_path} msgid={message_id}")
        return True, "dry_run"

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=timeout, source_address=(source_ip, 0)) as smtp:
            smtp.ehlo(mail_host(env))
            # no STARTTLS to localhost postfix submission usually; safe if plain
            smtp.send_message(msg, from_addr=return_path, to_addrs=[to_email])
        record_delivery(conn, to_email, "sent", "ok", message_id)
        log_line(log_path, f"SENT to={to_email} msgid={message_id}")
        return True, "sent"
    except smtplib.SMTPRecipientsRefused as e:
        detail = str(e)
        # 5xx => suppress
        if any(code >= 500 for code, _ in (v if isinstance(v, tuple) else (500, b"") for v in e.recipients.values())):
            suppress(conn, to_email, "hard_bounce", "smtp", detail)
        record_delivery(conn, to_email, "rejected", detail, message_id)
        log_line(log_path, f"REJECTED to={to_email} detail={detail}")
        return False, "rejected"
    except (smtplib.SMTPServerDisconnected, smtplib.SMTPConnectError, smtplib.SMTPHeloError, socket.timeout) as e:
        record_delivery(conn, to_email, "deferred", str(e), message_id)
        log_line(log_path, f"DEFERRED to={to_email} detail={e}")
        return False, "deferred"
    except smtplib.SMTPResponseException as e:
        detail = f"{e.smtp_code} {e.smtp_error!r}"
        if 500 <= e.smtp_code < 600:
            suppress(conn, to_email, "hard_bounce", "smtp", detail)
            status = "bounced"
        else:
            status = "deferred"
        record_delivery(conn, to_email, status, detail, message_id)
        log_line(log_path, f"{status.upper()} to={to_email} detail={detail}")
        return False, status
    except Exception as e:
        record_delivery(conn, to_email, "error", str(e), message_id)
        log_line(log_path, f"ERROR to={to_email} detail={e}")
        return False, "error"


def worker_loop(env: dict, mx_host: str, recipients: list[dict], html_template: str, args, log_path: Path, rate_state: dict, ip_pool: list[str]):
    # one SQLite connection per worker thread
    conn = db_connect(env)
    sent_local = 0
    data_dir = Path(env.get("DATA_DIR", ROOT / "data"))
    validation_cache = {}  # Cache for MX record checks
    ip_index = 0

    for r in recipients:
        # This critical section handles rate limiting and decides if a rotation is needed.
        # The actual rotation (a blocking call) is done outside the lock.
        needs_provisioning = None
        while True:
            with rate_state["lock"]:
                # Lazy init of rotation state in the shared dictionary
                if "sends_since_rotation" not in rate_state:
                    s_path = data_dir / "sends_since_rotation.txt"
                    i_path = data_dir / "subdomain_index.txt"
                    rate_state["sends_since_rotation"] = int(s_path.read_text()) if s_path.exists() else 0
                    rate_state["subdomain_index"] = int(i_path.read_text()) if i_path.exists() else 1
                    rate_state["rotation_threshold"] = env_int(env, "SUBDOMAIN_ROTATION_THRESHOLD", 5000)
                    rate_state["subdomain_prefix"] = env.get("SUBDOMAIN_PREFIX", "sub")
                    rate_state["sends_path"] = s_path
                    rate_state["index_path"] = i_path

                # Check if rotation is needed
                if rate_state["sends_since_rotation"] >= rate_state["rotation_threshold"]:
                    rate_state["subdomain_index"] += 1
                    rate_state["sends_since_rotation"] = 0
                    new_subdomain = f"{rate_state['subdomain_prefix']}{rate_state['subdomain_index']}"
                    needs_provisioning = new_subdomain  # Signal to provision outside the lock
                    rate_state["index_path"].write_text(str(rate_state["subdomain_index"]))
                    rate_state["sends_path"].write_text("0")

                # Global rate limit
                now = time.time()
                if now - rate_state["window_start"] >= 3600:
                    rate_state["window_start"] = now
                    rate_state["sent_in_window"] = 0

                if rate_state["sent_in_window"] < rate_state["max_per_hour"]:
                    rate_state["sent_in_window"] += 1
                    rate_state["sends_since_rotation"] += 1
                    rate_state["sends_path"].write_text(str(rate_state["sends_since_rotation"]))
                    break  # Exit while loop, proceed to send
            time.sleep(1)  # Wait if rate limited

        # Provision new subdomain if needed (outside the lock to not block other threads)
        if needs_provisioning:
            log_line(log_path, f"PROVISIONING new subdomain: {needs_provisioning}")
            subprocess.run(["python3", "engine/cf_provisioner.py", "--subdomain", needs_provisioning], check=True)

        # Create a temporary env for this send with the correct, current subdomain
        local_env = env.copy()
        with rate_state["lock"]:
            current_subdomain = f"{rate_state['subdomain_prefix']}{rate_state['subdomain_index']}"
        local_env["SENDING_DOMAIN"] = f"{current_subdomain}.{env['ROOT_DOMAIN']}"

        source_ip = ip_pool[ip_index % len(ip_pool)]
        ip_index += 1

        ok, status = send_one(local_env, r, html_template, conn, args.smtp_host, args.smtp_port, args.timeout, args.dry_run, log_path, validation_cache, source_ip)
        if status == "deferred":
            time.sleep(args.defer_sleep)
        else:
            jitter = getattr(args, "jitter", 0.0) or 0.0
            delay = max(0.0, float(args.send_delay) + (random.uniform(0, jitter) if jitter > 0 else 0.0))
            time.sleep(delay)
        sent_local += 1
    conn.close()
    return mx_host, sent_local


def main():
    display_brand()
    ap = argparse.ArgumentParser(description="Turnkey mailer sender")
    ap.add_argument("--config", default=str(ROOT / "config.env"))
    ap.add_argument("--template", default=str(ROOT / "templates" / "template.html"))
    ap.add_argument("--smtp-host", default="127.0.0.1")
    ap.add_argument("--smtp-port", type=int, default=25)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--strict-preflight", action="store_true", help="fail if preflight checks fail")
    ap.add_argument("--no-strict-preflight", action="store_true", help="do not fail on preflight warnings")
    ap.add_argument("--send-delay", type=float, default=0.5, help="seconds between sends per worker")
    ap.add_argument("--defer-sleep", type=float, default=5.0, help="seconds to sleep after deferral")
    args = ap.parse_args()

    env = load_env(args.config)
    if args.dry_run:
        env["DRY_RUN"] = "true"
    dry_run = env_bool(env, "DRY_RUN", False) or args.dry_run

    data_dir, log_dir = ensure_dirs(env)
    log_path = log_dir / "sender.log"
    conn = db_connect(env)  # ensure schema exists

    html_template = Path(args.template).read_text(encoding="utf-8")
    recipients = read_recipients_from_data(data_dir)
    if not recipients:
        print("[ERROR] No recipients found in data/recipients.txt or data/recipients.csv.")
        sys.exit(2)

    max_per_hour = env_int(env, "MAX_PER_HOUR", 120)
    max_conc_per_mx = max(1, env_int(env, "MAX_CONCURRENCY_PER_MX", 2))
    max_workers = env_int(env, "MAX_WORKERS", 32)
    strict_preflight = env_bool(env, "STRICT_PREFLIGHT", False)
    if args.strict_preflight:
        strict_preflight = True
    if args.no_strict_preflight:
        strict_preflight = False
    args.send_delay = max(args.send_delay, float(env.get("MIN_SECONDS_BETWEEN_SENDS", args.send_delay) or args.send_delay))
    args.jitter = float(env.get("JITTER_SECONDS", "0") or 0)

    sending_ips_str = env.get("SENDING_IPS", "").strip()
    ip_pool = [ip.strip() for ip in sending_ips_str.split(',') if ip.strip()]
    if not ip_pool:
        public_ip = get_public_ip()
        if public_ip:
            ip_pool.append(public_ip)

    if not ip_pool:
        print("[ERROR] No sending IPs configured or discoverable. Please set SENDING_IPS in your config.env")
        sys.exit(1)

    print(f"Recipients: {len(recipients)} | IP Pool: {len(ip_pool)} | dry_run={dry_run} | max_per_hour={max_per_hour} | max_conc_per_mx={max_conc_per_mx} | max_workers={max_workers} | strict_preflight={strict_preflight}")

    # Preflight gate
    pre_ok = preflight_or_warn(env, strict=strict_preflight)
    if strict_preflight and not pre_ok:
        print("[ERROR] Preflight failed (strict mode). Fix DNS/PTR/port25/TLS before sending.")
        sys.exit(1)

    mx_cache: dict[str, str] = {}
    groups = group_by_mx(recipients, mx_cache)
    print(f"MX groups: {len(groups)}")
    for mx, items in sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        print(f"  - {mx}: {len(items)} recipients")

    rate_state = {"lock": __import__('threading').Lock(), "window_start": time.time(), "sent_in_window": 0, "max_per_hour": max_per_hour}

    # Dynamically adjust max_workers based on the number of MX groups and the per-MX concurrency limit.
    # This prevents creating more threads than necessary.
    effective_max_workers = max(1, min(max_workers, len(groups) * max_conc_per_mx))

    # process groups; per group use up to max_conc_per_mx workers by chunking
    futures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=effective_max_workers) as ex:
        for mx_host, recipient_group in groups.items():
            # chunk recipient_group into sub-groups of size max_conc_per_mx
            for i in range(0, len(recipient_group), max_conc_per_mx):
                chunk = recipient_group[i:i + max_conc_per_mx]
                fut = ex.submit(worker_loop, env, mx_host, chunk, html_template, args, log_path, rate_state, ip_pool)
                futures.append(fut)
        total = 0
        for fut in concurrent.futures.as_completed(futures):
            mx, count = fut.result()
            total += count
            log_line(log_path, f"WORKER_DONE mx={mx} processed={count}")
    conn.close()
    print(f"Done. Processed {total} recipients. Log: {log_path}")


if __name__ == "__main__":
    main()