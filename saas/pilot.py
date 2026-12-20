from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from email.headerregistry import Address
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate, make_msgid
from io import StringIO
from ipaddress import IPv4Address
from pathlib import Path
from stat import S_IMODE, S_ISDIR, S_ISREG, S_ISSOCK
from tempfile import TemporaryDirectory
from time import monotonic, sleep, time

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from engine.cloudflare_client import CloudflareAuth
from engine.direct_smtp import DeliveryBlocked, DeliveryRejected, DirectSMTP, probe_smtp
from engine.pilot_dns import (
    PilotDNSError,
    ensure_ptr,
    provision_dns,
    verify_mx,
    verify_send_only_domain,
)
from engine.pilot_receipt import PilotReceiptError, check_mailbox, wait_for_receipt

from .config import _canonical_origin, normalize_domain, normalize_mailbox

_BASE = Path("/opt/sendpower")
_CONFIG = Path("/etc/sendpower")
_SANDBOX = (
    b"SAAS_PUBLIC_ORIGIN=http://127.0.0.1:8000\n"
    b"SAAS_DB_PATH=/var/lib/sendpower/saas.sqlite3\n"
    b"SAAS_DELIVERY_TRANSPORT=postfix\n"
    b"SAAS_LIVE_SENDING=false\n"
)
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
_DEFAULT_UNITS = ("postfix.service", "postfix@.service")
_MASTER = """pickup   unix  n  -  n  60  1  pickup
cleanup  unix  n  -  n  -   1  cleanup
qmgr     unix  n  -  n  300 1  qmgr
rewrite  unix  y  -  n  -   1  trivial-rewrite
smtp     unix  y  -  n  -   1  smtp
bounce   unix  y  -  n  -   1  bounce
defer    unix  y  -  n  -   1  bounce
trace    unix  y  -  n  -   1  bounce
tlsmgr   unix  -  -  n  1000? 1 tlsmgr
error    unix  -  -  n  -   1  error
retry    unix  -  -  n  -   1  error
discard  unix  -  -  n  -   1  discard
showq    unix  n  -  n  -   1  showq
"""
_EXAMPLE = {
    "cloudflare_zone_id": "REPLACE_WITH_ZONE_ID",
    "cloudflare_token": "REPLACE_WITH_ZONE_SCOPED_TOKEN",
    "source_ip": "REPLACE_WITH_STATIC_PUBLIC_IPV4",
    "sender": "probe@notify.example.com",
    "recipient": "consenting-tester@example.net",
}


class PilotError(RuntimeError):
    pass


@dataclass(frozen=True, repr=False)
class PilotConfig:
    cloudflare_zone_id: str
    source_ip: str
    sender: str
    recipient: str
    inbound_mx: str = ""
    imap_host: str = ""
    imap_user: str = ""
    imap_password: str = ""
    authserv_id: str = ""
    cloudflare_token: str = ""
    cloudflare_global_key: str = ""
    cloudflare_email: str = ""
    selector: str = "pilot"
    mailbox: str = "INBOX"
    dns_wait_seconds: int = 600
    receipt_wait_seconds: int = 120
    hetzner_server_id: str = ""
    hetzner_token: str = ""
    domain: str = field(init=False)
    ehlo: str = field(init=False)

    def __post_init__(self) -> None:
        try:
            CloudflareAuth(
                self.cloudflare_token, self.cloudflare_global_key, self.cloudflare_email
            )
        except ValueError as error:
            raise PilotError(str(error)) from None
        try:
            recipient = normalize_mailbox(self.recipient)
        except (ValueError, AttributeError, TypeError):
            raise PilotError(
                "The one-shot pilot requires exactly one plain email address in recipient"
            ) from None
        try:
            for key, value in (
                ("sender", normalize_mailbox(self.sender)),
                ("recipient", recipient),
            ):
                if not re.fullmatch(
                    r"[a-zA-Z0-9_][a-zA-Z0-9._+\-]*", value.split("@")[0]
                ):
                    raise ValueError
                object.__setattr__(self, key, value)
            imap = (self.imap_host, self.imap_user, self.imap_password, self.authserv_id)
            if any(not isinstance(value, str) for value in imap):
                raise ValueError
            if any(imap) and (not all(imap) or not self.inbound_mx):
                raise PilotError(
                    "Automatic receipt verification requires imap_host, imap_user, "
                    "imap_password, authserv_id and inbound_mx; omit the IMAP fields for manual confirmation"
                )
            for key in ("imap_host", "inbound_mx", "authserv_id"):
                value = getattr(self, key)
                if value != "":
                    object.__setattr__(self, key, normalize_domain(value))
            domain = self.sender.rsplit("@", 1)[1]
            ehlo = normalize_domain(f"mta.{domain}")
            if (
                domain == self.recipient.rsplit("@", 1)[1]
                or self.inbound_mx == ehlo
                or not re.fullmatch(r"[a-fA-F0-9]{32}", self.cloudflare_zone_id)
                or any(
                    not value.isascii()
                    or len(value) > 1024
                    or any(not " " <= c <= "~" for c in value)
                    for value in (self.imap_user, self.imap_password)
                )
                or not re.fullmatch(r"[A-Za-z0-9._/-]{1,128}", self.mailbox)
                or type(self.dns_wait_seconds) is not int
                or not 1 <= self.dns_wait_seconds <= 900
                or type(self.receipt_wait_seconds) is not int
                or not 5 <= self.receipt_wait_seconds <= 300
                or bool(self.hetzner_server_id) != bool(self.hetzner_token)
                or (
                    self.hetzner_server_id
                    and not re.fullmatch(r"[1-9][0-9]{0,19}", self.hetzner_server_id)
                )
                or (
                    self.hetzner_token
                    and not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", self.hetzner_token)
                )
            ):
                raise ValueError
            engine = DirectSMTP(
                ehlo,
                self.source_ip,
                self.sender,
                self.selector,
                _CONFIG / "unused",
                (self.recipient,),
            )
        except (ValueError, AttributeError, TypeError, DeliveryBlocked):
            raise PilotError(
                "Invalid pilot configuration; check the mail identities, credentials and time limits"
            ) from None
        object.__setattr__(self, "source_ip", engine.source_ip)
        object.__setattr__(self, "selector", engine.selector)
        object.__setattr__(self, "domain", domain)
        object.__setattr__(self, "ehlo", ehlo)

    @property
    def manual_receipt(self) -> bool:
        return not self.imap_host


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _read_private(
    path: Path, limit: int = 16_384, *, group: int | None = None
) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (
            not S_ISREG(info.st_mode)
            or info.st_uid != 0
            or S_IMODE(info.st_mode) != (0o600 if group is None else 0o640)
            or (group is not None and info.st_gid != group)
            or info.st_nlink != 1
        ):
            raise PilotError(
                "A private configuration or key file has unsafe permissions"
            )
        content = file.read(limit + 1)
    if len(content) > limit:
        raise PilotError("A private configuration or state file is too large")
    return content


def _config(path: Path) -> PilotConfig:
    if not path.is_absolute():
        raise PilotError("Supply an absolute path to a root-owned 0600 pilot JSON file")
    try:
        obj = json.loads(_read_private(path), object_pairs_hook=_unique_object)
        if not isinstance(obj, dict) or {"domain", "ehlo"} & obj.keys():
            raise ValueError
        return PilotConfig(**obj)
    except (OSError, ValueError, TypeError, RecursionError):
        raise PilotError(
            "Cannot read pilot configuration; use the keys shown by --example and root-owned mode 0600"
        ) from None


def _write_once(path: Path, content: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(content)
        file.flush()
        os.fsync(file.fileno())
    _sync_directory(path.parent)


def _sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _key(path: Path) -> str:
    try:
        try:
            pem = _read_private(path)
        except FileNotFoundError:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            pem = key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            _write_once(path, pem)
        private = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(private, rsa.RSAPrivateKey) or private.key_size != 2048:
            raise ValueError
        der = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode("ascii")
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
        raise PilotError(
            "Unable to create or use the private 2048-bit pilot DKIM key"
        ) from None


def _command(
    *args: str, data: bytes | None = None, check: bool = True, timeout: int = 15
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            args,
            input=data,
            stdin=subprocess.DEVNULL if data is None else None,
            env=_ENV,
            capture_output=True,
            check=check,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        raise PilotError(
            f"Local {Path(args[0]).name} operation failed; check the host journal"
        ) from None


def _identity_env(config: PilotConfig) -> bytes:
    return _SANDBOX + (
        f"SAAS_LIVE_DOMAINS={config.domain}\n"
        f"SAAS_DIRECT_EHLO={config.ehlo}\n"
        f"SAAS_DIRECT_SOURCE_IP={config.source_ip}\n"
        f"SAAS_DIRECT_SENDER={config.sender}\n"
        f"SAAS_DIRECT_DKIM_SELECTOR={config.selector}\n"
        f"SAAS_DIRECT_DKIM_KEY_FILE={_BASE / 'sender.dkim.pem'}\n"
        f"SAAS_DIRECT_RECIPIENTS={config.recipient}\n"
    ).encode("ascii")


def _sandbox_environment(current: bytes) -> bytes:
    origin_key = b"SAAS_PUBLIC_ORIGIN="
    proxy_key = b"SAAS_TRUST_LOOPBACK_PROXY="
    lines = current.splitlines(keepends=True)
    origins = [line for line in lines if line.startswith(origin_key)]
    proxies = [line for line in lines if line.startswith(proxy_key)]
    if len(origins) == 1 and proxies == [proxy_key + b"true\n"]:
        origin = re.fullmatch(rb"SAAS_PUBLIC_ORIGIN=https://([a-z0-9.-]+)\n", origins[0])
        if origin:
            hostname = origin[1].decode("ascii")
            try:
                url = f"https://{hostname}"
                if (
                    "." in hostname
                    and not hostname.rsplit(".", 1)[-1].isdigit()
                    and _canonical_origin(url) == url
                ):
                    return _SANDBOX.splitlines(keepends=True)[0] + b"".join(
                        line for line in lines if not line.startswith((origin_key, proxy_key))
                    )
            except ValueError:
                pass
    return current


def _replace_private(path: Path, content: bytes, *, group: int | None = None) -> None:
    with TemporaryDirectory(prefix=".sender-", dir=path.parent) as directory:
        temp = Path(directory) / "file"
        _write_once(temp, content)
        if group is not None:
            os.chown(temp, 0, group)
            temp.chmod(0o640)
        os.replace(temp, path)
        _sync_directory(path.parent)


def _service_gid() -> int:
    import grp

    try:
        return grp.getgrnam("sendpower").gr_gid
    except KeyError:
        raise PilotError("The managed sendpower service group is missing") from None


def _install_identity(
    config: PilotConfig, key_path: Path, verified_digest: str
) -> None:
    pem = _read_private(key_path)
    if hashlib.sha256(pem).hexdigest() != verified_digest:
        raise PilotError("The DKIM key no longer matches the verified pilot attempt")
    env = _CONFIG / "app.env"
    identity = _identity_env(config)
    current = _read_private(env)
    sandbox = _sandbox_environment(current)
    if sandbox not in (_SANDBOX, identity):
        raise PilotError(
            "The managed application environment was modified; no identity was installed"
        )

    group = _service_gid()
    destination = _BASE / "sender.dkim.pem"
    try:
        installed = _read_private(destination, group=group)
    except FileNotFoundError:
        _replace_private(destination, pem, group=group)
    else:
        if installed != pem:
            raise PilotError("An unrelated DKIM key exists at the managed key path")
    if sandbox == _SANDBOX:
        _replace_private(env, current + identity[len(_SANDBOX):])
    _command(
        "/usr/bin/systemctl",
        "restart",
        "sendpower-api.service",
        "sendpower-worker.service",
        timeout=45,
    )
    print(
        "Verified sender identity installed for PostLineOs. Customer sending remains disabled.",
        flush=True,
    )


def _sandbox(config: PilotConfig) -> None:
    try:
        base = _BASE.lstat()
        directory = _CONFIG.lstat()
        if (
            not S_ISDIR(base.st_mode)
            or base.st_uid != 0
            or S_IMODE(base.st_mode) != 0o755
            or not _BASE.joinpath(".installed").is_file()
            or not _BASE.joinpath(".postfix-sandbox").is_file()
            or not S_ISDIR(directory.st_mode)
            or directory.st_uid != 0
            or S_IMODE(directory.st_mode) != 0o700
            or _sandbox_environment(_read_private(_CONFIG / "app.env"))
            not in (_SANDBOX, _identity_env(config))
        ):
            raise PilotError(
                "Requires the unmodified managed PostLineOs sandbox with customer sending disabled"
            )
    except OSError:
        raise PilotError(
            "Run the managed PostLineOs sandbox installer before the mail pilot"
        ) from None
    for unit in _DEFAULT_UNITS:
        status = _command("/usr/bin/systemctl", "is-enabled", unit, check=False)
        if status.stdout.strip() != b"masked":
            raise PilotError("The default Postfix units must remain masked")
    status = _command("/usr/sbin/postfix", "status", check=False)
    if status.returncode == 0:
        raise PilotError(
            "The default Postfix instance is running; no pilot changes were made"
        )
    if not config.manual_receipt:
        support = _command("/usr/sbin/postconf", "-d", "-h", "smtp_bind_address_enforce")
        if support.stdout.strip() not in (b"yes", b"no"):
            raise PilotError("Installed Postfix cannot enforce the outbound IPv4 address")


def _message(config: PilotConfig, message_id: str) -> EmailMessage:
    message = EmailMessage(policy=SMTP)
    message["From"] = Address(addr_spec=config.sender)
    message["To"] = Address(addr_spec=config.recipient)
    message["Date"] = formatdate(usegmt=True)
    message["Message-ID"] = message_id
    message["Subject"] = "PostLineOs setup: delivery verification"
    message.set_content(
        "One setup message to verify this VPS and its sender authentication.",
        cte="quoted-printable",
    )
    return message


def _write_mta(directory: Path, config: PilotConfig, mx: str, target: str) -> None:
    directory.chmod(0o755)
    (directory / "queue").mkdir(mode=0o755)
    (directory / "queue").chmod(0o755)
    transport = directory / "transport"
    address = re.escape(config.recipient).replace(r"\-", "-")
    transport.write_text(f"/^{address}$/i smtp:[{target}]:25\n", encoding="ascii")
    main = directory / "main.cf"
    main.write_text(
        f"""compatibility_level = 3.6
queue_directory = {directory}/queue
data_directory = {directory}/data
syslog_name = sendpower-pilot
myhostname = {config.ehlo}
mydomain = {config.domain}
myorigin = $mydomain
mydestination =
alias_maps =
alias_database =
relay_domains =
relayhost =
inet_interfaces = loopback-only
inet_protocols = ipv4
authorized_submit_users = root
authorized_flush_users = root
authorized_mailq_users = root
mynetworks = 127.0.0.1/32
smtpd_relay_restrictions = reject
multi_instance_directories =
transport_maps = regexp:{transport}
local_transport = discard:PostLineOs pilot does not deliver locally
relay_transport = discard:PostLineOs pilot does not relay
default_transport = discard:PostLineOs pilot permits only the controlled inbox
smtp_bind_address = {config.source_ip}
smtp_bind_address_enforce = yes
smtp_helo_name = {config.ehlo}
smtp_dns_support_level = disabled
smtp_tls_security_level = verify
smtp_tls_verify_cert_match = {mx}
smtp_tls_servername = {mx}
smtp_tls_mandatory_protocols = >=TLSv1.2
smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt
smtp_connect_timeout = 10s
smtp_helo_timeout = 10s
smtp_starttls_timeout = 10s
smtp_mail_timeout = 10s
smtp_rcpt_timeout = 10s
smtp_data_init_timeout = 10s
smtp_data_xfer_timeout = 10s
smtp_data_done_timeout = 10s
maximal_queue_lifetime = 0s
bounce_queue_lifetime = 0s
notify_classes =
delay_warning_time = 0h
allow_percent_hack = no
swap_bangpath = no
append_dot_mydomain = no
local_header_rewrite_clients =
remote_header_rewrite_domain =
smtputf8_enable = no
message_size_limit = 32768
""",
        encoding="ascii",
    )
    master = directory / "master.cf"
    master.write_text(_MASTER, encoding="ascii")
    for file in (main, master, transport):
        file.chmod(0o644)


@contextmanager
def _mta(config: PilotConfig, mx: str, target: str) -> Iterator[Path]:
    with TemporaryDirectory(prefix="sendpower-pilot-", dir="/run") as tmp:
        directory = Path(tmp)
        _write_mta(directory, config, mx, target)
        location = str(directory)
        _command("/usr/sbin/postfix", "-c", location, "check")
        unit = f"{directory.name}.service"
        try:
            _command(
                "/usr/bin/systemd-run",
                "--quiet",
                "--collect",
                f"--unit={unit}",
                "--property=Type=exec",
                "--property=RuntimeMaxSec=90s",
                "--property=TimeoutStopSec=5s",
                "--property=KillMode=control-group",
                "/usr/sbin/postfix",
                "-c",
                location,
                "start-fg",
            )
            pickup = directory / "queue" / "public" / "pickup"
            deadline = monotonic() + 12
            while True:
                try:
                    if S_ISSOCK(pickup.stat().st_mode):
                        _command("/usr/bin/systemctl", "is-active", "--quiet", unit)
                        break
                except FileNotFoundError:
                    pass
                if monotonic() >= deadline:
                    raise PilotError(
                        "The isolated Postfix instance did not become ready"
                    )
                sleep(0.25)
            yield directory
        finally:
            stopped = _command("/usr/bin/systemctl", "stop", unit, check=False)
            if (
                stopped.returncode
                and _command(
                    "/usr/bin/systemctl", "is-active", "--quiet", unit, check=False
                ).returncode
                == 0
            ):
                raise PilotError(
                    "Isolated Postfix stop failed; systemd will enforce its runtime limit"
                )


def _readiness(config: PilotConfig, engine: DirectSMTP, message: EmailMessage) -> bytes:
    deadline = monotonic() + config.dns_wait_seconds
    while True:
        try:
            if config.inbound_mx:
                verify_mx(
                    sender_domain=config.domain,
                    inbound_mx=config.inbound_mx,
                    source_ip=config.source_ip,
                )
            else:
                verify_send_only_domain(
                    sender_domain=config.domain, source_ip=config.source_ip
                )
            return engine.signed_message(
                message, sender=config.sender, recipient=config.recipient
            )
        except (PilotDNSError, DeliveryBlocked, DeliveryRejected) as error:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise PilotError(f"DNS did not become ready: {error}") from None
            sleep(min(5, remaining))


def _identity(config: PilotConfig) -> str:
    identity = (
        config.sender,
        config.recipient,
        config.source_ip,
        config.selector,
        config.imap_host,
        config.imap_user,
        config.mailbox,
        config.authserv_id,
    )
    if config.manual_receipt:
        identity = ("manual", *identity[:4], config.inbound_mx)
    return hashlib.sha256(json.dumps(identity).encode("ascii")).hexdigest()


def _manual_status(
    config: PilotConfig,
    message_id: str,
    outcome: object,
    smtp_code: object = None,
    reason: str = "",
) -> None:
    if outcome == "accepted":
        print(
            f"Receiving SMTP server accepted {message_id} for {config.recipient}. "
            "Inbox delivery is unverified; ask the tester to check Inbox and Spam. No message will be retried.",
            flush=True,
        )
    elif outcome == "not_accepted":
        status = "SMTP did not accept"
        code = ""
        if type(smtp_code) is int and 200 <= smtp_code <= 599:
            code = f" (SMTP {smtp_code})"
            if 400 <= smtp_code <= 499:
                status = "SMTP temporarily refused"
        detail = f": {reason}" if reason else ""
        raise PilotError(f"{status} {message_id}{code}{detail}; nothing will be retried")
    elif outcome == "unknown":
        raise _unknown_acceptance(message_id)
    else:
        raise PilotError(
            "The pilot attempt has an invalid SMTP outcome; nothing will be retried"
        )


def _unknown_acceptance(message_id: str) -> PilotError:
    return PilotError(
        f"SMTP acceptance of {message_id} is unknown; check Inbox and Spam. Nothing will be retried"
    )


def _submit_manual_pilot(
    config: PilotConfig,
    engine: DirectSMTP,
    marker: Path,
    identity: str,
    message: EmailMessage,
    message_id: str,
) -> None:
    state: dict[str, str | int] = {
        "identity": identity,
        "message_id": message_id,
        "smtp_outcome": "unknown",
    }
    _write_once(marker, json.dumps(state).encode("ascii"))
    print(f"Attempting one SMTP submission ({message_id}).", flush=True)
    reason = ""
    try:
        engine.send(message, sender=config.sender, recipient=config.recipient)
    except (DeliveryBlocked, DeliveryRejected) as error:
        state["smtp_outcome"] = "not_accepted"
        if isinstance(error, DeliveryRejected) and error.smtp_code is not None:
            state["smtp_code"] = error.smtp_code
        reason = str(error)
    except OSError:
        raise _unknown_acceptance(message_id) from None
    else:
        state["smtp_outcome"] = "accepted"
    _replace_private(marker, json.dumps(state).encode("ascii"))
    _manual_status(config, message_id, state["smtp_outcome"], state.get("smtp_code"), reason)


def _receipt(config: PilotConfig, message_id: str) -> None:
    wait_for_receipt(
        host=config.imap_host,
        user=config.imap_user,
        password=config.imap_password,
        mailbox=config.mailbox,
        message_id=message_id,
        sender=config.sender,
        recipient=config.recipient,
        selector=config.selector,
        authserv_id=config.authserv_id,
        wait_seconds=config.receipt_wait_seconds,
    )


def run_pilot(config: PilotConfig) -> None:
    _sandbox(config)
    marker = _CONFIG / "pilot-attempt.json"
    key_path = _CONFIG / f"pilot-{config.selector}.{config.domain}.pem"
    identity = _identity(config)
    try:
        prior = _read_private(marker)
    except FileNotFoundError:
        prior = None
    if prior is not None:
        try:
            old = json.loads(prior)
            message_id = old["message_id"]
            if (
                old["identity"] != identity
                or not isinstance(message_id, str)
                or not re.fullmatch(
                    r"<[0-9.]+@" + re.escape(config.domain) + r">", message_id
                )
            ):
                raise ValueError
        except (ValueError, KeyError, TypeError, RecursionError):
            raise PilotError(
                "A prior attempt exists but does not match this inbox configuration; nothing was re-sent"
            ) from None
        if config.manual_receipt:
            _manual_status(
                config, message_id, old.get("smtp_outcome"), old.get("smtp_code")
            )
            return
        print(
            "Checking the existing attempt only; no new message will be sent.",
            flush=True,
        )
        _receipt(config, message_id)
        verified_digest = old.get("dkim_sha256")
        if verified_digest is None:
            print(
                "This older pilot attempt did not record the DKIM key; no runtime identity was installed.",
                flush=True,
            )
            return
        if not isinstance(verified_digest, str) or not re.fullmatch(
            r"[a-f0-9]{64}", verified_digest
        ):
            raise PilotError("The pilot attempt has an invalid DKIM fingerprint")
        _install_identity(config, key_path, verified_digest)
        return

    if not config.manual_receipt:
        print("Checking read-only access to the controlled inbox.", flush=True)
        check_mailbox(
            host=config.imap_host,
            user=config.imap_user,
            password=config.imap_password,
            mailbox=config.mailbox,
        )
    engine = DirectSMTP(
        config.ehlo,
        config.source_ip,
        config.sender,
        config.selector,
        key_path,
        (config.recipient,),
        "direct" if config.manual_receipt else "postfix",
    )
    if config.manual_receipt:
        print("Checking verified SMTP STARTTLS before configuring sender DNS.", flush=True)
        try:
            engine.probe_recipient(config.recipient)
        except (DeliveryBlocked, DeliveryRejected) as error:
            raise PilotError(f"SMTP STARTTLS preflight failed: {error}") from None
        except OSError:
            raise PilotError("SMTP STARTTLS preflight failed; check the VPS mail route") from None
    else:
        print(
            "Testing outbound TCP 25 from the configured IPv4 to the controlled inbox MX.",
            flush=True,
        )
        try:
            engine.probe_recipient(config.recipient, tcp_only=True)
        except (OSError, DeliveryRejected):
            raise PilotError(
                "TCP 25 preflight failed; verify the static IPv4 is assigned locally, "
                "the destination MX resolves, and the VPS provider permits outbound SMTP"
            ) from None
    print(
        "Preparing dedicated Cloudflare DNS and checking the provider PTR.", flush=True
    )
    dkim_txt = _key(key_path)
    key_digest = hashlib.sha256(_read_private(key_path)).hexdigest()
    provision_dns(
        zone_id=config.cloudflare_zone_id,
        cf_token=config.cloudflare_token,
        cf_global_key=config.cloudflare_global_key,
        cf_email=config.cloudflare_email,
        sender_domain=config.domain,
        ehlo=config.ehlo,
        source_ip=config.source_ip,
        selector=config.selector,
        dkim_txt=dkim_txt,
        inbound_mx=config.inbound_mx or None,
    )
    ensure_ptr(
        source_ip=config.source_ip,
        ehlo=config.ehlo,
        hetzner_server_id=config.hetzner_server_id,
        hetzner_token=config.hetzner_token,
    )
    message_id = make_msgid(domain=config.domain)
    message = _message(config, message_id)
    mx_label = "MX, " if config.inbound_mx else ""
    print(
        f"Waiting for {mx_label}forward/reverse DNS, SPF, DKIM and DMARC to validate.",
        flush=True,
    )
    payload = _readiness(config, engine, message)
    if config.manual_receipt:
        _submit_manual_pilot(config, engine, marker, identity, message, message_id)
        return
    mx, target = engine.probe_recipient(config.recipient)
    with _mta(config, mx, target) as directory:
        _write_once(
            marker,
            json.dumps(
                {
                    "identity": identity,
                    "message_id": message_id,
                    "dkim_sha256": key_digest,
                }
            ).encode("ascii"),
        )
        _command(
            "/usr/sbin/sendmail",
            "-C",
            str(directory),
            "-G",
            "-i",
            "-N",
            "never",
            "-f",
            config.sender,
            "--",
            config.recipient,
            data=payload,
        )
        print(
            f"One message handed to local Postfix ({message_id}); checking the controlled inbox.",
            flush=True,
        )
        _receipt(config, message_id)
    _install_identity(config, key_path, key_digest)


def _read_report_file(path: Path, limit: int) -> str:
    if not path.is_file():
        raise ValueError("Transport report inputs must be regular files")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Transport report input exceeds {limit // (1024 * 1024)} MiB")
    return data.decode("utf-8-sig")


def _transport_report(
    contacts: Path, probes: Path, *, source_ip: str, ehlo: str
) -> dict[str, object]:
    source_ip = str(IPv4Address(source_ip))
    ehlo = normalize_domain(ehlo)
    now = int(time())
    observations: dict[str, tuple[int, str, str | None, str | None]] = {}
    for line in _read_report_file(probes, 4 * 1024 * 1024).splitlines():
        if not line.strip():
            continue
        entry = json.loads(line, object_pairs_hook=_unique_object)
        if not isinstance(entry, dict):
            raise ValueError("Expected one --check-smtp JSON object per line")
        if entry.get("source_ip") != source_ip or entry.get("ehlo") != ehlo:
            continue
        checked_at = entry.get("checked_at")
        if type(checked_at) is not int or not now - 86400 <= checked_at <= now:
            continue
        domain, stage = entry.get("domain"), entry.get("stage")
        if not isinstance(domain, str) or not isinstance(stage, str) or not re.fullmatch(
            r"[a-z_]{1,40}", stage
        ):
            raise ValueError("Invalid domain or stage in --check-smtp result")
        domain = normalize_domain(domain)
        mx, target = entry.get("mx"), entry.get("target")
        if (
            (mx is not None and not isinstance(mx, str))
            or (target is not None and not isinstance(target, str))
            or (stage == "verified" and (mx is None or target is None))
        ):
            raise ValueError("Invalid MX route in --check-smtp result")
        if domain not in observations or checked_at >= observations[domain][0]:
            observations[domain] = (
                checked_at,
                stage,
                normalize_domain(mx) if mx is not None else None,
                str(IPv4Address(target)) if target is not None else None,
            )

    reader = csv.reader(
        StringIO(_read_report_file(contacts, 32 * 1024 * 1024), newline=""), strict=True
    )
    headers = next(reader, [])
    columns = [index for index, name in enumerate(headers) if name.strip().lower() == "email"]
    if len(columns) != 1:
        raise ValueError("Contacts CSV must have exactly one email column")
    counts: dict[str, int] = {}
    invalid_rows = 0
    for index, row in enumerate(reader, start=1):
        if index > 100_000:
            raise ValueError("Contacts CSV exceeds 100,000 rows")
        if len(row) != len(headers):
            invalid_rows += 1
            continue
        try:
            domain = normalize_mailbox(row[columns[0]].strip()).rsplit("@", 1)[1]
        except ValueError:
            invalid_rows += 1
            continue
        counts[domain] = counts.get(domain, 0) + 1

    groups: dict[str, list[dict[str, object]]] = {
        "tls_verified": [],
        "not_verified": [],
        "not_checked": [],
    }
    for domain, rows in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        checked_at, stage, mx, target = observations.get(domain, (None, None, None, None))
        if stage is None:
            status = "not_checked"
        else:
            status = "tls_verified" if stage == "verified" else "not_verified"
        groups[status].append({
            "domain": domain,
            "rows": rows,
            "status": status,
            "stage": stage,
            "checked_at": checked_at,
            "mx": mx,
            "target": target,
        })
    return {
        "source_ip": source_ip,
        "ehlo": ehlo,
        "invalid_rows": invalid_rows,
        "domains": [entry for group in groups.values() for entry in group],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Configure sender DNS and attempt one PostLineOs test message on a managed VPS",
        epilog="Without IMAP fields the tester checks receipt manually. "
        "For a send-only test, omit inbound_mx; this does not configure replies.",
    )
    parser.add_argument("config", nargs="?", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--example",
        action="store_true",
        help="Print the manual pilot JSON shape without contacting providers",
    )
    mode.add_argument(
        "--check-smtp",
        metavar="DOMAIN",
        help="Probe the pilot's selected IPv4 MX route and verify STARTTLS without sending",
    )
    mode.add_argument(
        "--report-transport",
        type=Path,
        metavar="CONTACTS_CSV",
        help="Group up to 100,000 contact rows by domain using saved TLS probe results, offline",
    )
    parser.add_argument(
        "--probe-results",
        type=Path,
        metavar="JSONL",
        help="Saved --check-smtp output for --report-transport",
    )
    parser.add_argument("--source-ip", metavar="IPV4", help="Source IPv4 for the probe or report")
    parser.add_argument("--ehlo", metavar="HOSTNAME", help="SMTP hostname for the probe or report")
    args = parser.parse_args()
    if args.report_transport is not None:
        if (
            args.config is not None
            or not args.source_ip
            or not args.ehlo
            or args.probe_results is None
        ):
            parser.error(
                "--report-transport requires --probe-results, --source-ip, and --ehlo, "
                "not a pilot JSON file"
            )
        try:
            report = _transport_report(
                args.report_transport,
                args.probe_results,
                source_ip=args.source_ip,
                ehlo=args.ehlo,
            )
        except (ValueError, csv.Error, RecursionError) as error:
            parser.error(str(error))
        except OSError:
            parser.error("Could not read the contacts CSV or the saved probe results")
        print(json.dumps(report, sort_keys=True))
        return 0
    if args.probe_results is not None:
        parser.error("--probe-results is only for --report-transport")
    if args.check_smtp is not None:
        if args.config is not None or not args.source_ip or not args.ehlo:
            parser.error("--check-smtp requires --source-ip and --ehlo, not a pilot JSON file")
        try:
            result = probe_smtp(args.check_smtp, source_ip=args.source_ip, ehlo=args.ehlo)
        except ValueError as error:
            parser.error(str(error))
        print(json.dumps(asdict(result) | {
            "source_ip": args.source_ip,
            "ehlo": args.ehlo.lower().removesuffix("."),
            "checked_at": int(time()),
        }, sort_keys=True))
        return 0 if result.stage == "verified" else 1
    if args.source_ip is not None or args.ehlo is not None:
        parser.error("--source-ip and --ehlo are only for --check-smtp or --report-transport")
    if args.example and args.config is None:
        print(json.dumps(_EXAMPLE, indent=2))
        return 0
    if args.config is None or args.example:
        parser.error("supply one absolute configuration path, or --example")
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("pilot setup must run as root on the managed Linux VPS")
    import fcntl

    os.umask(0o077)
    try:
        config = _config(args.config)
        _sandbox(config)
        fd = os.open(
            _CONFIG / ".pilot.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600
        )
        with os.fdopen(fd, "rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise PilotError("Another mail pilot is running") from None
            run_pilot(config)
    except (
        PilotError,
        PilotDNSError,
        PilotReceiptError,
        DeliveryBlocked,
        DeliveryRejected,
    ) as error:
        print(
            f"PostLineOs: {error}. Customer sending remains disabled in the managed sandbox.",
            file=sys.stderr,
        )
        return 1
    except (OSError, KeyboardInterrupt):
        print(
            "PostLineOs: pilot interrupted or local I/O failed; no automatic re-send. Check the host journal.",
            file=sys.stderr,
        )
        return 1
    if config.manual_receipt:
        print("No sender identity was installed. Customer sending remains disabled.")
    else:
        print(
            "Controlled inbox confirmed SPF, DKIM and DMARC alignment. Customer sending remains disabled."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
