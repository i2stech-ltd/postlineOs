from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from email.headerregistry import Address
from email.message import EmailMessage
from email.policy import SMTP
from email.utils import formatdate, make_msgid
from pathlib import Path
from stat import S_IMODE, S_ISDIR, S_ISREG, S_ISSOCK
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from engine.cloudflare_client import CloudflareAuth
from engine.direct_smtp import DeliveryBlocked, DeliveryRejected, DirectSMTP
from engine.pilot_dns import PilotDNSError, ensure_ptr, provision_dns, verify_mx
from engine.pilot_receipt import PilotReceiptError, wait_for_receipt

from .config import normalize_domain, normalize_mailbox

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
    "cloudflare_global_key": "",
    "cloudflare_email": "",
    "source_ip": "REPLACE_WITH_STATIC_PUBLIC_IPV4",
    "sender": "probe@notify.example.com",
    "inbound_mx": "mailbox-provider.example.net",
    "recipient": "controlled-inbox@example.net",
    "selector": "pilot",
    "imap_host": "imap.example.net",
    "imap_user": "controlled-inbox@example.net",
    "imap_password": "REPLACE_WITH_IMAP_APP_PASSWORD",
    "authserv_id": "mx.example.net",
    "mailbox": "INBOX",
    "dns_wait_seconds": 600,
    "receipt_wait_seconds": 120,
    "hetzner_server_id": "",
    "hetzner_token": "",
}


class PilotError(RuntimeError):
    pass


@dataclass(frozen=True, repr=False)
class PilotConfig:
    cloudflare_zone_id: str
    source_ip: str
    sender: str
    inbound_mx: str
    recipient: str
    imap_host: str
    imap_user: str
    imap_password: str
    authserv_id: str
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
            for key in ("sender", "recipient"):
                value = normalize_mailbox(getattr(self, key))
                if not re.fullmatch(
                    r"[a-zA-Z0-9_][a-zA-Z0-9._+\-]*", value.split("@")[0]
                ):
                    raise ValueError
                object.__setattr__(self, key, value)
            for key in ("imap_host", "inbound_mx", "authserv_id"):
                object.__setattr__(self, key, normalize_domain(getattr(self, key)))
            domain = self.sender.rsplit("@", 1)[1]
            ehlo = normalize_domain(f"mta.{domain}")
            if (
                domain == self.recipient.rsplit("@", 1)[1]
                or self.inbound_mx == ehlo
                or not re.fullmatch(r"[a-fA-F0-9]{32}", self.cloudflare_zone_id)
                or not self.imap_user
                or not self.imap_password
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
    content = _identity_env(config)
    current = _read_private(env)
    if current not in (_SANDBOX, content):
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
    if current != content:
        _replace_private(env, content)
    _command(
        "/usr/bin/systemctl",
        "restart",
        "sendpower-api.service",
        "sendpower-worker.service",
        timeout=45,
    )
    print(
        "Verified sender identity installed for SendPower. Customer sending remains disabled.",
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
            or _read_private(_CONFIG / "app.env")
            not in (_SANDBOX, _identity_env(config))
        ):
            raise PilotError(
                "Requires the unmodified managed SendPower sandbox with customer sending disabled"
            )
    except OSError:
        raise PilotError(
            "Run the managed SendPower sandbox installer before the mail pilot"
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
    support = _command("/usr/sbin/postconf", "-d", "-h", "smtp_bind_address_enforce")
    if support.stdout.strip() not in (b"yes", b"no"):
        raise PilotError("Installed Postfix cannot enforce the outbound IPv4 address")


def _message(config: PilotConfig, message_id: str) -> EmailMessage:
    message = EmailMessage(policy=SMTP)
    message["From"] = Address(addr_spec=config.sender)
    message["To"] = Address(addr_spec=config.recipient)
    message["Date"] = formatdate(usegmt=True)
    message["Message-ID"] = message_id
    message["Subject"] = "SendPower setup: delivery verification"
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
local_transport = discard:SendPower pilot does not deliver locally
relay_transport = discard:SendPower pilot does not relay
default_transport = discard:SendPower pilot permits only the controlled inbox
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
            verify_mx(
                sender_domain=config.domain,
                inbound_mx=config.inbound_mx,
                source_ip=config.source_ip,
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
    return hashlib.sha256(json.dumps(identity).encode("ascii")).hexdigest()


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
        except (ValueError, KeyError, TypeError):
            raise PilotError(
                "A prior attempt exists but does not match this inbox configuration; nothing was re-sent"
            ) from None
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

    engine = DirectSMTP(
        config.ehlo,
        config.source_ip,
        config.sender,
        config.selector,
        key_path,
        (config.recipient,),
        "postfix",
    )
    print(
        "Testing outbound TCP 25 from the configured IPv4 to the controlled inbox MX.",
        flush=True,
    )
    try:
        engine.probe_recipient(config.recipient, tcp_only=True)
    except OSError:
        raise PilotError(
            "TCP 25 preflight failed; verify the static IPv4 is assigned locally and the VPS provider permits outbound SMTP"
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
        inbound_mx=config.inbound_mx,
    )
    ensure_ptr(
        source_ip=config.source_ip,
        ehlo=config.ehlo,
        hetzner_server_id=config.hetzner_server_id,
        hetzner_token=config.hetzner_token,
    )
    message_id = make_msgid(domain=config.domain)
    print(
        "Waiting for MX, forward/reverse DNS, SPF, DKIM and DMARC to validate.",
        flush=True,
    )
    payload = _readiness(config, engine, _message(config, message_id))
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


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run a single SendPower mail-readiness test on a managed VPS"
    )
    parser.add_argument("config", nargs="?", type=Path)
    parser.add_argument(
        "--example",
        action="store_true",
        help="Print the pilot JSON shape without contacting providers",
    )
    args = parser.parse_args()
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
            f"SendPower: {error}. Customer sending remains disabled in the managed sandbox.",
            file=sys.stderr,
        )
        return 1
    except (OSError, KeyboardInterrupt):
        print(
            "SendPower: pilot interrupted or local I/O failed; no automatic re-send. Check the host journal.",
            file=sys.stderr,
        )
        return 1
    print(
        "Controlled inbox confirmed SPF, DKIM and DMARC alignment. Customer sending remains disabled."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
