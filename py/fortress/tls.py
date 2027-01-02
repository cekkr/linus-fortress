import os
import re
import shutil
import stat
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional

from fastapi import HTTPException

from fortress.routing import validate_domain
from fortress.system import run_command


LE_LIVE_DIR = "/etc/letsencrypt/live"
CERT_NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}")
# Certbot plugins that share the --dns-NAME-credentials and --dns-NAME-propagation-seconds options.
DNS_PLUGINS = (
    "cloudflare", "digitalocean", "dnsimple", "dnsmadeeasy", "gehirn", "google", "linode", "luadns", "nsone",
    "ovh", "rfc2136", "sakuracloud",
)


@dataclass(frozen=True)
class DnsChallenge:
    """DNS provider chosen by the host operator. API requests can only ask to use it."""

    plugin: Optional[str] = None
    credentials: Optional[str] = None
    propagation_seconds: int = 60

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "DnsChallenge":
        seconds = env.get("FORTRESS_ACME_DNS_PROPAGATION_SECONDS") or "60"
        return cls(
            env.get("FORTRESS_ACME_DNS_PLUGIN") or None,
            env.get("FORTRESS_ACME_DNS_CREDENTIALS") or None,
            int(seconds) if seconds.isascii() and seconds.isdigit() else 0,
        )

    def certbot_options(self) -> List[str]:
        if not self.plugin:
            raise HTTPException(status_code=400, detail="DNS-01 is not configured on this host")
        problem = None
        if self.plugin not in DNS_PLUGINS:
            problem = "FORTRESS_ACME_DNS_PLUGIN is not a supported Certbot DNS plugin"
        elif not 1 <= self.propagation_seconds <= 600:
            problem = "FORTRESS_ACME_DNS_PROPAGATION_SECONDS must be between 1 and 600"
        elif not self.credentials or not os.path.isabs(self.credentials):
            problem = "FORTRESS_ACME_DNS_CREDENTIALS must be an absolute path"
        else:
            try:
                info = os.stat(self.credentials)
            except OSError:
                problem = "The DNS credentials file cannot be read"
            else:
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                    problem = "The DNS credentials file must be a regular file that only its owner can access"
        if problem:
            raise HTTPException(status_code=500, detail=problem)
        option = f"--dns-{self.plugin}"
        return [
            option, f"{option}-credentials", self.credentials,
            f"{option}-propagation-seconds", str(self.propagation_seconds),
        ]


def ensure_certbot_available() -> None:
    if shutil.which("certbot"):
        return
    raise HTTPException(status_code=500, detail="certbot not installed; install certbot to use Let's Encrypt")


def ensure_acme_challenge_dir(webroot: str) -> str:
    if not webroot:
        raise HTTPException(status_code=500, detail="ACME challenge directory not configured")
    if not os.path.isabs(webroot):
        raise HTTPException(status_code=500, detail="ACME challenge directory must be an absolute path")
    challenge_dir = os.path.join(webroot, ".well-known", "acme-challenge")
    os.makedirs(challenge_dir, exist_ok=True)
    return webroot


def build_certificate_paths(cert_name: str) -> Dict[str, str]:
    base = os.path.join(LE_LIVE_DIR, cert_name)
    return {
        "cert_path": os.path.join(base, "fullchain.pem"),
        "key_path": os.path.join(base, "privkey.pem"),
        "chain_path": os.path.join(base, "chain.pem"),
    }


def _unique_domains(domains: List[str]) -> List[str]:
    seen = set()
    unique: List[str] = []
    for domain in domains:
        if domain not in seen:
            seen.add(domain)
            unique.append(domain)
    return unique


def default_certificate_name(domain: str) -> str:
    return domain[2:] if domain.startswith("*.") else domain


def validate_letsencrypt_domains(domains: List[str], allow_wildcards: bool = False) -> List[str]:
    if not domains:
        raise HTTPException(status_code=400, detail="At least one domain is required for Let's Encrypt")
    normalized = _unique_domains([domain.strip() for domain in domains if domain and domain.strip()])
    if not normalized:
        raise HTTPException(status_code=400, detail="At least one domain is required for Let's Encrypt")
    for domain in normalized:
        validate_domain(domain)
        if domain.startswith("*.") and not allow_wildcards:
            raise HTTPException(status_code=400, detail="Wildcard domains require DNS-01 validation")
    return normalized


def issue_letsencrypt_certificate(
    domains: List[str],
    email: str,
    webroot: str,
    staging: bool = False,
    cert_name: Optional[str] = None,
    dry_run: bool = False,
    dns: Optional[DnsChallenge] = None,
) -> Dict[str, str]:
    """Validate over DNS when ``dns`` is given, otherwise over HTTP from ``webroot``."""
    ensure_certbot_available()
    if dns:
        challenge = [*dns.certbot_options(), "--preferred-challenges", "dns"]
    else:
        ensure_acme_challenge_dir(webroot)
        challenge = ["--webroot", "-w", webroot, "--preferred-challenges", "http"]
    if not email or not email.strip():
        raise HTTPException(status_code=400, detail="Let's Encrypt email is required")
    normalized = validate_letsencrypt_domains(domains, allow_wildcards=dns is not None)
    cert_name = cert_name or default_certificate_name(normalized[0])
    if not CERT_NAME_PATTERN.fullmatch(cert_name):
        raise HTTPException(status_code=400, detail="Invalid certificate name")
    cmd = [
        "certbot",
        "certonly",
        *challenge,
        "--agree-tos",
        "--non-interactive",
        "--keep-until-expiring",
        "--expand",
        "--email",
        email.strip(),
        "--cert-name",
        cert_name,
    ]
    if staging:
        cmd.append("--staging")
    if dry_run:
        cmd.append("--dry-run")
    for domain in normalized:
        cmd.extend(["-d", domain])
    run_command(cmd)
    paths = build_certificate_paths(cert_name)
    if not dry_run:
        for key in ("cert_path", "key_path"):
            path = paths[key]
            if not os.path.isfile(path):
                raise HTTPException(status_code=500, detail=f"Let's Encrypt output missing {key} at {path}")
    return paths


def renew_letsencrypt(cert_name: Optional[str] = None, dry_run: bool = False) -> str:
    ensure_certbot_available()
    # Without a terminal Certbot first sleeps for up to eight minutes. API callers are waiting for the answer, and
    # the systemd timer already spreads its runs.
    cmd = ["certbot", "renew", "--non-interactive", "--no-random-sleep-on-renew"]
    if cert_name:
        cmd.extend(["--cert-name", cert_name])
    if dry_run:
        cmd.append("--dry-run")
    return run_command(cmd)
