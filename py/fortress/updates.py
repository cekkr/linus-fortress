"""Fast-forward the Fortress checkout, optionally pinned to a branch and to trusted commit signers.

Used by the API and by ``restart.sh`` (``python -m fortress.updates``), so both apply the same policy.
Only the standard library is imported: the script has to work before the environment is repaired.
"""

import argparse
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional

BRANCH_ENV = "FORTRESS_UPDATE_BRANCH"
SIGNERS_ENV = "FORTRESS_UPDATE_SIGNERS_FILE"
_BRANCH_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}")


class UpdateRefused(Exception):
    """The local update policy rejects this update. The checkout has not changed."""


@dataclass(frozen=True)
class UpdatePolicy:
    branch: Optional[str] = None
    signers_file: Optional[str] = None

    @classmethod
    def from_env(cls, environ: Mapping[str, str] = os.environ) -> "UpdatePolicy":
        return cls(environ.get(BRANCH_ENV, "").strip() or None, environ.get(SIGNERS_ENV, "").strip() or None)

    @property
    def enforced(self) -> bool:
        return bool(self.branch or self.signers_file)

    def describe(self) -> Dict[str, Any]:
        return {"branch": self.branch, "signature_required": bool(self.signers_file)}


def _git(repo: str, args: List[str], *, allowed: tuple = (0,)) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            ["git", *args], cwd=repo, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C"},
        )
    except FileNotFoundError as exc:
        raise RuntimeError("Command not found: git") from exc
    if result.returncode not in allowed:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
        raise RuntimeError(f"git {args[0]} failed: {detail}")
    return result


def _head(repo: str) -> str:
    return _git(repo, ["rev-parse", "--verify", "HEAD^{commit}"]).stdout.strip()


def _checked_signers_file(repo: str, path: str) -> str:
    if not os.path.isabs(path):
        raise UpdateRefused(f"{SIGNERS_ENV} must be an absolute path")
    resolved, root = os.path.realpath(path), os.path.realpath(repo)
    # An update must not be able to choose its own signers.
    if os.path.commonpath([resolved, root]) == root:
        raise UpdateRefused(f"{SIGNERS_ENV} must be outside the Fortress checkout")
    try:
        info = os.stat(resolved)
    except OSError:
        raise UpdateRefused(f"{SIGNERS_ENV} could not be read") from None
    if not stat.S_ISREG(info.st_mode) or info.st_size == 0:
        raise UpdateRefused(f"{SIGNERS_ENV} must be a non-empty regular file")
    if info.st_mode & 0o022 or info.st_uid not in (0, os.geteuid()):
        raise UpdateRefused(f"{SIGNERS_ENV} must be owned by root or the service user and writable only by its owner")
    return resolved


def _verify_signature(repo: str, commit: str, signers_file: str) -> Dict[str, str]:
    # git picks the verifier from the signature itself. Disable the other formats so a
    # key in the service user's GnuPG or X.509 store cannot stand in for a listed signer.
    config = [
        "-c", "gpg.program=false", "-c", "gpg.openpgp.program=false", "-c", "gpg.x509.program=false",
        "-c", "gpg.ssh.program=ssh-keygen", "-c", f"gpg.ssh.allowedSignersFile={signers_file}",
    ]
    result = subprocess.run(
        ["git", *config, "verify-commit", commit], cwd=repo, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode == 0:
        fields = _git(repo, [*config, "log", "-1", "--no-show-signature", "--format=%G?%n%GS%n%GF", commit]).stdout.splitlines()
        if len(fields) == 3 and fields[0] == "G" and fields[1]:
            return {"signer": fields[1], "key_fingerprint": fields[2]}
    raise UpdateRefused(f"Commit {commit[:12]} is not signed by a trusted update signer")


def _pull_with_policy(repo: str, policy: UpdatePolicy) -> Dict[str, Any]:
    current = _git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"], allowed=(0, 1)).stdout.strip()
    if policy.branch and not _BRANCH_PATTERN.fullmatch(policy.branch):
        raise UpdateRefused(f"{BRANCH_ENV} is not a valid branch name")
    if not current:
        raise UpdateRefused("Checkout is not on a branch")
    if policy.branch and current != policy.branch:
        raise UpdateRefused(f"Checkout is on {current}, but updates are pinned to {policy.branch}")
    signers_file = _checked_signers_file(repo, policy.signers_file) if policy.signers_file else None

    remote = _git(repo, ["config", "--get", f"branch.{current}.remote"], allowed=(0, 1)).stdout.strip() or "origin"
    source = f"refs/heads/{current}"
    if not policy.branch:
        source = _git(repo, ["config", "--get", f"branch.{current}.merge"], allowed=(0, 1)).stdout.strip() or source
    fetched = _git(repo, ["fetch", "--no-tags", "--no-recurse-submodules", "--", remote, source])
    # Resolve the fetched commit once. Everything below refers to this exact object.
    candidate = _git(repo, ["rev-parse", "--verify", "FETCH_HEAD^{commit}"]).stdout.strip()
    head = _head(repo)
    result = {"stdout": "Already up to date.", "stderr": fetched.stderr.strip(), "verified": None}
    if _git(repo, ["merge-base", "--is-ancestor", candidate, head], allowed=(0, 1)).returncode == 0:
        return result
    if _git(repo, ["merge-base", "--is-ancestor", head, candidate], allowed=(0, 1)).returncode != 0:
        raise UpdateRefused("The update does not fast-forward from the installed commit")
    if signers_file:
        result["verified"] = {"commit": candidate, **_verify_signature(repo, candidate, signers_file)}
    result["stdout"] = _git(repo, ["merge", "--ff-only", candidate]).stdout.strip()
    if _head(repo) != candidate:
        raise RuntimeError("The checkout changed during the update")
    return result


def pull_update(repo: str, policy: UpdatePolicy) -> Dict[str, Any]:
    """Update ``repo``. Raises ``UpdateRefused`` before touching the working tree if the policy fails."""
    if policy.enforced:
        return {**_pull_with_policy(repo, policy), "policy": policy.describe()}
    pulled = _git(repo, ["pull", "--ff-only"])
    return {
        "stdout": pulled.stdout.strip(), "stderr": pulled.stderr.strip(), "verified": None, "policy": policy.describe(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Update the Fortress checkout under the configured policy")
    parser.add_argument("--repo", required=True)
    args = parser.parse_args(argv)
    try:
        result = pull_update(args.repo, UpdatePolicy.from_env())
    except (UpdateRefused, RuntimeError) as exc:
        print(f"Update refused: {exc}" if isinstance(exc, UpdateRefused) else str(exc), file=sys.stderr)
        return 1
    print(result["stdout"])
    if result["verified"]:
        print(f"Signed by {result['verified']['signer']} ({result['verified']['key_fingerprint']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
