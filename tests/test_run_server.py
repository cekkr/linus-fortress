import hashlib
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


RUN_SERVER = Path(__file__).resolve().parents[1] / "run-server.sh"
SQUASHFS_FAILURE = 'error: cannot mount squashfs image using "squashfs"'


class DelegatedTokenBootstrapTests(unittest.TestCase):
    def test_bootstrap_publishes_only_the_hash_in_an_owner_only_store(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api_users.json"
            path.write_text('{"legacy-fixture": {"username": "existing"}}')
            path.chmod(0o644)
            result = subprocess.run(
                ["bash", "-c", 'source "$1"; API_USERS_DB=$2; create_delegated_token "ops" "read_status, terminal_host"',
                 "bootstrap-test", str(RUN_SERVER), str(path)],
                capture_output=True, text=True, check=True, timeout=10,
            )
            token = result.stdout.strip()
            self.assertRegex(token, r"^[0-9a-f]{64}$")
            self.assertNotIn(token, path.read_text())
            key = "sha256:" + hashlib.sha256(token.encode()).hexdigest()
            records = json.loads(path.read_text())
            self.assertEqual(records[key], {"username": "ops", "permissions": ["read_status", "terminal_host"],
                                            "allowed_containers": None})
            self.assertEqual(records["legacy-fixture"], {"username": "existing"})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class EnvironmentFileTests(unittest.TestCase):
    def test_reconfiguration_keeps_operator_settings_and_drops_wizard_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fortress.env"
            kept = (
                'FORTRESS_UPDATE_BRANCH=main\nFORTRESS_UPDATE_SIGNERS_FILE="/etc/fortress/update signers"\n'
                'export FORTRESS_VM_ROOT=/srv/vms\nFORTRESS_API_KEY_NOTE="a=b $literal"'
            )
            path.write_text(f'FORTRESS_API_KEY="old-key"\n# comment\n\nexport FORTRESS_UI_PORT=1\nFORTRESS_DEBUG="1"\n{kept}')
            command = ["bash", "-c", 'source "$1"; ENV_FILE=$2; print_operator_env', "env-test", str(RUN_SERVER)]
            result = subprocess.run([*command, str(path)], capture_output=True, text=True, check=True, timeout=10)
            self.assertEqual(result.stdout, f"{kept}\n")
            first_setup = subprocess.run([*command, str(path) + ".missing"], capture_output=True, text=True, check=True, timeout=10)
            self.assertEqual(first_setup.stdout, "")

    def test_wizard_key_list_matches_the_settings_it_writes(self):
        script = RUN_SERVER.read_text()
        block = script[script.index("tmp_env=$(mktemp)"):script.index("print_operator_env\n    } >")]
        written = set(re.findall(r'write_env_line "(FORTRESS_[A-Z_]+)"', block))
        listed = re.search(r'WIZARD_ENV_KEYS="([^"]+)"', script).group(1).replace("\\\n", "").split()
        self.assertGreater(len(written), 10)
        self.assertEqual(written, set(listed))


class NginxBootstrapTests(unittest.TestCase):
    def run_bootstrap(self, *, fallback="loaded", existing=False, collision=False):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "conf.d").mkdir()
        managed = root / "conf.d" / "fortress-sites.conf"
        if collision:
            managed.write_text("# operator configuration\n")
        result = subprocess.run(
            [
                "bash", "-c", r"""
source "$1"
nginx_root=$2
fallback=$3
existing=$4
ln() {
  [[ "$#" == 4 && "$1" == "-T" && "$2" == "--" ]] || return 99
  [[ ! -e "$4" && ! -L "$4" ]] || return 1
  command ln "$3" "$4"
}
nginx() {
  [[ "$*" == "-T" ]] || return 99
  printf '%s\n' '# fixture configuration contents'
  if [[ -f "$nginx_root/conf.d/fortress-sites.conf" && "$fallback" == "invalid" ]]; then return 1; fi
  if [[ "$existing" == "true" || ( -f "$nginx_root/conf.d/fortress-sites.conf" && "$fallback" != "ignored" ) ]]; then
    local file
    for file in "$nginx_root"/sites-enabled/*; do
      printf '# configuration file %s:\n' "$file"
    done
  fi
}
systemctl() {
  case "$*" in
    'is-active --quiet nginx') return 0 ;;
    'reload nginx')
      printf 'reload\n' >> "$nginx_root/reloads"
      if [[ "$fallback" == "reload-failure" && -f "$nginx_root/conf.d/fortress-sites.conf" ]]; then return 1; fi
      ;;
    *) return 99 ;;
  esac
}
ensure_nginx_sites_include "$nginx_root"
""",
                "nginx-bootstrap-test", str(RUN_SERVER), str(root), fallback, str(existing).lower(),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(list((root / "sites-enabled").iterdir()), [])
        self.assertEqual(list((root / "conf.d").glob(".fortress-sites.*")), [])
        self.assertNotIn("fixture configuration contents", result.stdout)
        return result, root, managed

    def test_publishes_include_and_reloads_nginx(self):
        result, root, managed = self.run_bootstrap()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(managed.read_text(), f"include {root}/sites-enabled/*;\n")
        self.assertEqual((root / "reloads").read_text(), "reload\n")

    def test_honors_an_existing_include_or_config_file(self):
        result, root, managed = self.run_bootstrap(existing=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(managed.exists())
        self.assertFalse((root / "reloads").exists())

        result, root, managed = self.run_bootstrap(collision=True, fallback="ignored")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(managed.read_text(), "# operator configuration\n")
        self.assertFalse((root / "reloads").exists())

    def test_rolls_back_if_config_is_invalid_ignored_or_reload_fails(self):
        for fallback in ("invalid", "ignored", "reload-failure"):
            with self.subTest(fallback=fallback):
                result, root, managed = self.run_bootstrap(fallback=fallback)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(managed.exists())
                reloads = root / "reloads"
                if fallback == "reload-failure":
                    self.assertEqual(reloads.read_text(), "reload\nreload\n")
                else:
                    self.assertFalse(reloads.exists())


class SnapBootstrapTests(unittest.TestCase):
    def run_snap_install(self, output, status, *, mode="Enforcing", modules="snapper", release="10.2"):
        return subprocess.run(
            [
                "bash", "-c", r"""
source "$1"
command() {
  case "$*" in
    '-v lxc'|'-v lxd') return 1 ;;
  esac
  builtin command "$@"
}
snap() {
  case "$*" in
    'list lxd') return 1 ;;
    'install lxd') printf '%s\n' "$snap_output"; return "$snap_status" ;;
    *) return 99 ;;
  esac
}
getenforce() { printf '%s\n' "$selinux_mode"; }
semodule() { printf '%s\n' "$selinux_modules"; }
detect_os_version() { printf '%s\n' "$os_version"; }
snap_output=$2 snap_status=$3 selinux_mode=$4 selinux_modules=$5 os_version=$6
ensure_snap_lxd
""",
                "bootstrap-test", str(RUN_SERVER), output, str(status), mode, modules, release,
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )

    def test_missing_policy_on_squashfs_failure_reports_the_minor_release(self):
        result = self.run_snap_install(SQUASHFS_FAILURE, 7)
        self.assertEqual(result.returncode, 7)
        self.assertIn(SQUASHFS_FAILURE, result.stderr)
        self.assertIn("snappy SELinux policy is missing on AlmaLinux 10.2", result.stderr)
        self.assertIn("signed snapd, snap-confine, and snapd-selinux RPMs from EPEL 10.2", result.stderr)

    def test_other_install_failures_keep_the_original_diagnostic(self):
        for output, mode, modules, release in (
            ("error: Snap Store unavailable", "Enforcing", "", "10.2"),
            (SQUASHFS_FAILURE, "Enforcing", "snappy\nother-policy", "10.2"),
            (SQUASHFS_FAILURE, "Disabled", "", "10.2"),
            (SQUASHFS_FAILURE, "Enforcing", "", "10"),
        ):
            with self.subTest(output=output, mode=mode, modules=modules, release=release):
                result = self.run_snap_install(output, 1, mode=mode, modules=modules, release=release)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr.strip(), output)

    def test_success_retains_snap_output(self):
        result = self.run_snap_install("lxd installed", 0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("lxd installed", result.stdout)
        self.assertEqual(result.stderr, "")
