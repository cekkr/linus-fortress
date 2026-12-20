"""Opt-in smoke test for the image catalog against a disposable LXD runner."""

import io
import subprocess
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from uuid import uuid4

from fortress import containers


def lxc(*args):
    return subprocess.check_output(["lxc", *args], text=True, timeout=60)


def build_image(path):
    metadata = (
        "architecture: x86_64\n"
        f"creation_date: {int(time.time())}\n"
        "properties:\n"
        "  os: Fortress CI\n"
        "  release: fixture\n"
    ).encode()
    with tarfile.open(path, "w:gz") as archive:
        entry = tarfile.TarInfo("metadata.yaml")
        entry.size = len(metadata)
        archive.addfile(entry, io.BytesIO(metadata))
        rootfs = tarfile.TarInfo("rootfs")
        rootfs.type = tarfile.DIRTYPE
        rootfs.mode = 0o755
        archive.addfile(rootfs)
        archive.addfile(tarfile.TarInfo("rootfs/.fortress-ci"))


class LiveImageCatalog(unittest.TestCase):
    def test_local_daemon_reports_an_imported_image(self):
        lxc("query", "/1.0")
        self.assertIn("local", containers.list_lxd_remotes())
        alias = f"fortress-ci-{uuid4().hex}"
        # The snap can read files in the home directory, not the host's /tmp.
        with tempfile.TemporaryDirectory(prefix="fortress-lxd-", dir=Path.home()) as tmp:
            image = Path(tmp) / "image.tar.gz"
            build_image(image)
            lxc("image", "import", str(image), "local:", "--alias", alias)
            self.addCleanup(lxc, "image", "delete", f"local:{alias}")

        resolved = containers.ensure_image_available(f"local:{alias}")
        self.assertEqual(resolved["properties"]["os"], "Fortress CI")
        self.assertEqual(resolved["properties"]["release"], "fixture")
        self.assertIn(
            resolved["fingerprint"],
            {image["fingerprint"] for image in containers.list_remote_images("local")},
        )

    def test_fedora_catalog_entry_has_an_exact_cloud_alias(self):
        self.assertIn("images", containers.list_lxd_remotes())
        entries = [
            entry for entry in containers.discover_popular_images()
            if entry["name"].startswith("images:fedora/")
        ]
        self.assertEqual(len(entries), 1, "The public LXD remote must offer a Fedora cloud image")
        entry = entries[0]
        self.assertTrue(entry["available"])
        self.assertRegex(entry["resolved_name"], r"^images:fedora/\d+(?:\.\d+)?/cloud$")
        remote, alias = containers.parse_image_alias(entry["resolved_name"])
        self.assertEqual(remote, "images")
        resolved = containers.ensure_image_available(entry["resolved_name"])
        self.assertIn(alias, {item["name"] for item in resolved["aliases"]})
        self.assertTrue(resolved["fingerprint"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
