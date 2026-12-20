"""Public catalog transport, refresh coordination and release policy."""

import io
import json
import os
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "py")))

from fortress import containers, image_index

NOBLE = "ubuntu:noble:amd64:cloud"
RESOLUTE = "ubuntu:resolute:amd64:cloud"


def document(*products):
    return json.dumps({"index": {"images": {"products": products}}}).encode()


class TransportTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(image_index.http.client, "HTTPSConnection")
        self.addCleanup(patch.stop)
        self.https = patch.start()
        self.connection = self.https.return_value
        self.response = self.connection.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.getheader.return_value = "identity"
        self.response.length = None

    def serve(self, data):
        self.response.read1.side_effect = io.BytesIO(data).read1

    def test_only_safe_cloud_products_are_selected(self):
        self.serve(document(
            NOBLE, RESOLUTE, NOBLE, "debian:trixie:x86_64:cloud",
            "ubuntu:noble:amd64:default", "ubuntu:26.04:arm64:cloud",
            "ubuntu:../bad:amd64:cloud", "ubuntu:bad\n:amd64:cloud", "ubuntu:--bad:amd64:cloud",
            "ubuntu:<bad>:amd64:cloud", "ubuntu:" + "a" * 64 + ":amd64:cloud", 13, None,
        ))
        self.assertEqual(image_index.fetch_products(image_index.DEFAULT_URL, 3),
                         (NOBLE, RESOLUTE, "debian:trixie:x86_64:cloud"))
        self.https.assert_called_once_with("images.linuxcontainers.org", None, timeout=3)
        self.connection.request.assert_called_once_with("GET", "/streams/v1/index.json", headers={"Accept": "application/json"})
        self.connection.close.assert_called_once()

    def test_redirect_errors_and_compressed_or_excessive_bodies_are_rejected(self):
        for status, encoding, length in ((302, "identity", 0), (500, "identity", 0), (200, "gzip", 9),
                                         (200, "identity", image_index.MAX_BYTES + 1)):
            with self.subTest(status=status, encoding=encoding), self.assertRaises(ValueError):
                self.response.status = status
                self.response.getheader.return_value = encoding
                self.response.length = length
                image_index.fetch_products(image_index.DEFAULT_URL, 3)
        self.response.read1.assert_not_called()
        self.assertEqual(self.connection.request.call_count, 4)
        self.assertEqual(self.connection.close.call_count, 4)

    def test_invalid_or_incomplete_index_cannot_replace_known_products(self):
        for data in (b"{}", b"not-json", document(), document("ubuntu:bad/path:amd64:cloud"),
                     document(*([NOBLE] * (image_index.MAX_PRODUCTS + 1))),
                     document(NOBLE) + b" " * image_index.MAX_BYTES):
            self.serve(data)
            with self.assertRaises((ValueError, KeyError)):
                image_index.fetch_products(image_index.DEFAULT_URL, 3)
        self.response.length = len(document(NOBLE)) + 1
        self.serve(document(NOBLE))
        with self.assertRaises(ValueError):
            image_index.fetch_products(image_index.DEFAULT_URL, 3)

    def test_reject_remote_http_and_embedded_credentials_before_connecting(self):
        with mock.patch.object(image_index.http.client, "HTTPConnection") as http:
            for url in ("http://example.test/catalog", "https://user:placeholder@example.test/index",
                        "http://127.0.0.1@example.test", "file:///private"):
                with self.subTest(url=url), self.assertRaises(ValueError):
                    image_index.fetch_products(url, 3)
            http.assert_not_called()
            self.https.assert_not_called()


class CacheTests(unittest.TestCase):
    def setUp(self):
        clock = mock.patch.object(image_index, "time")
        fetch = mock.patch.object(image_index, "fetch_products", return_value=(NOBLE,))
        self.addCleanup(clock.stop)
        self.addCleanup(fetch.stop)
        self.now = clock.start().monotonic
        self.now.return_value = 100
        self.fetch = fetch.start()
        self.cache = image_index.PublicImageIndex()
        self.cache.ttl = 30

    def test_concurrent_cold_reads_share_one_request_and_warm_reads_do_not_wait(self):
        started = threading.Event()
        release = threading.Event()

        def slow(*args):
            started.set()
            release.wait(5)
            return (NOBLE,)

        self.fetch.side_effect = slow
        with ThreadPoolExecutor(max_workers=8) as pool:
            reads = [pool.submit(self.cache.read) for _ in range(8)]
            self.assertTrue(started.wait(2))
            self.assertEqual(self.cache.health()["state"], "refreshing")
            release.set()
            for future in reads:
                self.assertEqual(future.result(timeout=3)[0], (NOBLE,))
        self.fetch.assert_called_once()

        self.now.return_value += self.cache.ttl
        started.clear()
        release.clear()
        try:
            lookup = image_index.CatalogLookup(self.cache)
            self.assertEqual(lookup.releases(), {"ubuntu": {"noble"}})
            self.assertTrue(started.wait(2))
            self.assertEqual(lookup.health(), {
                "state": "stale", "age_seconds": 30, "refreshing": True, "product_count": 1,
            })
            pending = self.cache._pending
            for _ in range(8):
                self.assertEqual(self.cache.read()[0], (NOBLE,))
            self.assertEqual(self.fetch.call_count, 2)
        finally:
            release.set()
        self.assertTrue(pending.wait(2))
        self.assertEqual(self.cache.health()["state"], "fresh")
        self.assertEqual(lookup.health()["state"], "stale")

    def test_failure_retains_bounded_snapshot_retries_and_redacts_secrets(self):
        self.assertEqual(self.cache.health()["state"], "unused")
        self.cache.url = "https://example.test/?access=private-fixture"
        self.assertEqual(self.cache.read()[0], (NOBLE,))
        self.fetch.side_effect = RuntimeError("private-fixture")
        self.now.return_value += self.cache.ttl
        with self.assertLogs(level="WARNING") as logs:
            self.assertEqual(self.cache.read()[0], (NOBLE,))
            pending = self.cache._pending
            if pending:
                self.assertTrue(pending.wait(2))
            self.assertEqual(self.cache.read()[1]["state"], "stale")
            self.assertEqual(self.fetch.call_count, 2)
            self.now.return_value += image_index.STALE_GRACE_SECONDS
            products, health = self.cache.read()
        self.assertFalse(products)
        self.assertEqual(health["state"], "unavailable")
        self.assertEqual(health["product_count"], 0)
        self.assertNotIn("private-fixture", str(logs.output) + str(health))
        self.fetch.side_effect = None
        self.fetch.return_value = (RESOLUTE,)
        self.now.return_value += image_index.RETRY_SECONDS
        self.assertEqual(self.cache.read()[0], (RESOLUTE,))
        self.assertEqual(self.cache.health()["age_seconds"], 0)

    def test_release_policy_distinguishes_stable_lts_and_testing(self):
        self.fetch.return_value = (
            RESOLUTE, NOBLE, "ubuntu:27.04:amd64:cloud", "debian:trixie:amd64:cloud",
            "debian:forky:amd64:cloud", "debian:sid:amd64:cloud",
        )
        lookup = image_index.CatalogLookup(self.cache)
        for alias, target in (("ubuntu:lts", "ubuntu/resolute"), ("ubuntu:26.04", "ubuntu/resolute"),
                              ("debian:stable", "debian/trixie"), ("debian:14", "debian/forky")):
            self.assertEqual(containers.resolve_alias_via_public_catalog(alias, lookup), f"images:{target}/cloud")
        self.assertIsNone(containers._latest_debian_stable_release_from_public({"14", "testing", "forky"}))
        self.assertIsNone(containers._latest_ubuntu_lts_release_from_public({"25.04", "27.04"}))
        self.assertEqual(containers._latest_ubuntu_lts_release_from_public({"noble", "26.04"}), "26.04")
        self.assertEqual(containers._latest_debian_stable_release_from_public({"13", "14"}), "13")
        self.assertEqual(containers._latest_release_by_version({"9", "10.1", "11..2", "12."}), "10.1")
        self.fetch.assert_called_once()

    def test_complete_local_catalog_needs_no_upstream_request(self):
        def local_images(cmd):
            if cmd[:3] == ["lxc", "remote", "list"]:
                return json.dumps(["ubuntu", "debian", "images"])
            aliases = {
                "ubuntu:": ["24.04", "26.04", "27.04"],
                "debian:": ["13", "14"],
                "images:": ["almalinux/10/cloud", "rockylinux/10/cloud", "fedora/43/cloud"],
            }
            return json.dumps([{"aliases": aliases[cmd[3]]}])

        lookup = image_index.CatalogLookup(self.cache)
        with mock.patch.object(containers, "run_command", side_effect=local_images):
            images = containers.discover_popular_images(lookup)
        resolved = {item["resolved_name"] for item in images}
        self.assertEqual(resolved, {
            "ubuntu:26.04", "debian:13", "images:almalinux/10/cloud",
            "images:rockylinux/10/cloud", "images:fedora/43/cloud",
        })
        self.fetch.assert_not_called()
        self.assertEqual(lookup.health()["state"], "unused")

    def test_cold_failure_throttles_requests_and_recovers(self):
        self.fetch.side_effect = TimeoutError()
        with self.assertLogs(level="WARNING"):
            self.assertEqual(self.cache.read(), ((), {
                "state": "unavailable", "refreshing": False, "age_seconds": None, "product_count": 0,
            }))
        self.now.return_value += image_index.RETRY_SECONDS - 1
        self.assertEqual(self.cache.read()[0], ())
        self.fetch.assert_called_once()
        self.now.return_value += 1
        self.fetch.side_effect = None
        self.assertEqual(self.cache.read()[0], (NOBLE,))
