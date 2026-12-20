"""Per-worker simplestream fallback. A catalog read never follows upstream links."""

import http.client
import json
import logging
import os
import re
import threading
import time
from urllib.parse import urlsplit

DEFAULT_URL = "https://images.linuxcontainers.org/streams/v1/index.json"
MAX_BYTES = 1024 * 1024
MAX_PRODUCTS = 10000
RETRY_SECONDS = 30
STALE_GRACE_SECONDS = 900
# Only these entries can contribute to an LXD cloud alias.
PRODUCT = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}):([a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}):(?:amd64|x86_64):cloud")


def fetch_products(url: str, timeout: float) -> tuple[str, ...]:
    parts = urlsplit(url)
    if not parts.hostname or parts.username is not None or parts.fragment:
        raise ValueError("Invalid image index URL")
    if parts.scheme == "https":
        transport = http.client.HTTPSConnection
    elif parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1"):
        transport = http.client.HTTPConnection
    else:
        raise ValueError("The public index requires HTTPS")
    connection = transport(parts.hostname, parts.port, timeout=timeout)
    try:
        path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        connection.request("GET", path, headers={"Accept": "application/json"})
        with connection.getresponse() as response:
            if response.status != 200 or response.getheader("Content-Encoding", "identity") != "identity":
                raise ValueError("Unexpected image index response")
            size = response.length
            if size is not None and size > MAX_BYTES:
                raise ValueError("Image index too large")
            data = bytearray()
            deadline = time.monotonic() + timeout
            while chunk := response.read1(65536):
                if time.monotonic() >= deadline or len(data) + len(chunk) > MAX_BYTES:
                    raise ValueError("Image index exceeded download limits")
                data.extend(chunk)
            if size is not None and len(data) != size:
                raise ValueError("Incomplete image index")
    finally:
        connection.close()
    items = json.loads(data)["index"]["images"]["products"]
    if not isinstance(items, list) or len(items) > MAX_PRODUCTS:
        raise ValueError("Invalid product list")
    products = tuple(dict.fromkeys(item for item in items if isinstance(item, str) and PRODUCT.fullmatch(item)))
    if not products:
        raise ValueError("No compatible cloud images")
    return products


class PublicImageIndex:
    def __init__(self):
        self.url = os.environ.get("FORTRESS_PUBLIC_IMAGE_INDEX_URL", DEFAULT_URL)
        try:
            self.timeout = min(30.0, max(1.0, float(os.environ.get("FORTRESS_PUBLIC_IMAGE_INDEX_TIMEOUT_SECONDS", "4"))))
        except ValueError:
            self.timeout = 4.0
        try:
            self.ttl = min(86400, max(30, int(os.environ.get("FORTRESS_PUBLIC_IMAGE_INDEX_CACHE_SECONDS", "300"))))
        except ValueError:
            self.ttl = 300
        self._lock = threading.Lock()
        self._products = ()
        self._updated = None
        self._next_attempt = 0.0
        self._pending = None
        self._deadline = 0.0

    def _usable(self, now):
        return self._updated is not None and now - self._updated < self.ttl + STALE_GRACE_SECONDS

    def _refresh(self):
        try:
            products = fetch_products(self.url, self.timeout)
        except Exception:
            # The URL, request errors and response content may contain credentials.
            logging.warning("Public image index refresh failed")
            products = ()
        with self._lock:
            now = time.monotonic()
            if products:
                self._products = products
                self._updated = now
            self._next_attempt = now + (self.ttl if products else RETRY_SECONDS)
            self._pending.set()
            self._pending = None

    def read(self) -> tuple[tuple[str, ...], dict]:
        """Coalesce cold reads. Once warm, serve the last good data during refresh."""
        with self._lock:
            now = time.monotonic()
            if self._pending is None and now >= self._next_attempt:
                self._pending = threading.Event()
                self._deadline = now + self.timeout
                try:
                    threading.Thread(target=self._refresh, name="fortress-image-index", daemon=True).start()
                except RuntimeError:
                    self._pending = None
                    self._next_attempt = now + RETRY_SECONDS
            if self._usable(now):
                return self._products, self._health(now)
            pending = self._pending
            remaining = self._deadline - now
        if pending and remaining > 0:
            pending.wait(remaining)
        with self._lock:
            now = time.monotonic()
            return (self._products if self._usable(now) else ()), self._health(now)

    def health(self) -> dict:
        with self._lock:
            return self._health(time.monotonic())

    def _health(self, now):
        age = None if self._updated is None else int(now - self._updated)
        refreshing = self._pending is not None
        if self._usable(now):
            state = "fresh" if age < self.ttl else "stale"
        elif refreshing:
            state = "refreshing"
        else:
            state = "unavailable" if self._next_attempt else "unused"
        return {
            "state": state,
            "refreshing": refreshing,
            "age_seconds": age,
            "product_count": len(self._products) if self._usable(now) else 0,
        }


class CatalogLookup:
    """Resolve all aliases in a request against one lazy snapshot and its health."""

    def __init__(self, index: PublicImageIndex):
        self._index = index
        self._health = None
        self._releases = {}

    def releases(self) -> dict[str, set[str]]:
        if self._health is None:
            products, self._health = self._index.read()
            for product in products:
                distro, release, _, _ = product.split(":")
                self._releases.setdefault(distro.lower(), set()).add(release)
        return self._releases

    def health(self) -> dict:
        return self._health or self._index.health()
