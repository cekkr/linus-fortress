"""Signed, bounded delivery of Fortress alerts to one operator-configured HTTPS endpoint."""

import hashlib
import hmac
import http.client
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Mapping, Optional
from urllib.parse import urlsplit

URL_ENV = "FORTRESS_ALERT_WEBHOOK_URL"
SECRET_ENV = "FORTRESS_ALERT_WEBHOOK_SECRET"
RETRY_DELAYS = (2, 10)
TIMEOUT_SECONDS = 5


@dataclass(frozen=True)
class AlertWebhook:
    # Endpoint URLs often embed a credential. Keep both values out of logs and reprs.
    url: str = field(repr=False)
    secret: str = field(default="", repr=False)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] = os.environ) -> Optional["AlertWebhook"]:
        url = environ.get(URL_ENV, "").strip()
        return cls(url, environ.get(SECRET_ENV, "").strip()) if url else None

    def _connect(self) -> tuple:
        parts = urlsplit(self.url)
        if not parts.hostname or parts.username is not None or parts.fragment:
            raise ValueError("Invalid alert webhook URL")
        if parts.scheme == "https":
            transport: Any = http.client.HTTPSConnection
        elif parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1"):
            transport = http.client.HTTPConnection
        else:
            raise ValueError("Alert webhooks require HTTPS")
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        return transport(parts.hostname, parts.port, timeout=TIMEOUT_SECONDS), path

    def _post(self, delivery_id: str, body: bytes) -> int:
        connection, path = self._connect()
        timestamp = str(int(time.time()))
        headers = {
            "Content-Type": "application/json", "User-Agent": "linus-fortress",
            "X-Fortress-Delivery": delivery_id, "X-Fortress-Timestamp": timestamp,
        }
        if self.secret:
            signature = hmac.new(self.secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
            headers["X-Fortress-Signature"] = f"sha256={signature}"
        try:
            connection.request("POST", path, body=body, headers=headers)
            # The status is all we need. Redirects are never followed.
            return connection.getresponse().status
        finally:
            connection.close()

    def deliver(
        self, event: Dict[str, Any], delivery_id: Optional[str] = None, *, sleep: Callable[[float], None] = time.sleep,
    ) -> Dict[str, Any]:
        """Send ``event`` and return an outcome that is safe to audit. Never raises for delivery problems.

        ``retryable`` tells the caller that the same event may succeed later.
        """
        delivery_id = delivery_id or uuid.uuid4().hex
        body = json.dumps({"delivery_id": delivery_id, **event}, separators=(",", ":")).encode()
        outcome: Dict[str, Any] = {"delivery_id": delivery_id, "delivered": False, "retryable": False, "attempts": 0}
        for delay in (0, *RETRY_DELAYS):
            if delay:
                sleep(delay)
            outcome["attempts"] += 1
            outcome.pop("error_type", None)
            outcome.pop("status_code", None)
            try:
                status = self._post(delivery_id, body)
            except (OSError, http.client.HTTPException, ValueError) as exc:
                outcome["error_type"] = type(exc).__name__
                # Certificate errors are both OSError and ValueError. A bad URL is only the latter.
                outcome["retryable"] = not isinstance(exc, ValueError) or isinstance(exc, OSError)
                # A bad URL or certificate will not fix itself between attempts.
                if isinstance(exc, ValueError):
                    break
                continue
            outcome["status_code"] = status
            outcome["delivered"] = 200 <= status < 300
            outcome["retryable"] = status == 429 or status >= 500
            if not outcome["retryable"]:
                break
        return outcome
