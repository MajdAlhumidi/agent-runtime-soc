"""Independent process-health log. Accept only predefined metadata."""
from contextlib import contextmanager
from contextvars import ContextVar
import json
import logging
import sys
from datetime import datetime, timezone


_private_transport = ContextVar("soc_private_transport", default=False)


class _TransportPrivacy(logging.Filter):
    def filter(self, record):
        return not _private_transport.get()


# The pinned HTTP transports can log upstream-controlled reason phrases and
# headers. Keep those traces out of the credential-bearing request context.
_transport_privacy = _TransportPrivacy()
for _logger in ("httpx", "httpcore", "httpcore.connection", "httpcore.proxy",
                "httpcore.http11", "httpcore.http2", "httpcore.socks"):
    logging.getLogger(_logger).addFilter(_transport_privacy)


@contextmanager
def private_transport():
    token = _private_transport.set(True)
    try:
        yield
    finally:
        _private_transport.reset(token)


def operational_error(code: str) -> None:
    print(json.dumps({"channel": "operations", "level": "error", "code": code,
                      "timestamp": datetime.now(timezone.utc).isoformat()}),
          file=sys.stderr, flush=True)
