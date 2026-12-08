from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_private_io = ContextVar("devdoctor_private_io", default=False)
_LOGGERS = (
    "httpx",
    "httpcore.http11",
    "httpcore.http2",
    "httpcore.connection",
    "httpcore.proxy",
    "httpcore.socks",
    "pymongo.command",
    "pymongo.connection",
    "pymongo.serverSelection",
    "pymongo.topology",
)


class _PrivateDiagnosticFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        return not _private_io.get()


_filter = _PrivateDiagnosticFilter()


@contextmanager
def private_diagnostics() -> Iterator[None]:
    # Limit suppression to the diagnostic's task and any threads it starts via asyncio.to_thread.
    for name in _LOGGERS:
        logging.getLogger(name).addFilter(_filter)
    token = _private_io.set(True)
    try:
        yield
    finally:
        _private_io.reset(token)
