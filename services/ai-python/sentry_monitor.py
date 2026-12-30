"""Fail-open Sentry error monitoring for the AI service.

Sentry is enabled only when SENTRY_DSN_AI holds a valid DSN. An empty or
invalid DSN disables monitoring without raising, so a missing or malformed
DSN can never take the service down.
"""
from __future__ import annotations

import logging
import os
import threading
from collections.abc import Mapping

LOGGER = logging.getLogger("veriforge.ai.sentry")

SENTRY_DSN_ENV = "SENTRY_DSN_AI"
SENTRY_ENVIRONMENT_ENV = "SENTRY_ENVIRONMENT"

_lock = threading.Lock()
_enabled = False
_logged_disabled = False


def sentry_enabled() -> bool:
    return _enabled


def init_sentry(environ: Mapping[str, str] | None = None) -> bool:
    """Initialize Sentry from SENTRY_DSN_AI; empty or invalid DSN disables it."""
    global _enabled, _logged_disabled
    env = os.environ if environ is None else environ
    dsn = (env.get(SENTRY_DSN_ENV) or "").strip()
    if not dsn:
        with _lock:
            if not _logged_disabled:
                _logged_disabled = True
                LOGGER.info("sentry disabled: %s is empty", SENTRY_DSN_ENV)
            _enabled = False
        return False
    try:
        import sentry_sdk

        environment = (env.get(SENTRY_ENVIRONMENT_ENV) or "").strip() or "production"
        sentry_sdk.init(
            dsn=dsn,
            environment=environment,
            # Errors only: no transaction tracing volume for this service.
            traces_sample_rate=0.0,
        )
    except Exception:
        with _lock:
            _enabled = False
            if not _logged_disabled:
                _logged_disabled = True
                LOGGER.warning("sentry disabled: %s is invalid or the SDK is unavailable", SENTRY_DSN_ENV)
        return False
    with _lock:
        _enabled = True
    return True


def capture_exception(exc: BaseException, tags: Mapping[str, str] | None = None) -> None:
    if not _enabled:
        return
    try:
        import sentry_sdk

        with sentry_sdk.new_scope() as scope:
            for key, value in (tags or {}).items():
                scope.set_tag(key, value)
            sentry_sdk.capture_exception(exc)
    except Exception:
        pass


def flush_sentry(timeout: float = 2.0) -> None:
    if not _enabled:
        return
    try:
        import sentry_sdk

        sentry_sdk.flush(timeout=timeout)
    except Exception:
        pass
