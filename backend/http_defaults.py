"""Default socket timeout for every outbound HTTP call made through `requests`.

Metis makes provider calls from request handlers (VirusTotal, Shodan, FOFA,
urlhaus, MalShare, feeds ...). A provider that accepts the connection and then
never answers pins the worker thread for as long as the OS allows.

This installs a default on `requests.Session.send`, which every helper
(`requests.get`, `session.post`, ...) funnels through. An explicit `timeout=`
in the call always wins, so per-endpoint tuning still works.

Environment:
    METIS_HTTP_DEFAULTS=0        disable the default entirely
    METIS_HTTP_TIMEOUT=10,60     connect,read seconds (a single value sets both)
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger("http_defaults")

DEFAULT_CONNECT_S = 10.0
DEFAULT_READ_S = 60.0

_INSTALLED = False
_ORIGINAL_SEND = None


def default_timeout() -> tuple:
    """(connect, read) seconds, from the environment when it is set."""
    raw = (os.environ.get("METIS_HTTP_TIMEOUT") or "").strip()
    if not raw:
        return (DEFAULT_CONNECT_S, DEFAULT_READ_S)
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    try:
        values = [float(p) for p in parts]
    except ValueError:
        logger.warning("METIS_HTTP_TIMEOUT=%r is not numeric; using the defaults", raw)
        return (DEFAULT_CONNECT_S, DEFAULT_READ_S)
    if len(values) == 1:
        return (values[0], values[0])
    return (values[0], values[1])


def _enabled() -> bool:
    return (os.environ.get("METIS_HTTP_DEFAULTS") or "1").strip().lower() not in {
        "0", "false", "no", "off"}


def install() -> bool:
    """Patch `requests.Session.send` once. Returns True when the default is active."""
    global _INSTALLED, _ORIGINAL_SEND
    if _INSTALLED:
        return _enabled()
    if not _enabled():
        return False
    try:
        import requests
    except Exception:
        logger.warning("requests is unavailable; outbound timeout default not installed")
        return False

    _ORIGINAL_SEND = requests.Session.send

    def send_with_default(self, request, **kwargs):
        if kwargs.get("timeout") is None and _enabled():
            kwargs["timeout"] = default_timeout()
        return _ORIGINAL_SEND(self, request, **kwargs)

    requests.Session.send = send_with_default
    _INSTALLED = True
    logger.info("outbound HTTP default timeout: connect %.0fs / read %.0fs",
                *default_timeout())
    return True
