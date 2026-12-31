"""Prometheus metrics façade — lazy + import-safe.

`prometheus_client` is OPTIONAL (not in requirements.txt). If it's absent
(unit tests, minimal images) every metric object degrades to a no-op with the
same call surface (`.labels().inc()/.set()/.observe()`), so callers never guard.
When present, metrics are exposed on the app's /metrics via the ASGI mount that
each service wires up (or a background HTTP server for non-ASGI workers).
"""
from __future__ import annotations

import logging

log = logging.getLogger("aletheia.metrics")

try:  # pragma: no cover - presence depends on the image
    from prometheus_client import Counter as _PCounter
    from prometheus_client import Gauge as _PGauge
    from prometheus_client import Histogram as _PHistogram
    _HAVE_PROM = True
except Exception:
    _HAVE_PROM = False


class _NoopMetric:
    """Same surface as a prometheus metric; does nothing."""
    def labels(self, *_a, **_k) -> "_NoopMetric":
        return self

    def inc(self, *_a, **_k) -> None: ...
    def dec(self, *_a, **_k) -> None: ...
    def set(self, *_a, **_k) -> None: ...
    def observe(self, *_a, **_k) -> None: ...


_REGISTRY: dict[str, object] = {}


def _get_or_create(kind, name, doc, labelnames=(), **kw):
    if not _HAVE_PROM:
        return _NoopMetric()
    if name in _REGISTRY:
        return _REGISTRY[name]
    try:
        m = kind(name, doc, labelnames=list(labelnames), **kw)
    except ValueError:
        return _REGISTRY.get(name, _NoopMetric())
    _REGISTRY[name] = m
    return m


def counter(name: str, doc: str, labelnames=()) -> object:
    return _get_or_create(_PCounter if _HAVE_PROM else None, name, doc, labelnames)


def gauge(name: str, doc: str, labelnames=()) -> object:
    return _get_or_create(_PGauge if _HAVE_PROM else None, name, doc, labelnames)


def histogram(name: str, doc: str, labelnames=(), buckets=None) -> object:
    kw = {"buckets": buckets} if (buckets and _HAVE_PROM) else {}
    return _get_or_create(_PHistogram if _HAVE_PROM else None, name, doc, labelnames, **kw)


def metrics_asgi_app():
    """Return an ASGI app exposing /metrics, or None if prometheus_client absent.

    Services mount this at /metrics when available:
        m = metrics_asgi_app()
        if m: app.mount("/metrics", m)
    """
    if not _HAVE_PROM:
        return None
    try:
        from prometheus_client import make_asgi_app
        return make_asgi_app()
    except Exception as e:  # pragma: no cover
        log.debug("[metrics] asgi app unavailable: %r", e)
        return None
