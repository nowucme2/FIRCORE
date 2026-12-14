"""HTTPS downloads that work on locked-down corporate machines.

A bare ``urlopen`` trusts only the certificate authorities that this Python
build was given. On many work laptops that fails with
``CERTIFICATE_VERIFY_FAILED``. Two common causes:

* a TLS-inspecting proxy re-signs every site with the company's own root
  certificate, which lives in the operating system store, not in Python;
* a python.org build on macOS or a slim Linux image ships with no CA roots.

The TLS context is chosen in this order:

1. ``FRR_CA_BUNDLE`` (or ``SSL_CERT_FILE``): a PEM file the administrator
   points at, such as the company proxy root;
2. the operating-system trust store, through ``truststore`` when installed.
   This is what the browser on the same machine trusts;
3. the Mozilla roots from ``certifi`` when installed;
4. Python's default.

Certificate checking is never switched off.
"""

from __future__ import annotations

import os
import ssl
from functools import lru_cache
from urllib.request import Request, urlopen

USER_AGENT = "FICORE/1.0"


@lru_cache(maxsize=1)
def tls_context() -> ssl.SSLContext:
    bundle = os.environ.get("FRR_CA_BUNDLE") or os.environ.get("SSL_CERT_FILE")
    if bundle and os.path.isfile(bundle):
        return ssl.create_default_context(cafile=bundle)
    try:
        import truststore

        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except Exception:  # noqa: BLE001 - optional dependency, any failure falls through
        pass
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:  # noqa: BLE001
        return ssl.create_default_context()


def fetch(url: str, *, timeout: float = 30, user_agent: str = USER_AGENT) -> bytes:
    """GET ``url`` and return the body, with a readable error on TLS failure."""
    request = Request(url, headers={"User-Agent": user_agent})
    try:
        with urlopen(request, timeout=timeout, context=tls_context()) as response:
            return response.read()
    except Exception as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLCertVerificationError):
            raise ConnectionError(
                "The site's certificate could not be verified on this machine. "
                "This usually means a company proxy inspects HTTPS traffic. "
                "Set FRR_CA_BUNDLE to the proxy's root certificate (PEM file) "
                "and restart FICORE, or download the file manually. "
                f"Detail: {reason}"
            ) from exc
        raise
