# Pin the Debian release so a moving `slim` tag cannot unexpectedly change
# package repositories and break otherwise identical builds.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Try HTTPS first; if the build network blocks or intercepts it (corporate
# proxy / VPN / TLS inspection), fall back to plain HTTP. Packages are still
# GPG-verified by apt either way. Retries cover transient mirror hiccups.
RUN set -eux; \
    APT_OPTS="-o Acquire::Retries=5 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30"; \
    sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources; \
    if ! apt-get $APT_OPTS update; then \
        echo "HTTPS apt mirror unreachable - falling back to HTTP"; \
        sed -i 's|https://deb.debian.org|http://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources; \
        apt-get $APT_OPTS update; \
    fi; \
    apt-get $APT_OPTS install -y --no-install-recommends \
        build-essential libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core; \
    rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY src ./src
COPY knowledge_base ./knowledge_base

RUN pip install --no-cache-dir -e .

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)"
CMD ["uvicorn", "frr.main:app", "--host", "0.0.0.0", "--port", "8000"]
