# FICORE — Firewall Configuration Review Engine

Runtime distribution: the application only. Built from source commit `ac684ef`.

FICORE reads a firewall configuration export, runs deterministic security checks against it,
and produces HTML, PDF and Word reports in which every finding quotes the configuration line
it rests on.

## Run with Docker

```bash
# set FRR_JWT_SECRET (and the database password) in docker-compose.yml first
docker compose up -d --build
```

Settings are environment variables prefixed `FRR_`; `.env.example` lists them.

Open http://127.0.0.1:8000/

## Run with Python (3.11+)

```bash
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/uvicorn frr.main:app --host 0.0.0.0 --port 8000
```

PDF reports need the WeasyPrint system libraries (Debian/Ubuntu:
`apt-get install libpango-1.0-0 libpangoft2-1.0-0 fonts-dejavu-core`).

## First login

The first start creates the administrator `admin@example.com` with password `ChangeMe123!`.
Change it (Profile) before the service is reachable by anyone else.
