import importlib.util
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from frr.api.router import api_router
from frr.application.user_directory import BOOTSTRAP_EMAIL, BOOTSTRAP_PASSWORD, UserDirectory
from frr.core.config import settings
from frr.core.logging import configure_logging

# Starlette sends ETag and Last-Modified but no Cache-Control, which leaves a
# browser free to apply heuristic freshness (roughly a tenth of the file's age)
# and serve a stale bundle for hours after the UI changes. "no-cache" keeps the
# cached copy but requires revalidation, so an unchanged asset still costs only
# a 304.
REVALIDATE = "no-cache"


class RevalidatingStaticFiles(StaticFiles):
    def file_response(self, *args, **kwargs) -> FileResponse:
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = REVALIDATE
        return response


def create_app() -> FastAPI:
    if settings.environment.lower() not in {"local", "development", "test"}:
        if settings.jwt_secret == "dev-only-secret" or len(settings.jwt_secret) < 32:
            raise RuntimeError("Production requires a unique FRR_JWT_SECRET of at least 32 characters.")
        if UserDirectory().authenticate(BOOTSTRAP_EMAIL, BOOTSTRAP_PASSWORD) is not None:
            raise RuntimeError(
                f"Production refuses to start while {BOOTSTRAP_EMAIL} still has the default password: "
                "sign in locally and change it, or set FRR_BOOTSTRAP_PASSWORD before the first start."
            )
    configure_logging()
    app = FastAPI(title=settings.app_name, version="0.1.0")
    # A stored review is JSON of up to some hundred megabytes; compressed it
    # crosses the network about ten times smaller, which is what decides how
    # long a remote consultant waits for it to open.
    app.add_middleware(GZipMiddleware, minimum_size=4096, compresslevel=5)
    app.include_router(api_router)
    app.mount("/static", RevalidatingStaticFiles(directory="src/frr/web/static"), name="static")

    @app.get("/", include_in_schema=False)
    def application() -> FileResponse:
        return FileResponse(
            "src/frr/web/static/index.html",
            headers={"Cache-Control": REVALIDATE},
        )

    _mount_local_extensions(app)
    return app


def _mount_local_extensions(app: FastAPI) -> None:
    """Pages kept on this machine only, in a folder version control ignores.

    Each ``<folder>/server.py`` exposing ``mount(app)`` is loaded. A clone of
    the repository has no such folder, and nothing is mounted.
    """
    root = Path(__file__).resolve().parents[2] / "blacklist"
    for server in sorted(root.glob("*/server.py")):
        spec = importlib.util.spec_from_file_location(f"frr_local_{server.parent.name}", server)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if hasattr(module, "mount"):
            module.mount(app)


app = create_app()
