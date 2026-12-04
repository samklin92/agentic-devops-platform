"""Run the API: `python -m app.api.serve`.

One process, on purpose. Rate-limit state is in memory, so every extra worker
would have independent buckets and multiply each configured limit.

Behind a reverse proxy, name the proxy in `API_FORWARDED_ALLOW_IPS` (a comma
separated list of addresses or networks). Uvicorn then believes that proxy's
X-Forwarded-For, taking the rightmost address it does not trust. Leave it
empty when clients connect directly: forwarded headers are then ignored, so
a client cannot choose the address the limiter sees. "*" is refused.
"""

import os
from collections.abc import Mapping
from typing import Any

from app.api.main import create_app
from app.api.settings import Settings


def build_server_config(settings: Settings) -> dict[str, Any]:
    """The uvicorn settings. There is no `workers`: one process, always."""
    ips = settings.forwarded_allow_ips
    return {
        "host": settings.host,
        "port": settings.port,
        "proxy_headers": bool(ips),
        "forwarded_allow_ips": ",".join(ips) if ips else None,
    }


def main(environ: Mapping[str, str] | None = None) -> None:
    import uvicorn

    settings = Settings.from_env(os.environ if environ is None else environ)
    uvicorn.run(create_app(settings), **build_server_config(settings))


if __name__ == "__main__":
    main()
