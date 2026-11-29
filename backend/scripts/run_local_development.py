"""Start ChangePilot's development-auth app on loopback only."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import uvicorn

from app.config import ConfigurationError, load_settings
from app.main import _create_local_development_app


def main() -> None:
    settings = load_settings()
    if settings.auth_mode != "development":
        raise ConfigurationError(
            "The local development runner requires CHANGEPILOT_AUTH_MODE=development."
        )
    app = _create_local_development_app(settings=settings)
    uvicorn.run(app, host="127.0.0.1", port=8000, workers=1)


if __name__ == "__main__":
    main()
