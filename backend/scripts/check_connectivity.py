"""CLI verification for Stage A (config) and Stage B (Flagsmith Cloud connectivity)."""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import ConfigurationError, load_settings
from app.flagsmith_client import FlagsmithAPIError, FlagsmithClient


def main() -> int:
    try:
        settings = load_settings()
    except ConfigurationError as exc:
        print(json.dumps({"status": "config_error", "error": str(exc)}, indent=2))
        return 1

    try:
        with FlagsmithClient(settings) as client:
            inspection = client.inspect_environment()
    except FlagsmithAPIError as exc:
        print(
            json.dumps(
                {
                    "status": "flagsmith_error",
                    "error": str(exc),
                    "status_code": exc.status_code,
                },
                indent=2,
            )
        )
        return 2

    print(
        json.dumps(
            {
                "status": "ok",
                "config": settings.masked_summary,
                "environment_inspection": asdict(inspection),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
