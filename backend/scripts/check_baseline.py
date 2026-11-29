"""CLI script for read-only Flagsmith baseline evaluation in ChangePilot."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.baseline import evaluate_baseline
from app.config import ConfigurationError, load_flags_settings, mask_text_secrets
from app.flagsmith_client import FlagsmithAPIError, FlagsmithClient


def _build_safe_error_payload(
    status: str,
    error: str,
    secrets: Sequence[str] = (),
    **extra: object,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "status": status,
        "error": mask_text_secrets(error, secrets),
    }
    payload.update(extra)
    return payload


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)

    try:
        settings = load_flags_settings()
    except ConfigurationError as exc:
        print(json.dumps(_build_safe_error_payload("config_error", str(exc)), indent=2))
        return 1

    secrets = (settings.flagsmith_environment_key,)

    try:
        with FlagsmithClient(settings) as client:
            report = evaluate_baseline(client)
    except FlagsmithAPIError as exc:
        print(
            json.dumps(
                _build_safe_error_payload(
                    "flagsmith_error",
                    str(exc),
                    secrets=secrets,
                    status_code=exc.status_code,
                    detail=exc.detail,
                ),
                indent=2,
            )
        )
        return 2

    for item in report.evaluations:
        print(f"- {item.label}: {str(item.enabled).lower()}")

    output: dict[str, object] = {
        "status": "ok" if report.baseline_matched else "baseline_mismatch",
        "config": settings.masked_summary,
        **report.to_dict(),
    }
    if not report.baseline_matched:
        output["mismatches"] = [
            {
                "label": item.label,
                "identifier": item.identifier,
                "actual": item.enabled,
                "expected": item.expected,
                "likely_cause": item.mismatch_cause,
            }
            for item in report.evaluations
            if not item.matches_expected
        ]

    print(json.dumps(output, indent=2))
    return 0 if report.baseline_matched else 3


if __name__ == "__main__":
    raise SystemExit(main())
