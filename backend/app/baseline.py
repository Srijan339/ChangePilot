"""Read-only Flagsmith baseline evaluation logic for ChangePilot."""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from typing import Any

from app.flagsmith_client import FlagEvaluationResult, FlagsmithClient

logger = logging.getLogger(__name__)

BASELINE_FEATURE_NAME = "ai_assistant_enabled"
BASELINE_CUSTOMERS: tuple[tuple[str, str, bool], ...] = (
    ("Acme", "acme-corp", False),
    ("Northstar", "northstar-ai", False),
)


@dataclass(frozen=True)
class BaselineIdentityEvaluation:
    """Single customer baseline evaluation output including raw Flagsmith response."""

    label: str
    identifier: str
    feature_name: str
    traits: dict[str, Any]
    expected: bool
    enabled: bool
    matches_expected: bool
    feature_state_value: Any
    flagsmith_response: dict[str, Any]
    mismatch_cause: str | None = None

    @classmethod
    def from_result(
        cls,
        label: str,
        expected: bool,
        result: FlagEvaluationResult,
    ) -> "BaselineIdentityEvaluation":
        matches = result.enabled is expected
        cause = None if matches else _diagnose_mismatch(label, result.identifier, expected, result.enabled)
        return cls(
            label=label,
            identifier=result.identifier,
            feature_name=result.feature_name,
            traits=result.traits,
            expected=expected,
            enabled=result.enabled,
            matches_expected=matches,
            feature_state_value=result.feature_state_value,
            flagsmith_response=result.raw_response,
            mismatch_cause=cause,
        )


@dataclass(frozen=True)
class BaselineReport:
    """Aggregated read-only baseline check report across target identities."""

    feature_name: str
    baseline_matched: bool
    evaluations: list[BaselineIdentityEvaluation]

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_name": self.feature_name,
            "baseline_matched": self.baseline_matched,
            "summary": {item.label: item.enabled for item in self.evaluations},
            "evaluations": [asdict(item) for item in self.evaluations],
        }


def _diagnose_mismatch(label: str, identifier: str, expected: bool, actual: bool) -> str:
    return (
        f"{label} ({identifier}) evaluated to {str(actual).lower()} instead of {str(expected).lower()}. "
        "Likely cause: 'ai_assistant_enabled' is currently enabled by default in the target Flagsmith "
        "environment, or an existing segment rule (e.g. matching tenant_id) or identity override is "
        f"enabling it for '{identifier}'."
    )


def evaluate_baseline(
    client: FlagsmithClient,
    feature_name: str = BASELINE_FEATURE_NAME,
) -> BaselineReport:
    """Evaluate the read-only Flagsmith baseline for Acme and Northstar without writing state."""
    evaluations: list[BaselineIdentityEvaluation] = []
    for label, identifier, expected in BASELINE_CUSTOMERS:
        result = client.evaluate_flag_for_identity(
            identifier=identifier,
            feature_name=feature_name,
            traits={"tenant_id": identifier},
        )
        evaluation = BaselineIdentityEvaluation.from_result(
            label=label,
            expected=expected,
            result=result,
        )
        logger.info(
            "Baseline evaluation result: %s (%s) %s=%s",
            label,
            identifier,
            feature_name,
            str(evaluation.enabled).lower(),
        )
        evaluations.append(evaluation)

    baseline_matched = all(item.matches_expected for item in evaluations)
    return BaselineReport(
        feature_name=feature_name,
        baseline_matched=baseline_matched,
        evaluations=evaluations,
    )
