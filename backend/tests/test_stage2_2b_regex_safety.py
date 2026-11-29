"""Tests for Stage 2.2B: conservative INDETERMINATE handling for REGEX conditions."""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.flagsmith_client import (
    _INDETERMINATE,
    FlagsmithClient,
    _eval_condition_for_tenant,
    segment_may_match_tenant,
)
from app.rollout import EnvironmentSafetyError, RolloutService
from app.snapshot import SnapshotService
from app.store import SnapshotStore
from tests.test_stage2_2a_priority_shadowing import _higher_priority_override
from tests.test_stage2_targeting_and_rollback import (
    ENV_ID,
    FEATURE_ID,
    INITIAL_VERSION_UUID,
    PROJECT_ID,
    MockFlagsmithV2Server,
    _default_state,
    _settings,
)


@pytest.mark.parametrize(
    "case_name,pattern",
    [
        ("matching_regex", r"^acme-.*"),
        ("non_matching_regex", r"^northstar-ai$"),
        ("invalid_regex", r"[unclosed("),
    ],
)
def test_eval_condition_and_segment__regex_returns_indeterminate(
    case_name: str, pattern: str
) -> None:
    cond = {"operator": "REGEX", "property": "tenant_id", "value": pattern}
    status, reason = _eval_condition_for_tenant(cond, "acme-corp")

    assert status == _INDETERMINATE
    assert reason is not None
    assert "REGEX" in reason
    assert "cannot currently be independently guaranteed" in reason

    segment = {
        "id": 370,
        "name": f"regex_{case_name}",
        "rules": [{"type": "ALL", "conditions": [cond]}],
    }
    may_match, seg_reason = segment_may_match_tenant(segment, "acme-corp")
    assert may_match is True
    assert seg_reason is not None
    assert "cannot currently be independently guaranteed" in seg_reason


@pytest.mark.parametrize(
    "segment_name,pattern",
    [
        ("regex_looks_like_acme", r"^acme-.*"),
        ("regex_looks_like_northstar_only", r"^northstar-ai$"),
        ("regex_invalid_pattern", r"[unclosed("),
    ],
)
def test_priority_shadowing__higher_priority_regex_segment__aborts_before_version_write(
    tmp_path: Path, segment_name: str, pattern: str
) -> None:
    db_path = tmp_path / "regex_shadow.db"
    settings = _settings(db_path)
    regex_segment = {
        "id": 380,
        "uuid": "seg-380",
        "name": segment_name,
        "rules": [
            {
                "type": "ALL",
                "rules": [
                    {
                        "type": "ANY",
                        "conditions": [
                            {"operator": "REGEX", "property": "tenant_id", "value": pattern}
                        ],
                    }
                ],
            }
        ],
    }
    existing_override = _higher_priority_override(segment_id=380, priority=0, enabled=False)
    initial_states = [_default_state(False), existing_override]

    server = MockFlagsmithV2Server(
        initial_states=initial_states,
        initial_segments=[regex_segment],
    )
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        summary = SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id=f"r-{segment_name}",
        )

        with pytest.raises(EnvironmentSafetyError) as exc_info:
            RolloutService(client, store).apply_rollout(summary.rollout_id)

        err_msg = str(exc_info.value)
        assert segment_name in err_msg
        assert "380" in err_msg
        assert "cannot currently be independently guaranteed" in err_msg

    # Verify abort occurred before any feature-version creation or publication
    assert not any(
        method == "POST" and "/versions/" in path for method, path, _ in server.requests
    )
    assert server.live_version_uuid == INITIAL_VERSION_UUID
    assert server.versions[INITIAL_VERSION_UUID]["feature_states"] == initial_states

    persisted = store.get_snapshot(summary.rollout_id)
    assert persisted is not None
    assert persisted.status == "FAILED"
    assert persisted.applied_version_uuid is None
