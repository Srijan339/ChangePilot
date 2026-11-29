"""Tests for Stage 2.2A: conservative 3-valued priority-shadowing safety checks."""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.flagsmith_client import (
    FlagsmithClient,
    is_exact_tenant_segment,
    segment_may_match_tenant,
)
from app.rollout import EnvironmentSafetyError, RolloutService
from app.snapshot import SnapshotService
from app.store import SnapshotStore
from tests.test_stage2_targeting_and_rollback import (
    ENV_ID,
    FEATURE_ID,
    INITIAL_VERSION_UUID,
    PROJECT_ID,
    MockFlagsmithV2Server,
    _default_state,
    _settings,
)


def _higher_priority_override(segment_id: int, priority: int = 0, enabled: bool = False) -> dict[str, Any]:
    return {
        "id": 9100 + segment_id,
        "uuid": f"override-uuid-{segment_id}",
        "feature": FEATURE_ID,
        "environment": ENV_ID,
        "identity": None,
        "feature_segment": {"id": 8100 + segment_id, "segment": segment_id, "priority": priority},
        "enabled": enabled,
        "feature_state_value": {
            "type": "unicode",
            "string_value": "existing-override-value",
            "integer_value": None,
            "boolean_value": None,
        },
        "multivariate_feature_state_values": [],
    }


@pytest.mark.parametrize(
    "segment_name,rules",
    [
        (
            "enterprise_plan_users",
            [
                {
                    "type": "ALL",
                    "rules": [
                        {
                            "type": "ANY",
                            "conditions": [{"operator": "EQUAL", "property": "plan", "value": "enterprise"}],
                        }
                    ],
                }
            ],
        ),
        (
            "apac_region_users",
            [
                {
                    "type": "ALL",
                    "rules": [
                        {
                            "type": "ANY",
                            "conditions": [{"operator": "EQUAL", "property": "region", "value": "apac"}],
                        }
                    ],
                }
            ],
        ),
        (
            "acme_and_enterprise_plan",
            [
                {
                    "type": "ALL",
                    "conditions": [
                        {"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"},
                        {"operator": "EQUAL", "property": "plan", "value": "enterprise"},
                    ],
                }
            ],
        ),
        (
            "not_northstar_and_enterprise_plan",
            [
                {
                    "type": "ALL",
                    "conditions": [
                        {"operator": "NOT_EQUAL", "property": "tenant_id", "value": "northstar-ai"},
                        {"operator": "EQUAL", "property": "plan", "value": "enterprise"},
                    ],
                }
            ],
        ),
        (
            "any_northstar_or_enterprise_plan",
            [
                {
                    "type": "ANY",
                    "conditions": [
                        {"operator": "EQUAL", "property": "tenant_id", "value": "northstar-ai"},
                        {"operator": "EQUAL", "property": "plan", "value": "enterprise"},
                    ],
                }
            ],
        ),
        (
            "none_free_plan",
            [
                {
                    "type": "NONE",
                    "conditions": [{"operator": "EQUAL", "property": "plan", "value": "free"}],
                }
            ],
        ),
        (
            "unsupported_operator_segment",
            [
                {
                    "type": "ALL",
                    "conditions": [{"operator": "MODULO", "property": "tenant_id", "value": "2|0"}],
                }
            ],
        ),
        ("malformed_empty_rules", []),
        ("malformed_unknown_rule_type", [{"type": "XOR", "conditions": []}]),
        ("malformed_empty_rule_block", [{"type": "ALL", "conditions": [], "rules": []}]),
        ("malformed_non_dict_condition", [{"type": "ALL", "conditions": ["bad-condition"]}]),
    ],
)
def test_priority_shadowing__unsafe_or_indeterminate_higher_priority_segment__aborts_before_version_write(
    tmp_path: Path, segment_name: str, rules: Any
) -> None:
    db_path = tmp_path / "shadow.db"
    settings = _settings(db_path)
    conflicting_segment = {"id": 350, "uuid": "seg-350", "name": segment_name, "rules": rules}
    existing_override = _higher_priority_override(segment_id=350, priority=0, enabled=False)
    initial_states = [_default_state(False), existing_override]

    server = MockFlagsmithV2Server(
        initial_states=initial_states,
        initial_segments=[conflicting_segment],
    )
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        snap_svc = SnapshotService(client, store)
        rollout_svc = RolloutService(client, store)

        summary = snap_svc.capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id=f"r-{segment_name}",
        )

        with pytest.raises(EnvironmentSafetyError) as exc_info:
            rollout_svc.apply_rollout(summary.rollout_id)

        err_msg = str(exc_info.value)
        assert segment_name in err_msg
        assert "350" in err_msg
        assert "cannot be safely determined" in err_msg

    # Verify zero feature-version creations or publications occurred
    assert not any(
        m == "POST" and "/versions/" in path for m, path, _ in server.requests
    )
    assert server.live_version_uuid == INITIAL_VERSION_UUID
    assert server.versions[INITIAL_VERSION_UUID]["feature_states"] == initial_states

    # Snapshot data and override remain preserved in SQLite; rollout marked FAILED
    persisted = store.get_snapshot(summary.rollout_id)
    assert persisted is not None
    assert persisted.status == "FAILED"
    assert persisted.previous_feature_states == initial_states
    assert persisted.applied_version_uuid is None


@pytest.mark.parametrize(
    "segment_name,rules",
    [
        (
            "only_northstar",
            [
                {
                    "type": "ALL",
                    "rules": [
                        {
                            "type": "ANY",
                            "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "northstar-ai"}],
                        }
                    ],
                }
            ],
        ),
        (
            "northstar_and_enterprise_plan",
            [
                {
                    "type": "ALL",
                    "conditions": [
                        {"operator": "EQUAL", "property": "tenant_id", "value": "northstar-ai"},
                        {"operator": "EQUAL", "property": "plan", "value": "enterprise"},
                    ],
                }
            ],
        ),
        (
            "other_tenants_in_list",
            [
                {
                    "type": "ALL",
                    "conditions": [{"operator": "IN", "property": "tenant_id", "value": "northstar-ai,globex"}],
                }
            ],
        ),
        (
            "exclude_acme_none_rule",
            [
                {
                    "type": "NONE",
                    "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}],
                }
            ],
        ),
    ],
)
def test_priority_shadowing__segment_proven_not_to_match_tenant__succeeds_without_reordering(
    tmp_path: Path, segment_name: str, rules: Any
) -> None:
    db_path = tmp_path / "safe.db"
    settings = _settings(db_path)
    non_matching_segment = {"id": 360, "uuid": "seg-360", "name": segment_name, "rules": rules}
    existing_override = _higher_priority_override(segment_id=360, priority=0, enabled=False)

    may_match, _ = segment_may_match_tenant(non_matching_segment, "acme-corp")
    assert may_match is False

    server = MockFlagsmithV2Server(
        initial_states=[_default_state(False), existing_override],
        initial_segments=[non_matching_segment],
    )
    store = SnapshotStore(db_path)

    with FlagsmithClient(settings, management_transport=httpx.MockTransport(server.handler)) as client:
        SnapshotService(client, store).capture_snapshot(
            project_id=PROJECT_ID,
            environment_id=ENV_ID,
            feature_id=FEATURE_ID,
            tenant_id="acme-corp",
            rollout_id=f"r-safe-{segment_name}",
        )
        applied = RolloutService(client, store).apply_rollout(f"r-safe-{segment_name}")

    assert applied.status == "ACTIVE"
    live_states = server.versions[server.live_version_uuid]["feature_states"]
    env_default = next(fs for fs in live_states if fs["feature_segment"] is None)
    unrelated = next(
        fs for fs in live_states if fs["feature_segment"] and fs["feature_segment"]["segment"] == 360
    )
    acme_override = next(
        fs
        for fs in live_states
        if fs["feature_segment"] and fs["feature_segment"]["segment"] == applied.target_segment_id
    )
    assert env_default["enabled"] is False
    # Existing higher-priority override is NOT reordered or modified
    assert unrelated["feature_segment"]["priority"] == 0
    assert unrelated["enabled"] is False
    assert acme_override["feature_segment"]["priority"] == 1
    assert acme_override["enabled"] is True


def test_is_exact_tenant_segment__handles_live_self_version_of_vs_revision() -> None:
    # In Flagsmith's Segment model, canonical live segments have version_of == id.
    canonical_live = {
        "id": 404,
        "version_of": 404,
        "name": "changepilot-tenant-acme-corp",
        "rules": [
            {
                "type": "ALL",
                "rules": [
                    {
                        "type": "ANY",
                        "conditions": [{"operator": "EQUAL", "property": "tenant_id", "value": "acme-corp"}],
                    }
                ],
            }
        ],
    }
    revision = copy.deepcopy(canonical_live)
    revision["id"] = 405
    revision["version_of"] = 404

    assert is_exact_tenant_segment(canonical_live, "acme-corp", feature_id=FEATURE_ID) is True
    assert is_exact_tenant_segment(revision, "acme-corp", feature_id=FEATURE_ID) is False
