"""Flagsmith Management API and Flags API connectivity & inspection client."""

from __future__ import annotations

import copy
import logging
from dataclasses import dataclass
from typing import Any, Mapping

import httpx

from app.config import (
    FlagsSettings,
    Settings,
    mask_data_secrets,
    mask_secret,
    mask_text_secrets,
)

logger = logging.getLogger(__name__)


class FlagsmithAPIError(RuntimeError):
    """Raised when a Flagsmith API request fails or returns unexpected data."""

    def __init__(self, message: str, status_code: int | None = None, detail: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.detail = detail


class FlagsmithTransientError(FlagsmithAPIError):
    """A Flags API transport or temporary server failure that may succeed on retry."""


class FlagsmithAuthError(FlagsmithAPIError):
    """Raised when Flagsmith rejects Management API or Environment Key credentials."""


class FlagsmithConflictError(FlagsmithAPIError):
    """Raised when Flagsmith rejects a write due to a 409 conflict."""


class ChangeRequestsEnabledError(FlagsmithConflictError):
    """Raised when Change Requests prevent direct version publishing or segment edits."""


@dataclass(frozen=True)
class EnvironmentInspection:
    """Verified metadata about the target Flagsmith project and environment."""

    project_id: int
    project_name: str
    environment_id: int
    environment_name: str
    environment_api_key: str
    use_v2_feature_versioning: bool
    minimum_change_request_approvals: int | None
    versioning_mode: str
    flags_api_reachable: bool
    existing_feature_names: list[str]
    existing_segment_names: list[str]


@dataclass(frozen=True)
class FlagEvaluationResult:
    """Read-only remote evaluation result for a single Flagsmith feature and identity."""

    identifier: str
    feature_name: str
    enabled: bool
    feature_state_value: Any
    traits: dict[str, Any]
    raw_response: dict[str, Any]


class FlagsmithClient:
    """Backend-only client for Flagsmith Management API and Flags API."""

    def __init__(
        self,
        settings: Settings | FlagsSettings,
        management_transport: httpx.BaseTransport | None = None,
        flags_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._mgmt: httpx.Client | None = (
            httpx.Client(
                base_url=settings.flagsmith_management_api_url,
                headers={
                    "Authorization": f"Api-Key {settings.flagsmith_management_api_key}",
                    "Content-Type": "application/json",
                },
                timeout=settings.request_timeout_seconds,
                transport=management_transport,
            )
            if isinstance(settings, Settings)
            else None
        )
        self._flags = httpx.Client(
            base_url=settings.flagsmith_flags_api_url,
            headers={
                "X-Environment-Key": settings.flagsmith_environment_key,
                "Content-Type": "application/json",
            },
            timeout=settings.request_timeout_seconds,
            transport=flags_transport,
        )

    def close(self) -> None:
        if self._mgmt is not None:
            self._mgmt.close()
        self._flags.close()

    def __enter__(self) -> "FlagsmithClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _secrets(self) -> tuple[str, ...]:
        secrets = [self._settings.flagsmith_environment_key]
        if isinstance(self._settings, Settings):
            secrets.append(self._settings.flagsmith_management_api_key)
            secrets.append(self._settings.operator_token)
            secrets.append(self._settings.flagsmith_environment_api_key)
        return tuple(s for s in secrets if s)

    def _mask_text(self, text: str) -> str:
        return mask_text_secrets(text, self._secrets())

    def _mask_detail(self, detail: Any) -> Any:
        return mask_data_secrets(detail, self._secrets())

    def _require_full_settings(self) -> Settings:
        if not isinstance(self._settings, Settings) or self._mgmt is None:
            raise FlagsmithAPIError(
                "Flagsmith Management API requires full Settings "
                "(FLAGSMITH_MANAGEMENT_API_KEY and FLAGSMITH_PROJECT_ID)."
            )
        return self._settings

    def _request_mgmt(self, method: str, path: str, **kwargs: Any) -> Any:
        self._require_full_settings()
        assert self._mgmt is not None
        try:
            response = self._mgmt.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise FlagsmithAPIError(
                self._mask_text(f"Flagsmith Management API connection failed: {exc}")
            ) from exc

        if response.status_code in (401, 403):
            raise FlagsmithAuthError(
                f"Flagsmith Management API authentication/authorization failed ({response.status_code}). "
                "Verify FLAGSMITH_MANAGEMENT_API_KEY.",
                status_code=response.status_code,
                detail=self._mask_detail(_safe_json(response)),
            )
        if response.status_code == 409:
            detail = self._mask_detail(_safe_json(response))
            masked_body = self._mask_text(response.text)
            if "change_requests_enabled" in masked_body:
                raise ChangeRequestsEnabledError(
                    f"Flagsmith Change Requests are enabled on {method} {path}: {masked_body}",
                    status_code=response.status_code,
                    detail=detail,
                )
            raise FlagsmithConflictError(
                f"Flagsmith Management API conflict (409) on {method} {path}: {masked_body}",
                status_code=response.status_code,
                detail=detail,
            )
        if response.status_code >= 400:
            raise FlagsmithAPIError(
                self._mask_text(
                    f"Flagsmith Management API error {response.status_code} on {method} {path}: {response.text}"
                ),
                status_code=response.status_code,
                detail=self._mask_detail(_safe_json(response)),
            )
        if response.status_code == 204 or not response.content:
            return None
        try:
            return response.json()
        except ValueError as exc:
            raise FlagsmithAPIError(
                self._mask_text(f"Flagsmith Management API returned invalid JSON on {method} {path}: {exc}"),
                status_code=response.status_code,
            ) from exc

    def _request_flags(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._flags.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            transient_transport_error = isinstance(
                exc,
                (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError),
            )
            error_type = FlagsmithTransientError if transient_transport_error else FlagsmithAPIError
            raise error_type(
                self._mask_text(f"Flagsmith Flags API connection failed: {exc}")
            ) from exc

        if response.status_code in (401, 403):
            raise FlagsmithAuthError(
                f"Flagsmith Flags API rejected FLAGSMITH_ENVIRONMENT_KEY ({response.status_code}).",
                status_code=response.status_code,
                detail=self._mask_detail(_safe_json(response)),
            )
        if response.status_code >= 400:
            error_type = (
                FlagsmithTransientError
                if response.status_code in (408, 425, 429)
                or (response.status_code >= 500 and response.status_code not in (501, 505))
                else FlagsmithAPIError
            )
            raise error_type(
                self._mask_text(
                    f"Flagsmith Flags API error {response.status_code} on {method} {path}: {response.text}"
                ),
                status_code=response.status_code,
                detail=self._mask_detail(_safe_json(response)),
            )
        try:
            return response.json()
        except ValueError as exc:
            raise FlagsmithAPIError(
                self._mask_text(f"Flagsmith Flags API returned invalid JSON on {method} {path}: {exc}"),
                status_code=response.status_code,
            ) from exc

    def get_project(self) -> dict[str, Any]:
        settings = self._require_full_settings()
        return dict(self._request_mgmt("GET", f"/api/v1/projects/{settings.flagsmith_project_id}/"))

    def get_environment(self) -> dict[str, Any]:
        settings = self._require_full_settings()
        return dict(
            self._request_mgmt("GET", f"/api/v1/environments/{settings.flagsmith_environment_api_key}/")
        )

    def list_features(self, environment_id: int) -> list[dict[str, Any]]:
        settings = self._require_full_settings()
        return self._get_paginated_mgmt(
            f"/api/v1/projects/{settings.flagsmith_project_id}/features/",
            params={"environment": environment_id},
        )

    def list_segments(self) -> list[dict[str, Any]]:
        return self.list_project_segments()

    def list_project_segments(
        self,
        project_id: int | None = None,
        query: str | None = None,
        include_feature_specific: bool = True,
    ) -> list[dict[str, Any]]:
        """Retrieve project segments via read-only paginated Management API."""
        settings = self._require_full_settings()
        target_project_id = project_id if project_id is not None else settings.flagsmith_project_id
        params: dict[str, Any] = {
            "include_feature_specific": "true" if include_feature_specific else "false"
        }
        if query is not None and query.strip():
            params["q"] = query.strip()

        segments = self._get_paginated_mgmt(
            f"/api/v1/projects/{target_project_id}/segments/",
            params=params,
        )
        validated: list[dict[str, Any]] = []
        for seg in segments:
            if (
                not isinstance(seg, dict)
                or not isinstance(seg.get("id"), int)
                or isinstance(seg.get("id"), bool)
                or not isinstance(seg.get("name"), str)
            ):
                raise FlagsmithAPIError(
                    "Malformed segment object returned by Flagsmith Management API.",
                    detail=self._mask_detail(seg),
                )
            validated.append(dict(seg))
        return validated

    def get_segment_by_name(
        self,
        name: str,
        project_id: int | None = None,
    ) -> dict[str, Any] | None:
        """Look up a project segment by exact name without modifying Flagsmith."""
        if not name or not name.strip():
            raise ValueError("name must be a non-empty string")
        candidates = self.list_project_segments(project_id=project_id, query=name)
        exact_matches = [seg for seg in candidates if seg.get("name") == name]
        if len(exact_matches) > 1:
            raise FlagsmithAPIError(
                f"Multiple Flagsmith segments found with exact name {name!r}.",
                detail=self._mask_detail(exact_matches),
            )
        return exact_matches[0] if exact_matches else None

    def create_project_segment(
        self,
        *,
        name: str,
        rules: list[dict[str, Any]],
        description: str | None = None,
        project_id: int | None = None,
    ) -> dict[str, Any]:
        """Create a project-scoped segment via Flagsmith Management API."""
        settings = self._require_full_settings()
        target_project_id = project_id if project_id is not None else settings.flagsmith_project_id
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Segment name must be non-empty")
        if not rules:
            raise ValueError("Segment rules must be a non-empty list")

        body: dict[str, Any] = {
            "name": clean_name,
            "rules": copy.deepcopy(rules),
        }
        if description is not None:
            body["description"] = description

        logger.info("Creating Flagsmith segment name=%s project_id=%s", clean_name, target_project_id)
        created = self._request_mgmt(
            "POST",
            f"/api/v1/projects/{target_project_id}/segments/",
            json=body,
        )
        if (
            not isinstance(created, dict)
            or not isinstance(created.get("id"), int)
            or isinstance(created.get("id"), bool)
            or not isinstance(created.get("name"), str)
        ):
            raise FlagsmithAPIError(
                "Malformed response when creating Flagsmith segment.",
                detail=self._mask_detail(created),
            )
        return dict(created)

    def ensure_tenant_segment(
        self,
        *,
        tenant_id: str,
        project_id: int | None = None,
        feature_id: int | None = None,
        segment_name: str | None = None,
        description: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Find an existing exact-tenant segment or create one deterministically."""
        normalized_tenant = tenant_id.strip()
        if not normalized_tenant:
            raise ValueError("tenant_id must be a non-empty string")
        target_name = (
            segment_name.strip() if segment_name is not None else f"changepilot-tenant-{normalized_tenant}"
        )
        if not target_name:
            raise ValueError("segment_name must be a non-empty string")

        existing_segments = self.list_project_segments(project_id=project_id)
        active_segments = [seg for seg in existing_segments if not is_revision_segment(seg)]
        exact_name_matches = [seg for seg in active_segments if seg.get("name") == target_name]
        if len(exact_name_matches) > 1:
            raise FlagsmithAPIError(
                f"Multiple Flagsmith segments found with exact name {target_name!r}.",
                detail=self._mask_detail(exact_name_matches),
            )
        if exact_name_matches:
            seg = exact_name_matches[0]
            if not is_exact_tenant_segment(seg, normalized_tenant, feature_id=feature_id):
                raise FlagsmithAPIError(
                    f"Existing segment {target_name!r} (id={seg['id']}) does not strictly match "
                    f"tenant_id EQUAL {normalized_tenant!r} for feature_id={feature_id}.",
                    detail=self._mask_detail(seg),
                )
            return seg, False

        rule_matches = [
            seg
            for seg in active_segments
            if is_exact_tenant_segment(seg, normalized_tenant, feature_id=feature_id)
        ]
        if len(rule_matches) > 1:
            raise FlagsmithAPIError(
                f"Multiple existing segments match tenant_id={normalized_tenant!r}; cannot disambiguate safely.",
                detail=self._mask_detail(rule_matches),
            )
        if rule_matches:
            return rule_matches[0], False

        created = self.create_project_segment(
            name=target_name,
            rules=build_exact_tenant_segment_rules(normalized_tenant),
            description=description or f"ChangePilot exact tenant targeting for tenant_id={normalized_tenant}",
            project_id=project_id,
        )
        return created, True

    def create_feature_version(
        self,
        *,
        environment_id: int,
        feature_id: int,
        description: str | None = None,
        feature_states_to_create: list[dict[str, Any]] | None = None,
        feature_states_to_update: list[dict[str, Any]] | None = None,
        segment_ids_to_delete_overrides: list[int] | None = None,
        publish_immediately: bool = False,
        live_from: str | None = None,
        allow_environment_default_update: bool = False,
    ) -> dict[str, Any]:
        """Create a new v2 EnvironmentFeatureVersion with strict override/default guardrails."""
        if (
            not feature_states_to_create
            and not feature_states_to_update
            and not segment_ids_to_delete_overrides
        ):
            raise ValueError("At least one feature version change must be provided")

        validated_creates = [
            _validate_version_feature_state_payload(
                fs, require_segment=True, allow_environment_default=False
            )
            for fs in (feature_states_to_create or [])
        ]
        validated_updates = [
            _validate_version_feature_state_payload(
                fs,
                require_segment=not allow_environment_default_update,
                allow_environment_default=allow_environment_default_update,
            )
            for fs in (feature_states_to_update or [])
        ]
        validated_deletes = []
        for seg_id in segment_ids_to_delete_overrides or []:
            if not isinstance(seg_id, int) or isinstance(seg_id, bool) or seg_id <= 0:
                raise ValueError(f"Invalid segment_id in segment_ids_to_delete_overrides: {seg_id!r}")
            validated_deletes.append(seg_id)

        body: dict[str, Any] = {
            "publish_immediately": publish_immediately,
        }
        if description is not None:
            body["description"] = description
        if live_from is not None:
            body["live_from"] = live_from
        if validated_creates:
            body["feature_states_to_create"] = validated_creates
        if validated_updates:
            body["feature_states_to_update"] = validated_updates
        if validated_deletes:
            body["segment_ids_to_delete_overrides"] = validated_deletes

        logger.info(
            "Creating v2 feature version env=%s feature=%s publish_immediately=%s",
            environment_id,
            feature_id,
            publish_immediately,
        )
        created = self._request_mgmt(
            "POST",
            f"/api/v1/environments/{environment_id}/features/{feature_id}/versions/",
            json=body,
        )
        if (
            not isinstance(created, dict)
            or not isinstance(created.get("uuid"), str)
            or not created["uuid"].strip()
        ):
            raise FlagsmithAPIError(
                "Malformed response when creating v2 feature version.",
                detail=self._mask_detail(created),
            )
        if publish_immediately and created.get("published") is not True:
            raise FlagsmithAPIError(
                "v2 feature version created with publish_immediately=True but 'published' is not True.",
                detail=self._mask_detail(created),
            )
        return dict(created)

    def publish_feature_version(
        self,
        *,
        environment_id: int,
        feature_id: int,
        version_uuid: str,
        live_from: str | None = None,
    ) -> dict[str, Any]:
        """Publish an unpublished v2 EnvironmentFeatureVersion to make it live."""
        if not version_uuid or not version_uuid.strip():
            raise ValueError("version_uuid must be a non-empty string")
        body: dict[str, Any] = {}
        if live_from is not None:
            body["live_from"] = live_from

        logger.info(
            "Publishing v2 feature version env=%s feature=%s version=%s",
            environment_id,
            feature_id,
            version_uuid,
        )
        published = self._request_mgmt(
            "POST",
            f"/api/v1/environments/{environment_id}/features/{feature_id}/versions/{version_uuid}/publish/",
            json=body,
        )
        if not isinstance(published, dict):
            raise FlagsmithAPIError(
                "Malformed response when publishing v2 feature version.",
                detail=self._mask_detail(published),
            )
        return dict(published)

    def get_live_feature_version(
        self,
        environment_id: int,
        feature_id: int,
    ) -> dict[str, Any]:
        """Retrieve the current live v2 EnvironmentFeatureVersion for a feature in an environment."""
        versions = self._get_paginated_mgmt(
            f"/api/v1/environments/{environment_id}/features/{feature_id}/versions/",
            params={"is_live": "true"},
        )
        live_versions: list[dict[str, Any]] = []
        for version in versions:
            if not isinstance(version, dict):
                raise FlagsmithAPIError(
                    "Malformed feature version object returned by Flagsmith Management API.",
                    detail=self._mask_detail(version),
                )
            is_live = version.get("is_live")
            if not isinstance(is_live, bool):
                raise FlagsmithAPIError(
                    "Malformed feature version missing boolean 'is_live'.",
                    detail=self._mask_detail(version),
                )
            if is_live:
                version_uuid = version.get("uuid")
                if not isinstance(version_uuid, str) or not version_uuid.strip():
                    raise FlagsmithAPIError(
                        "Malformed live feature version missing valid 'uuid'.",
                        detail=self._mask_detail(version),
                    )
                live_versions.append(dict(version))

        if not live_versions:
            raise FlagsmithAPIError(
                f"No live v2 feature version found for environment_id={environment_id}, feature_id={feature_id}."
            )
        return live_versions[0]

    def get_version_feature_states(
        self,
        environment_id: int,
        feature_id: int,
        version_uuid: str,
    ) -> list[dict[str, Any]]:
        """Retrieve all feature states (default + segment overrides) for a v2 feature version."""
        if not version_uuid or not version_uuid.strip():
            raise ValueError("version_uuid must be a non-empty string")

        items = self._get_paginated_mgmt(
            f"/api/v1/environments/{environment_id}/features/{feature_id}/versions/{version_uuid}/featurestates/"
        )
        validated: list[dict[str, Any]] = []
        for state in items:
            if not isinstance(state, dict) or not isinstance(state.get("enabled"), bool):
                raise FlagsmithAPIError(
                    "Malformed feature state object returned by Flagsmith Management API.",
                    detail=self._mask_detail(state),
                )
            feature_segment = state.get("feature_segment")
            if feature_segment is not None:
                if (
                    not isinstance(feature_segment, dict)
                    or not isinstance(feature_segment.get("segment"), int)
                    or isinstance(feature_segment.get("segment"), bool)
                ):
                    raise FlagsmithAPIError(
                        "Malformed feature_segment in Flagsmith feature state response.",
                        detail=self._mask_detail(state),
                    )
            validated.append(dict(state))
        return validated

    def _get_paginated_mgmt(self, path: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        settings = self._require_full_settings()
        results: list[dict[str, Any]] = []
        next_url: str | None = path
        current_params = dict(params or {})
        while next_url is not None:
            payload = self._request_mgmt("GET", next_url, params=current_params or None)
            current_params = {}
            if isinstance(payload, list):
                results.extend(payload)
                break
            if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                raise FlagsmithAPIError(
                    f"Malformed paginated response from Flagsmith Management API on GET {next_url}.",
                    detail=self._mask_detail(payload),
                )
            results.extend(payload["results"])
            next_link = payload.get("next")
            if next_link is not None and not isinstance(next_link, str):
                raise FlagsmithAPIError(
                    f"Malformed pagination 'next' link on GET {next_url}.",
                    detail=self._mask_detail(payload),
                )
            if next_link and next_link.startswith(settings.flagsmith_management_api_url):
                next_url = next_link[len(settings.flagsmith_management_api_url) :]
            else:
                next_url = next_link
        return results

    def verify_flags_api(self) -> list[dict[str, Any]]:
        payload = self._request_flags("GET", "/flags/")
        if not isinstance(payload, list):
            raise FlagsmithAPIError(f"Unexpected /flags/ response payload: {type(payload).__name__}")
        return payload

    def evaluate_identity_flags(
        self,
        identifier: str,
        traits: Mapping[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Perform fresh transient remote evaluation for an identity without persisting writes."""
        if not identifier or not identifier.strip():
            raise ValueError("identifier must be a non-empty string")

        body: dict[str, Any] = {
            "identifier": identifier,
            "transient": True,
        }
        if traits:
            body["traits"] = [
                {
                    "trait_key": key,
                    "trait_value": value,
                    "transient": True,
                }
                for key, value in traits.items()
            ]

        logger.info(
            "Remote Flagsmith evaluation for identifier=%s (transient=True, env_key=%s)",
            identifier,
            mask_secret(self._settings.flagsmith_environment_key),
        )
        request_kwargs: dict[str, Any] = {
            "json": body,
            "headers": {"Cache-Control": "no-cache"},
        }
        if timeout_seconds is not None:
            request_kwargs["timeout"] = max(0.001, float(timeout_seconds))
        payload = self._request_flags("POST", "/identities/", **request_kwargs)
        if not isinstance(payload, dict) or not isinstance(payload.get("flags"), list):
            raise FlagsmithAPIError(
                f"Unexpected /identities/ response payload for '{identifier}': {type(payload).__name__}",
                detail=self._mask_detail(payload),
            )
        return payload

    def evaluate_flag_for_identity(
        self,
        identifier: str,
        feature_name: str,
        traits: Mapping[str, Any] | None = None,
        *,
        timeout_seconds: float | None = None,
    ) -> FlagEvaluationResult:
        """Evaluate a specific feature flag for an identity and return raw response + boolean."""
        raw_response = self.evaluate_identity_flags(
            identifier=identifier,
            traits=traits,
            timeout_seconds=timeout_seconds,
        )
        for flag_entry in raw_response["flags"]:
            feature = flag_entry.get("feature") if isinstance(flag_entry, dict) else None
            if isinstance(feature, dict) and feature.get("name") == feature_name:
                enabled = flag_entry.get("enabled")
                if not isinstance(enabled, bool):
                    raise FlagsmithAPIError(
                        f"Feature '{feature_name}' for '{identifier}' returned non-boolean 'enabled': {enabled!r}",
                        detail=self._mask_detail(raw_response),
                    )
                return FlagEvaluationResult(
                    identifier=identifier,
                    feature_name=feature_name,
                    enabled=enabled,
                    feature_state_value=flag_entry.get("feature_state_value"),
                    traits=dict(traits or {}),
                    raw_response=raw_response,
                )

        raise FlagsmithAPIError(
            f"Feature '{feature_name}' was not found in Flagsmith response for identity '{identifier}'.",
            detail=self._mask_detail(raw_response),
        )

    def inspect_environment(self) -> EnvironmentInspection:
        """Verify Management API + Flags API connectivity and determine v1 vs v2 versioning."""
        settings = self._require_full_settings()
        project = self.get_project()
        environment = self.get_environment()

        env_project_id = environment.get("project")
        if env_project_id != settings.flagsmith_project_id:
            raise FlagsmithAPIError(
                f"Environment {settings.flagsmith_environment_api_key!r} belongs to project "
                f"{env_project_id}, expected FLAGSMITH_PROJECT_ID={settings.flagsmith_project_id}."
            )

        env_id = int(environment["id"])
        if (
            settings.flagsmith_environment_id is not None
            and env_id != settings.flagsmith_environment_id
        ):
            raise FlagsmithAPIError(
                f"Resolved environment id {env_id} does not match "
                f"FLAGSMITH_ENVIRONMENT_ID={settings.flagsmith_environment_id}."
            )

        use_v2 = bool(environment.get("use_v2_feature_versioning", False))
        features = self.list_features(environment_id=env_id)
        segments = self.list_segments()
        self.verify_flags_api()

        return EnvironmentInspection(
            project_id=int(project["id"]),
            project_name=str(project["name"]),
            environment_id=env_id,
            environment_name=str(environment["name"]),
            environment_api_key=str(environment["api_key"]),
            use_v2_feature_versioning=use_v2,
            minimum_change_request_approvals=environment.get("minimum_change_request_approvals"),
            versioning_mode="v2" if use_v2 else "v1",
            flags_api_reachable=True,
            existing_feature_names=[str(f["name"]) for f in features],
            existing_segment_names=[str(s["name"]) for s in segments],
        )


def build_exact_tenant_segment_rules(tenant_id: str) -> list[dict[str, Any]]:
    """Return Flagsmith depth-2 SegmentRule tree matching tenant_id == tenant_id."""
    return [
        {
            "type": "ALL",
            "rules": [
                {
                    "type": "ANY",
                    "conditions": [
                        {
                            "operator": "EQUAL",
                            "property": "tenant_id",
                            "value": tenant_id,
                        }
                    ],
                }
            ],
        }
    ]


_MATCH = "MATCH"
_NO_MATCH = "NO_MATCH"
_INDETERMINATE = "INDETERMINATE"


def is_revision_segment(segment: Mapping[str, Any]) -> bool:
    """Return True if segment represents a historical revision rather than a live segment."""
    version_of = segment.get("version_of")
    return version_of is not None and version_of != segment.get("id")


def is_exact_tenant_segment(
    segment: Mapping[str, Any],
    tenant_id: str,
    *,
    feature_id: int | None = None,
) -> bool:
    """Return True iff segment is non-revision, feature-compatible, and has exactly one tenant_id EQUAL condition."""
    normalized_tenant = tenant_id.strip()
    if not normalized_tenant:
        return False
    if is_revision_segment(segment):
        return False
    bound_feature = segment.get("feature")
    if bound_feature is not None:
        if feature_id is None or bound_feature != feature_id:
            return False

    rules = segment.get("rules")
    if not isinstance(rules, list) or not rules:
        return False
    collected_conditions: list[dict[str, Any]] = []
    if not _collect_strict_positive_conditions(rules, collected_conditions, depth=1):
        return False
    if len(collected_conditions) != 1:
        return False
    cond = collected_conditions[0]
    return (
        not cond.get("delete")
        and cond.get("operator") == "EQUAL"
        and cond.get("property") == "tenant_id"
        and cond.get("value") == normalized_tenant
    )


def _collect_strict_positive_conditions(rules: Any, out: list[dict[str, Any]], *, depth: int) -> bool:
    if not isinstance(rules, list) or not rules or depth > 2:
        return False
    for rule in rules:
        if not isinstance(rule, dict):
            return False
        if rule.get("delete"):
            return False
        if rule.get("type") not in ("ALL", "ANY"):
            return False
        conditions = [c for c in (rule.get("conditions") or []) if not (isinstance(c, dict) and c.get("delete"))]
        nested = [r for r in (rule.get("rules") or []) if not (isinstance(r, dict) and r.get("delete"))]
        if not conditions and not nested:
            return False
        for cond in conditions:
            if not isinstance(cond, dict):
                return False
            out.append(cond)
        if nested and not _collect_strict_positive_conditions(nested, out, depth=depth + 1):
            return False
    return True


def segment_may_match_tenant(segment: Mapping[str, Any], tenant_id: str) -> tuple[bool, str | None]:
    """Conservatively check whether a segment can match tenant_id using 3-valued logic.

    Returns (True, reason) when the segment definitely matches OR when matching
    cannot be safely ruled out (unknown properties, unsupported operators,
    percentage splits, or malformed rules). Returns (False, None) ONLY when
    the segment is proven not to match tenant_id.
    """
    rules = segment.get("rules")
    if not isinstance(rules, list) or not rules:
        return True, "missing or malformed segment rules; matching behavior cannot be safely determined"

    status, reason = _combine_all([_eval_rule_for_tenant(rule, tenant_id) for rule in rules])
    if status == _NO_MATCH:
        return False, None
    return True, reason or "segment matching behavior cannot be safely ruled out from tenant_id alone"


def _combine_all(results: list[tuple[str, str | None]]) -> tuple[str, str | None]:
    if not results:
        return _INDETERMINATE, "empty rule list; matching behavior cannot be safely determined"
    if any(status == _NO_MATCH for status, _ in results):
        return _NO_MATCH, None
    indet_reasons = [reason for status, reason in results if status == _INDETERMINATE and reason]
    if any(status == _INDETERMINATE for status, _ in results):
        return _INDETERMINATE, "; ".join(indet_reasons) or "indeterminate condition in ALL rule"
    match_reasons = [reason for _, reason in results if reason]
    return _MATCH, "; ".join(match_reasons) or "ALL conditions match"


def _combine_any(results: list[tuple[str, str | None]]) -> tuple[str, str | None]:
    if not results:
        return _INDETERMINATE, "empty ANY rule; matching behavior cannot be safely determined"
    for status, reason in results:
        if status == _MATCH:
            return _MATCH, reason or "ANY condition matches"
    indet_reasons = [reason for status, reason in results if status == _INDETERMINATE and reason]
    if indet_reasons or any(status == _INDETERMINATE for status, _ in results):
        return _INDETERMINATE, "; ".join(indet_reasons) or "indeterminate condition in ANY rule"
    return _NO_MATCH, None


def _eval_rule_for_tenant(rule: Any, tenant_id: str) -> tuple[str, str | None]:
    if not isinstance(rule, dict):
        return _INDETERMINATE, "malformed segment rule (not an object)"
    if rule.get("delete"):
        return _INDETERMINATE, "deleted segment rule in live definition"

    rule_type = rule.get("type")
    raw_conditions = rule.get("conditions")
    raw_nested = rule.get("rules")
    if raw_conditions is not None and not isinstance(raw_conditions, list):
        return _INDETERMINATE, "malformed 'conditions' field in segment rule"
    if raw_nested is not None and not isinstance(raw_nested, list):
        return _INDETERMINATE, "malformed nested 'rules' field in segment rule"

    conditions = [c for c in (raw_conditions or []) if not (isinstance(c, dict) and c.get("delete"))]
    nested = [r for r in (raw_nested or []) if not (isinstance(r, dict) and r.get("delete"))]
    sub_results: list[tuple[str, str | None]] = [
        _eval_condition_for_tenant(cond, tenant_id) for cond in conditions
    ] + [_eval_rule_for_tenant(sub, tenant_id) for sub in nested]

    if not sub_results:
        return _INDETERMINATE, "empty segment rule block; matching behavior cannot be safely determined"

    if rule_type == "ALL":
        return _combine_all(sub_results)
    if rule_type == "ANY":
        return _combine_any(sub_results)
    if rule_type == "NONE":
        any_status, any_reason = _combine_any(sub_results)
        if any_status == _MATCH:
            return _NO_MATCH, None
        if any_status == _NO_MATCH:
            return _MATCH, "NONE rule matches because tenant_id does not trigger any exclusion"
        return _INDETERMINATE, (
            f"NONE rule cannot be safely ruled out ({any_reason or 'indeterminate exclusion'})"
        )
    return _INDETERMINATE, f"unsupported rule type {rule_type!r}"


def _eval_condition_for_tenant(cond: Any, tenant_id: str) -> tuple[str, str | None]:
    if not isinstance(cond, dict):
        return _INDETERMINATE, "malformed segment condition (not an object)"
    operator = cond.get("operator")
    prop = cond.get("property")
    val = cond.get("value")

    if operator == "PERCENTAGE_SPLIT":
        return _INDETERMINATE, "PERCENTAGE_SPLIT applies regardless of tenant_id"
    if not isinstance(prop, str) or not prop.strip():
        return _INDETERMINATE, "missing condition property; matching behavior cannot be safely determined"
    if prop != "tenant_id":
        return (
            _INDETERMINATE,
            f"condition on property {prop!r} cannot be safely ruled out from tenant_id alone",
        )

    if operator == "EQUAL":
        if not isinstance(val, str):
            return _INDETERMINATE, f"non-string EQUAL value {val!r} on tenant_id"
        return (_MATCH, f"tenant_id EQUAL {val!r}") if val == tenant_id else (_NO_MATCH, None)
    if operator == "NOT_EQUAL":
        if not isinstance(val, str):
            return _INDETERMINATE, f"non-string NOT_EQUAL value {val!r} on tenant_id"
        return (_MATCH, f"tenant_id NOT_EQUAL {val!r}") if val != tenant_id else (_NO_MATCH, None)
    if operator == "CONTAINS":
        if not isinstance(val, str):
            return _INDETERMINATE, f"non-string CONTAINS value {val!r} on tenant_id"
        return (_MATCH, f"tenant_id CONTAINS {val!r}") if val in tenant_id else (_NO_MATCH, None)
    if operator == "NOT_CONTAINS":
        if not isinstance(val, str):
            return _INDETERMINATE, f"non-string NOT_CONTAINS value {val!r} on tenant_id"
        return (_MATCH, f"tenant_id NOT_CONTAINS {val!r}") if val not in tenant_id else (_NO_MATCH, None)
    if operator == "IN":
        if not isinstance(val, str):
            return _INDETERMINATE, f"non-string IN value {val!r} on tenant_id"
        exact_items = val.split(",")
        trimmed_items = [item.strip() for item in exact_items]
        if tenant_id in exact_items:
            return _MATCH, f"tenant_id IN {val!r}"
        if tenant_id in trimmed_items:
            return _INDETERMINATE, f"tenant_id IN {val!r} (whitespace-ambiguous match)"
        return _NO_MATCH, None
    if operator == "REGEX":
        return (
            _INDETERMINATE,
            "REGEX matching semantics cannot currently be independently guaranteed against Flagsmith's segment evaluator",
        )
    if operator == "IS_SET":
        return _MATCH, "tenant_id IS_SET"
    if operator == "IS_NOT_SET":
        return _NO_MATCH, None

    return (
        _INDETERMINATE,
        f"unsupported condition operator {operator!r} on tenant_id cannot be safely evaluated",
    )


def _validate_version_feature_state_payload(
    payload: Mapping[str, Any],
    *,
    require_segment: bool,
    allow_environment_default: bool,
) -> dict[str, Any]:
    if not isinstance(payload.get("enabled"), bool):
        raise ValueError("Feature state payload must include boolean 'enabled'")
    fsv = payload.get("feature_state_value")
    if not isinstance(fsv, dict) or fsv.get("type") not in ("unicode", "int", "bool", "", None):
        raise ValueError("Feature state payload must include valid 'feature_state_value' dict")
    feature_segment = payload.get("feature_segment")
    if feature_segment is None:
        if require_segment or not allow_environment_default:
            raise ValueError("Refusing to modify environment default feature state (feature_segment is None)")
    else:
        if (
            not isinstance(feature_segment, dict)
            or not isinstance(feature_segment.get("segment"), int)
            or isinstance(feature_segment.get("segment"), bool)
            or feature_segment.get("segment") <= 0
        ):
            raise ValueError("feature_segment must be a dict with positive integer 'segment'")
        priority = feature_segment.get("priority")
        if priority is not None and (
            not isinstance(priority, int) or isinstance(priority, bool) or priority < 0
        ):
            raise ValueError("feature_segment.priority must be a non-negative integer")
    return copy.deepcopy(dict(payload))


def _safe_json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return response.text
