"""Strict Pydantic v2 schemas for ACLs, document freshness, and retrieval results."""

from __future__ import annotations

import math
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _require_non_blank(value: str, field_name: str) -> str:
    """Reject strings containing only whitespace."""
    if not value.strip():
        raise ValueError(f"{field_name} must not be blank")
    return value


def _require_clean_str_list(values: list[str], field_name: str) -> list[str]:
    """Ensure every item in a string list is non-blank and stripped."""
    cleaned: list[str] = []
    for item in values:
        _require_non_blank(item, field_name)
        cleaned.append(item.strip())
    return cleaned


class AccessContext(BaseModel):
    """Caller identity, roles, and group memberships used for pre-filter authorization."""

    model_config = ConfigDict(extra="forbid", strict=True)

    user_id: str = Field(min_length=1)
    roles: list[str] = Field(default_factory=list)
    groups: list[str] = Field(default_factory=list)
    is_admin: bool = False

    @field_validator("user_id")
    @classmethod
    def _validate_user_id(cls, value: str) -> str:
        return _require_non_blank(value, "user_id")

    @field_validator("roles", "groups")
    @classmethod
    def _validate_acl_lists(cls, values: list[str], info) -> list[str]:
        return _require_clean_str_list(values, info.field_name)


class FreshnessPolicy(BaseModel):
    """Recency and tombstone rules evaluated at query time."""

    model_config = ConfigDict(extra="forbid", strict=True)

    as_of_epoch_s: int = Field(ge=0)
    max_age_seconds: int = Field(ge=1)
    allow_deleted: bool = False


class DocumentRecord(BaseModel):
    """Versioned enterprise document chunk with ACL metadata and updated timestamp."""

    model_config = ConfigDict(extra="forbid", strict=True)

    doc_id: str = Field(min_length=1)
    version: int = Field(ge=1)
    title: str = Field(min_length=1)
    content: str = Field(min_length=1)
    owner_id: str = Field(min_length=1)
    allowed_users: list[str] = Field(default_factory=list)
    allowed_roles: list[str] = Field(default_factory=list)
    allowed_groups: list[str] = Field(default_factory=list)
    updated_at_epoch_s: int = Field(ge=0)
    is_deleted: bool = False

    @field_validator("doc_id", "title", "content", "owner_id")
    @classmethod
    def _validate_non_blank_fields(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)

    @field_validator("allowed_users", "allowed_roles", "allowed_groups")
    @classmethod
    def _validate_doc_acls(cls, values: list[str], info) -> list[str]:
        return _require_clean_str_list(values, info.field_name)


class RetrievalResult(BaseModel):
    """Authorized, fresh retrieval output with explicit counters for skipped records."""

    model_config = ConfigDict(extra="forbid", strict=True)

    doc_id: str = Field(min_length=1)
    version: int = Field(ge=1)
    title: str = Field(min_length=1)
    content: str = Field(min_length=1)
    score: float
    age_seconds: int = Field(ge=0)
    updated_at_epoch_s: int = Field(ge=0)

    @field_validator("doc_id", "title", "content")
    @classmethod
    def _validate_non_blank_out(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)

    @field_validator("score")
    @classmethod
    def _validate_finite_score(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("score must be finite")
        return value


class RetrievalResponse(BaseModel):
    """Response container returned by permission-aware fresh retrieval."""

    model_config = ConfigDict(extra="forbid", strict=True)

    results: list[RetrievalResult]
    denied_count: int = Field(ge=0)
    stale_or_deleted_count: int = Field(ge=0)

    @model_validator(mode="after")
    def _validate_counts(self) -> "RetrievalResponse":
        if self.denied_count < 0 or self.stale_or_deleted_count < 0:
            raise ValueError("counts must be non-negative")
        return self
