"""Tests for permission-aware retrieval, tombstones, freshness, and version integrity."""

import pytest

from fde_02_4.access_freshness import retrieve_authorized_fresh_docs
from fde_02_4.schemas import AccessContext, DocumentRecord, FreshnessPolicy


def test_enforces_acls_before_returning_restricted_docs() -> None:
    now = 1_770_000_000
    policy = FreshnessPolicy(as_of_epoch_s=now, max_age_seconds=86_400)
    docs = [
        DocumentRecord(
            doc_id="doc-secret",
            version=1,
            title="Executive Layoff Memo",
            content="Confidential dispatch restructuring plan for Q1.",
            owner_id="exec-1",
            allowed_roles=["vp"],
            updated_at_epoch_s=now - 100,
        ),
        DocumentRecord(
            doc_id="doc-ops",
            version=1,
            title="Dispatch Runbook",
            content="Standard dispatch escalation steps for late freight.",
            owner_id="ops-lead",
            allowed_groups=["dispatch-ops"],
            updated_at_epoch_s=now - 200,
        ),
    ]

    analyst = AccessContext(
        user_id="u-10",
        roles=["analyst"],
        groups=["dispatch-ops"],
    )
    resp = retrieve_authorized_fresh_docs("dispatch", docs, analyst, policy)
    assert [r.doc_id for r in resp.results] == ["doc-ops"]
    assert resp.denied_count == 1
    assert resp.stale_or_deleted_count == 0


def test_filters_stale_deleted_and_future_dated_docs_and_prefers_latest_version() -> None:
    now = 1_770_000_000
    policy = FreshnessPolicy(as_of_epoch_s=now, max_age_seconds=3_600)
    docs = [
        DocumentRecord(
            doc_id="policy-1",
            version=1,
            title="Surcharge Policy v1",
            content="Old surcharge rate of 5 percent applies to all shipments.",
            owner_id="u-1",
            allowed_users=["u-1"],
            updated_at_epoch_s=now - 10_000,
        ),
        DocumentRecord(
            doc_id="policy-1",
            version=2,
            title="Surcharge Policy v2",
            content="Updated surcharge rate of 8 percent applies to priority shipments.",
            owner_id="u-1",
            allowed_users=["u-1"],
            updated_at_epoch_s=now - 600,
        ),
        DocumentRecord(
            doc_id="doc-revoked",
            version=1,
            title="Revoked Tariff Notice",
            content="Deprecated surcharge notice no longer active.",
            owner_id="u-1",
            allowed_users=["u-1"],
            updated_at_epoch_s=now - 120,
            is_deleted=True,
        ),
        DocumentRecord(
            doc_id="doc-future",
            version=1,
            title="Future Surcharge Schedule",
            content="Future surcharge schedule dated ahead of policy clock.",
            owner_id="u-1",
            allowed_users=["u-1"],
            updated_at_epoch_s=now + 600,
        ),
    ]

    ctx = AccessContext(user_id="u-1")
    resp = retrieve_authorized_fresh_docs("surcharge", docs, ctx, policy)
    assert len(resp.results) == 1
    assert resp.results[0].version == 2
    assert "8 percent" in resp.results[0].content
    assert resp.stale_or_deleted_count == 2


def test_rejects_duplicate_doc_id_and_version() -> None:
    now = 1_770_000_000
    policy = FreshnessPolicy(as_of_epoch_s=now, max_age_seconds=3_600)
    docs = [
        DocumentRecord(
            doc_id="dup-1",
            version=1,
            title="Draft A",
            content="Dispatch policy draft A.",
            owner_id="u-1",
            allowed_users=["u-1"],
            updated_at_epoch_s=now - 100,
        ),
        DocumentRecord(
            doc_id="dup-1",
            version=1,
            title="Draft B",
            content="Dispatch policy draft B.",
            owner_id="u-1",
            allowed_users=["u-1"],
            updated_at_epoch_s=now - 50,
        ),
    ]

    ctx = AccessContext(user_id="u-1")
    with pytest.raises(ValueError, match="Duplicate document version"):
        retrieve_authorized_fresh_docs("dispatch", docs, ctx, policy)
