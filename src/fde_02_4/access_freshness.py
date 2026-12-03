"""Permission-aware and freshness-aware document retrieval."""

from __future__ import annotations

import math
import re

from fde_02_4.schemas import (
    AccessContext,
    DocumentRecord,
    FreshnessPolicy,
    RetrievalResponse,
    RetrievalResult,
    _require_non_blank,
)


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_]+", text.lower()))


def is_document_authorized(doc: DocumentRecord, ctx: AccessContext) -> bool:
    """Evaluate user/role/group/owner/admin ACLs before ranking or returning content."""
    if ctx.is_admin:
        return True
    if doc.owner_id == ctx.user_id:
        return True
    if ctx.user_id in doc.allowed_users:
        return True
    if set(ctx.roles).intersection(doc.allowed_roles):
        return True
    if set(ctx.groups).intersection(doc.allowed_groups):
        return True
    return False


def _latest_version_per_doc(docs: list[DocumentRecord]) -> dict[str, DocumentRecord]:
    """Keep the highest version per doc_id and reject duplicate (doc_id, version) entries."""
    seen_versions: set[tuple[str, int]] = set()
    latest: dict[str, DocumentRecord] = {}
    for doc in docs:
        key = (doc.doc_id, doc.version)
        if key in seen_versions:
            raise ValueError(
                f"Duplicate document version found for doc_id={doc.doc_id!r}, version={doc.version}"
            )
        seen_versions.add(key)

        current = latest.get(doc.doc_id)
        if current is None or doc.version > current.version:
            latest[doc.doc_id] = doc
    return latest


def retrieve_authorized_fresh_docs(
    query: str,
    documents: list[DocumentRecord],
    access_context: AccessContext,
    policy: FreshnessPolicy,
    top_k: int = 5,
) -> RetrievalResponse:
    """Filter unauthorized, deleted, future-dated, or stale records before scoring and ranking."""
    _require_non_blank(query, "query")
    if top_k < 1:
        raise ValueError("top_k must be at least 1")

    q_toks = _tokens(query)
    if not q_toks or not documents:
        return RetrievalResponse(results=[], denied_count=0, stale_or_deleted_count=0)

    latest_docs = _latest_version_per_doc(documents)
    denied_count = 0
    stale_or_deleted_count = 0
    scored: list[RetrievalResult] = []

    for doc in latest_docs.values():
        if not is_document_authorized(doc, access_context):
            denied_count += 1
            continue

        if doc.is_deleted and not policy.allow_deleted:
            stale_or_deleted_count += 1
            continue

        if doc.updated_at_epoch_s > policy.as_of_epoch_s:
            stale_or_deleted_count += 1
            continue

        age_seconds = policy.as_of_epoch_s - doc.updated_at_epoch_s
        if age_seconds > policy.max_age_seconds:
            stale_or_deleted_count += 1
            continue

        doc_toks = _tokens(f"{doc.title} {doc.content}")
        overlap = len(q_toks.intersection(doc_toks))
        if overlap == 0:
            continue

        score = overlap / math.sqrt(len(doc_toks) if doc_toks else 1)
        scored.append(
            RetrievalResult(
                doc_id=doc.doc_id,
                version=doc.version,
                title=doc.title,
                content=doc.content,
                score=score,
                age_seconds=age_seconds,
                updated_at_epoch_s=doc.updated_at_epoch_s,
            )
        )

    scored.sort(key=lambda item: (-item.score, -item.version, item.doc_id))
    return RetrievalResponse(
        results=scored[:top_k],
        denied_count=denied_count,
        stale_or_deleted_count=stale_or_deleted_count,
    )
