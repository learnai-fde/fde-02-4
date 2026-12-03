"""FDE Module 02.4: Permission-Aware Retrieval & Freshness."""

from fde_02_4.access_freshness import retrieve_authorized_fresh_docs
from fde_02_4.schemas import (
    AccessContext,
    DocumentRecord,
    FreshnessPolicy,
    RetrievalResult,
)

__all__ = [
    "AccessContext",
    "DocumentRecord",
    "FreshnessPolicy",
    "RetrievalResult",
    "retrieve_authorized_fresh_docs",
]
