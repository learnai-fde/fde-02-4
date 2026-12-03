# fde-02-4: Permission-Aware Retrieval & Freshness

Reference implementation for **FDE Module 02.4 (Permission-Aware Retrieval & Freshness)**.

This module demonstrates how to enforce user, role, group, owner, and admin access controls **before** scoring or returning documents, reject duplicate `(doc_id, version)` records, resolve the latest version per document ID, filter out future-dated, soft-deleted (tombstoned), or stale records against a deterministic freshness policy, and track skipped record counts (`denied_count` and `stale_or_deleted_count`).

## Repository Structure

```text
fde-02-4/
├── .github/
│   └── workflows/
│       └── pytest.yml
├── .env.example
├── .gitignore
├── pyproject.toml
├── README.md
├── src/
│   └── fde_02_4/
│       ├── __init__.py
│       ├── schemas.py
│       └── access_freshness.py
└── tests/
    ├── __init__.py
    └── test_access_freshness.py
