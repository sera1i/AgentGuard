# AgentGuard — Compliance, Security & AI Governance

> **Note:** This document records the technical compliance controls, AI governance posture, data retention schedule, incident response procedure, and Software Bill of Materials (SBOM) for **AgentGuard** (B.Tech CSE capability showcase & startup security gateway). It is an engineering & governance reference, not formal legal advice.

---

## 1. India-First Regulatory Alignment

| Framework | AgentGuard Control & Posture |
|---|---|
| **DPDP Act, 2023 & DPDP Rules, 2025** | Minimal data collection; dummy data only in v1.0; personal data & full payloads remain off-chain in PostgreSQL; role-based access control (`admin`, `viewer`/`auditor`). |
| **CERT-In Directions, 2022** | Gateway audit logs (`RequestLog`, `Alert`, `Approval`, `PermissionChange`) are structured for **180-day retention**; incident response procedure targets **6-hour reporting** for reportable cyber incidents. |
| **India AI Governance Guidelines** | Deterministic rule-based access control (`ALLOW` / `BLOCK` / `HOLD`), mandatory human-in-the-loop approval for external actions, advisory-only AI explanations, and prompt-injection safeguards. |

---

## 2. AI Transparency & Responsible AI Policy

- **Advisory Only**: The AI Investigator (`backend/app/ai/investigator.py`) explains `BLOCK` and `HOLD` decisions in plain language. It **cannot** override a deterministic policy rule.
- **Fail-Closed Guarantee**: If the external LLM API is unavailable, rule-based policy decisions continue in under 1 second and never allow a blocked action.
- **No Model Training on User Data**: AgentGuard does not train custom models on customer or log data.
- **Adversarial & Prompt Injection Controls**: Built-in prompt injection demonstration (`POST /api/v1/demo/prompt-injection`) and sensitive-data keyword blocking on external emails (`tools/simulated.py`).

---

## 3. Data Retention & Privacy-by-Design

| Data Category | Storage Location | Retention / Protection |
|---|---|---|
| **Users & Credentials** | PostgreSQL (`users`, `agents`) | Passwords and agent API keys stored strictly as **Argon2id** hashes; raw keys shown once at creation/rotation. |
| **Gateway Request Logs** | PostgreSQL (`request_logs`) | Retained for audit & CERT-In 180-day alignment; exportable/verifiable via `/api/v1/audit/logs`. |
| **On-Chain Audit Anchors** | `AgentGuardAudit.sol` (EVM) | Stores **only** `recordId` (`bytes32`), `dataHash` (`bytes32`), and block `timestamp`. Zero PII, prompts, or emails on-chain. |
| **Secrets & Keys** | `.env` (excluded from git) | `JWT_SECRET`, `LLM_API_KEY`, `ETH_BACKEND_PRIVATE_KEY` are never committed to source control. |

---

## 4. Incident Response & Containment Procedure

1. **Detect**: Monitor `/alerts` (`HIGH` severity prompt-injection & policy violation alerts) and `/logs` hash verification mismatches.
2. **Contain**: Immediately disable compromised agents via `PATCH /api/v1/registry/agents/{id}/status` and rotate credentials via `POST /api/v1/registry/agents/{id}/rotate-key`.
3. **Preserve & Investigate**: Freeze PostgreSQL audit rows and verify canonical SHA-256 hashes against on-chain `AgentGuardAudit` records via `POST /api/v1/audit/verify`.
4. **Notify**: Escalate reportable incidents within **6 hours** per CERT-In Directions, 2022, and document remediation.

---

## 5. Third-Party & Subprocessor Disclosures

- **Database**: PostgreSQL 18 (local or managed).
- **LLM Investigator (Optional)**: Configured via `LLM_BASE_URL` / `LLM_MODEL` (`mock` locally, or OpenAI-compatible API when `LLM_MODE=openai_compatible`).
- **Blockchain Network**: Local EVM tester (`ETH_MODE=tester`) or Ethereum Sepolia Testnet (`ETH_MODE=rpc`).

---

## 6. Software Bill of Materials (SBOM — Core Backend)

Key open-source dependencies observed in `.venv`:

| Package | Version | Role |
|---|---|---|
| `fastapi` | `0.167.0` | REST API framework |
| `uvicorn` | `0.56.0` | ASGI server |
| `sqlalchemy` | `2.1.10` | ORM & PostgreSQL persistence |
| `alembic` | `1.20.1` | Database schema migrations |
| `psycopg` / `psycopg-binary` | `3.3.10` | PostgreSQL driver |
| `pydantic` / `pydantic-settings` | `2.14.4` / `2.16.4` | Schema validation & `.env` config |
| `argon2-cffi` | `25.1.0` | Argon2id password & API-key hashing |
| `PyJWT` | `2.15.1` | JWT authentication |
| `httpx` | `0.29.0` | Async/sync HTTP client for LLM API |
| `starlette` | `1.10.0` | ASGI toolkit |
| `pytest` / `ruff` | `9.2.0` / `0.17.7` | Testing & linting (dev) |
