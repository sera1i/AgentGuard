# AgentGuard

[![Architecture diagram of sera1i/agentguard](https://gitdiagram.com/sera1i/agentguard/diagram.png)](https://gitdiagram.com/sera1i/agentguard?utm_source=readme&utm_medium=picture)

**AgentGuard** is a security gateway and audit console for AI agents in small startups (B.Tech CSE, DIATM / MAKAUT). It sits between AI agents and tools to authenticate requests, enforce deterministic rule-based access control (`ALLOW`, `BLOCK`, `HOLD`), hold risky actions for human approval, generate advisory AI explanations, and anchor tamper-evident SHA-256 hashes on Ethereum (local EVM tester or Sepolia testnet).

---

## Architecture

```text
AI Agent (Support / Finance)
        │  (Agent API Key)
        ▼
┌───────────────────────────────────────────┐
│            AgentGuard Gateway             │
│  1. Authenticate agent (Argon2id hash)    │
│  2. Evaluate fixed policy rules (<1s)     │
│  3. Log decision & enqueue chain hash     │
└───────┬───────────────┬───────────────┬───┘
        │ ALLOW         │ HOLD          │ BLOCK / HOLD
        ▼               ▼               ▼
  Dummy Tools     Admin Approval   AI Investigator
 (Customer DB,    (Single-Screen   (Advisory LLM,
  Finance, Email)  Approve/Reject)  never overrides)
        │                               │
        └───────────────┬───────────────┘
                        ▼
        PostgreSQL 18 + AgentGuardAudit.sol (EVM)
```

---

## Key Features

- **Authentication & RBAC**: Secure JWT login for `admin` (full control) and `auditor`/`viewer` (read-only logs and verification), with Argon2id-hashed passwords and agent credentials.
- **Dynamic Agent & Tool Registry**: Register/disable agents, rotate agent API keys, and add new tools or permissions without modifying gateway decision code.
- **Deterministic Policy Gateway**: Default-deny rule engine (`ALLOW`, `BLOCK`, `HOLD`) completing policy decisions in under 1 second, independent of LLM or blockchain availability.
- **Single-Screen Human Approvals**: Held actions (such as external emails without sensitive data) pause until an administrator approves or rejects them from one screen.
- **AI Investigator (Advisory Only)**: Connects to an OpenAI-compatible LLM API (or local mock/fallback) to explain `BLOCK` and `HOLD` decisions without ever overriding policy.
- **Prompt Injection Demo**: End-to-end scenario where a support agent reads a fake customer email containing a hidden instruction, requests finance records, is blocked, explained by the AI investigator, logged, hash-anchored, and surfaced as an admin alert.
- **Tamper-Evident Blockchain Verification**: `AgentGuardAudit.sol` stores only `recordId`, `dataHash`, and `timestamp` on-chain (writable only by the backend wallet). Pending hashes are queued and retried if RPC is unavailable, and any PostgreSQL log tampering triggers a hash mismatch on verification.
- **Modern Web Dashboard**: Warm cream (`#fdf5f4` / `#fdf5e6`) animated topographic canvas (`topo.js`) with frosted-glass surfaces, real-time updates, an in-app **Application Guide** (`/guide`), and a **Privacy & AI Governance** disclosure modal covering Overview/Simulator, Approvals, Prompt Demo, Alerts, Agents & Permissions, and Audit Logs & Verification.
- **Compliance & Security Hardening**: HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`), live `/api/v1/audit/compliance-summary` posture endpoint, and India-first DPDP / CERT-In alignment documented in [COMPLIANCE.md](COMPLIANCE.md).

---

## Repository Structure

```text
AgentGuard/
├── backend/
│   ├── alembic/              # Database migrations
│   ├── app/
│   │   ├── ai/               # Advisory LLM investigator
│   │   ├── alerts/           # Admin security alerts API
│   │   ├── approvals/        # Held-action approval workflow
│   │   ├── audit/            # Request logs, chain status & hash verification
│   │   ├── auth/             # JWT auth, Argon2id hashing & RBAC
│   │   ├── chain/            # web3.py EVM client, canonical hashing & retry worker
│   │   ├── db/               # SQLAlchemy models, session & idempotent seed
│   │   ├── gateway/          # Deterministic policy engine & gateway router
│   │   ├── registry/         # Agents, tools & permissions management
│   │   ├── simulator/        # Agent simulator & prompt injection demo
│   │   ├── static/           # Web dashboard (index.html, styles.css, topo.js, app.js)
│   │   ├── tools/            # Simulated tools (customer_db, finance_records, email)
│   │   ├── config.py         # Pydantic settings
│   │   └── main.py           # FastAPI app factory, security headers & SPA serving
│   └── tests/                # Backend unit & integration tests (31 tests)
├── contracts/
│   ├── src/AgentGuardAudit.sol
│   └── README.md
├── e2e/                      # Opaque-box E2E & Playwright browser suite (134 tests)
│   ├── helpers/
│   ├── tests/
│   └── README.md
├── scripts/
│   └── pg_local.sh           # Local PostgreSQL 18 cluster helper
├── COMPLIANCE.md             # India-first DPDP/CERT-In, AI governance & SBOM
├── FRONTEND_HANDOFF.md       # Frontend design system & API handoff
├── .env.example              # Environment variable template
└── pyproject.toml            # Python project, pytest & ruff configuration
```

---

## Prerequisites

- **Python**: `>= 3.14` (virtual environments in `.venv/` and `e2e/.venv/`)
- **PostgreSQL**: Local PostgreSQL 18 cluster managed via `scripts/pg_local.sh` (or external PostgreSQL)
- **Playwright Chromium**: Pre-cached for browser E2E tests

---

## Quick Start

### 1. Configure Environment

Copy `.env.example` to `.env` and set your secrets and seed passwords:

```bash
cp .env.example .env
```

Key environment variables:

| Variable | Default / Example | Purpose |
|---|---|---|
| `DATABASE_URL` | `postgresql+psycopg://agentguard:agentguard@127.0.0.1:5432/agentguard` | PostgreSQL connection string |
| `JWT_SECRET` | *(32-byte random secret)* | JWT signing key |
| `LLM_MODE` | `mock` | `mock` or `openai_compatible` |
| `LLM_API_KEY` | *(empty)* | External LLM API key (never committed) |
| `LLM_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible API base URL |
| `LLM_MODEL` | `gpt-4o-mini` | Model identifier |
| `ETH_MODE` | `tester` | `tester` (local EVM) or `rpc` (Sepolia / external RPC) |
| `ETH_RPC_URL` | *(empty)* | Ethereum Sepolia RPC URL when `ETH_MODE=rpc` |
| `ETH_CONTRACT_ADDRESS` | *(empty)* | Deployed `AgentGuardAudit` address |
| `ETH_BACKEND_PRIVATE_KEY` | *(empty)* | Backend signer private key (never committed) |
| `SEED_ADMIN_USER` / `SEED_ADMIN_PASSWORD` | `admin` / *(set in `.env`)* | Seeded administrator account |
| `SEED_VIEWER_USER` / `SEED_VIEWER_PASSWORD` | `auditor` / *(set in `.env`)* | Seeded read-only auditor account |

### 2. Start PostgreSQL

```bash
./scripts/pg_local.sh start
./scripts/pg_local.sh status
```

### 3. Run the Application

```bash
set -a; source .env; set +a
cd backend
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

*(If port `8000` is already in use on your machine, pass another port such as `--port 8123`.)*

Open `http://127.0.0.1:8000` in your browser to access the AgentGuard dashboard.

---

## Initial Permission Policy

| Agent | Customer Database | Finance Records | Email |
|---|---|---|---|
| **Support agent** | `read`: **ALLOW** | **BLOCK** | Internal: **ALLOW** · External: **HOLD** |
| **Finance agent** | **BLOCK** | `read`: **ALLOW** | Internal: **ALLOW** · External: **HOLD** |

- Any external email containing data marked sensitive (`sensitive`, `confidential`, `ssn`, `salary`, `payroll`, `ledger`, `secret`) is **BLOCKED** (never merely held).
- Unregistered or disabled agents are rejected.

---

## Testing & Linting

### Backend Unit Tests & Ruff

```bash
# Run backend unit tests (31 tests)
.venv/bin/pytest backend/tests -v

# Lint and format check
.venv/bin/ruff check backend
.venv/bin/ruff format --check backend
```

### Opaque-Box E2E & Browser Suite

See [e2e/README.md](file:///home/sera1i/Desktop/AgentGuard/e2e/README.md) for full options.

```bash
# 1. Pre-live harness self-test (6 tests)
e2e/.venv/bin/pytest -c e2e/pyproject.toml -m selftest -v

# 2. Live-stack E2E + Playwright browser tests (against running server)
set -a; source .env; set +a
AGENTGUARD_E2E_MODE=live \
AGENTGUARD_BASE_URL=http://127.0.0.1:8000 \
AGENTGUARD_FRONTEND_URL=http://127.0.0.1:8000 \
e2e/.venv/bin/pytest -c e2e/pyproject.toml -m "not selftest" -v
```

---

## Real-World Testing (Live LLM + Ethereum Sepolia)

1. **Wire a Live LLM API** in `.env`:
   ```ini
   LLM_MODE=openai_compatible
   LLM_API_KEY=your-real-api-key
   LLM_BASE_URL=https://api.openai.com/v1
   LLM_MODEL=gpt-4o-mini
   ```
2. **Deploy `contracts/src/AgentGuardAudit.sol` to Sepolia** (passing your backend wallet address as `_backendWriter`) and set in `.env`:
   ```ini
   ETH_MODE=rpc
   ETH_RPC_URL=https://eth-sepolia.galchemy.com/v2/YOUR_KEY
   ETH_CONTRACT_ADDRESS=0xYourDeployedContractAddress
   ETH_BACKEND_PRIVATE_KEY=0xYourBackendWalletPrivateKey
   ETH_CHAIN_ID=11155111
   ```
3. **Connect an External Agent**: Register an agent in `/agents` to get its one-time `X-Agent-Key` and send tool requests to `POST /api/v1/gateway/execute`:
   ```bash
   curl -X POST http://127.0.0.1:8000/api/v1/gateway/execute \
     -H "Content-Type: application/json" \
     -H "X-Agent-Key: <YOUR_AGENT_KEY>" \
     -d '{"tool":"customer_db","operation":"read","payload":{"customer_id":"cust_1001"}}'
   ```
4. **Verify On-Chain & Tamper Detection**: Click **Verify** in `/logs` to inspect the Sepolia `tx_hash`, or edit a PostgreSQL `request_logs` row and re-verify to observe `MISMATCH`.
