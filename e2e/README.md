# AgentGuard Opaque-Box E2E Test Suite (`e2e/`)

Isolated end-to-end verification suite for AgentGuard covering Tiers 1–4 (`R1`–`R5`), PostgreSQL tamper forensics, local EVM smart contract checks, LLM outage resilience, and Playwright Chromium browser/UI verification.

## Isolation Rules

- Runs in its own virtual environment (`e2e/.venv`) configured via `e2e/pyproject.toml`.
- **Zero imports** from `backend/`, `frontend/`, `contracts/`, or `scripts/`.
- Interacts with AgentGuard strictly as an opaque box over HTTP (`/api/v1/*`, `/health`), Playwright Chromium, PostgreSQL TCP (tamper-injection and password-hash checks only), and EVM JSON-RPC (`web3.py`).

## Setup

```bash
python3 -m venv /home/sera1i/Desktop/AgentGuard/e2e/.venv
/home/sera1i/Desktop/AgentGuard/e2e/.venv/bin/pip install --upgrade pip
/home/sera1i/Desktop/AgentGuard/e2e/.venv/bin/pip install -e /home/sera1i/Desktop/AgentGuard/e2e
```

Playwright uses the pre-cached Chromium binaries under `~/.cache/ms-playwright/` (`chromium_headless_shell-*` / `chromium-*`) or `PLAYWRIGHT_EXECUTABLE_PATH` without downloading browsers.

## Running Tests

### 1. Pre-Live Harness Self-Test (`-m selftest`)
Verifies helpers (`config`, `api`, `llm`, `harness`, `chain`, `browser`) against the in-process `ContractMockServer` and cached Chromium:

```bash
/home/sera1i/Desktop/AgentGuard/e2e/.venv/bin/pytest \
  -c /home/sera1i/Desktop/AgentGuard/e2e/pyproject.toml \
  -m selftest -v
```

### 2. Live-Stack E2E Execution (`-m "not selftest"`)
Non-selftest tiers (`tier1`, `tier2`, `tier3`, `tier4`, `browser`) **never** fall back to `ContractMockServer`. Set `AGENTGUARD_E2E_MODE=live` and target the running stack:

```bash
AGENTGUARD_E2E_MODE=live \
AGENTGUARD_BASE_URL=http://127.0.0.1:8000 \
AGENTGUARD_FRONTEND_URL=http://127.0.0.1:8000 \
DATABASE_URL=postgresql+psycopg://agentguard:agentguard@127.0.0.1:5432/agentguard \
ETH_RPC_URL=http://127.0.0.1:8545 \
ETH_CONTRACT_ADDRESS=0x0000000000000000000000000000000000000000 \
SEED_ADMIN_USER=admin \
SEED_ADMIN_PASSWORD=your-admin-password \
SEED_VIEWER_USER=auditor \
SEED_VIEWER_PASSWORD=your-viewer-password \
/home/sera1i/Desktop/AgentGuard/e2e/.venv/bin/pytest \
  -c /home/sera1i/Desktop/AgentGuard/e2e/pyproject.toml \
  -m "not selftest" -v
```

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `AGENTGUARD_E2E_MODE` | `mock` | `"mock"` (selftest only) or `"live"` (required for Tiers 1–4 & browser) |
| `AGENTGUARD_BASE_URL` | `http://127.0.0.1:8000` | FastAPI backend base URL |
| `AGENTGUARD_FRONTEND_URL` | `$AGENTGUARD_BASE_URL` | Frontend SPA base URL |
| `DATABASE_URL` | `postgresql+psycopg://agentguard:agentguard@127.0.0.1:5432/agentguard` | PostgreSQL DSN (normalized automatically for `psycopg`) |
| `ETH_RPC_URL` | `http://127.0.0.1:8545` | Local EVM JSON-RPC or Sepolia RPC URL |
| `ETH_CONTRACT_ADDRESS` | `""` | Deployed `AgentGuardAudit` contract address |
| `ETH_NON_BACKEND_PRIVATE_KEY` | ephemeral | Secondary EVM private key for `onlyBackendWriter` revert checks |
| `SEED_ADMIN_USER` / `ADMIN_USER` | `admin` | Seeded administrator username |
| `SEED_ADMIN_PASSWORD` / `ADMIN_PASSWORD` | `""` | Seeded administrator password |
| `SEED_VIEWER_USER` / `VIEWER_USER` | `auditor` | Seeded viewer/auditor username |
| `SEED_VIEWER_PASSWORD` / `VIEWER_PASSWORD` | `""` | Seeded viewer/auditor password |
| `PLAYWRIGHT_EXECUTABLE_PATH` | auto-discovered | Explicit Chromium binary override |
| `E2E_SCREENSHOT_DIR` | `e2e/artifacts/screenshots` | Directory for captured browser screenshots |
| `LLM_MOCK_PORT` | `0` | Port for `LocalOpenAIMockServer` (`0` = ephemeral free port) |
