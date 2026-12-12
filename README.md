# AgentGuard

[![Architecture diagram of sera1i/agentguard](https://gitdiagram.com/sera1i/agentguard/diagram.png)](https://gitdiagram.com/sera1i/agentguard?utm_source=readme&utm_medium=picture)

AgentGuard AI Agent Security Gateway.

## Structure

- `backend/` — FastAPI application, security gateway, simulator, and static UI
- `contracts/` — API / policy contracts
- `e2e/` — End-to-end tests
- `scripts/` — Helper scripts

## Development

```bash
# Run backend tests
.venv/bin/pytest

# Lint
.venv/bin/ruff check backend
```
