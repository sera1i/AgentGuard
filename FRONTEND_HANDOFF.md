# AgentGuard — Frontend Developer Handoff

This document provides everything needed to develop, style, and verify the **AgentGuard** frontend.

---

## 1. Current Frontend Files

- **Entry HTML**: `backend/app/static/index.html`
- **Stylesheet & Design Tokens**: `backend/app/static/styles.css`
- **SPA Application Logic**: `backend/app/static/app.js`

The FastAPI backend serves these static files directly and handles SPA routing fallback.

---

## 2. Design System (Steep — Light Editorial Theme)

All design tokens are defined in `:root` inside `backend/app/static/styles.css`:

| Token | Value | Usage |
|---|---|---|
| `--color-ink-black` | `#17191c` | Primary text, filled pill CTAs |
| `--color-paper-white` | `#ffffff` | Page canvas, elevated floating artifacts |
| `--color-mist-gray` | `#f2f2f3` | Neutral feature/content cards (`24px` radius) |
| `--color-fog-white` | `#fafafb` | Alternating section bands, table row hover |
| `--color-slate-gray` | `#777b86` | Subheads, muted helper text |
| `--color-ash-gray` | `#979799` | Tertiary labels, category tags |
| `--color-smoke-gray` | `#a3a6af` | Input placeholders, disabled labels |
| `--color-blush-peach` | `#fbe1d1` | Single editorial accent card background |
| `--color-sienna-brown` | `#5d2a1a` | Text/strokes on Blush Peach surfaces |

- **Typography**:
  - `--font-signifier` (`'Signifier', 'Source Serif 4', Georgia, serif`) — Display & section headings at weight `400`
  - `--font-sohne` (`'Sohne', 'Inter', system-ui, sans-serif`) — Body, UI, and navigation
- **Shapes & Elevation**:
  - Buttons: `9999px` pill radius, `min-height: 45px` (accessibility tap-target compliance)
  - Content cards: `24px` radius, flat (no drop shadow)
  - Floating product artifacts (`.steep-artifact`): `20px` radius with `--shadow-subtle-3`
- **Motion**:
  - Staggered `steepFadeUp` entrance on hero & console views
  - CSS scroll-driven `steepScrollReveal` (`animation-timeline: view()`) on `.landing-section`
  - `200ms ease` hover lifts on cards/buttons and `prefers-reduced-motion: reduce` support

---

## 3. Routes & Screens

| Route | Screen | Access |
|---|---|---|
| `/` | Editorial Landing Page | Public |
| `/login` | Operator / Auditor Sign-in | Public |
| `/overview` | Gateway Simulator & Metrics | Admin / Auditor |
| `/approvals` | Single-Screen Held Action Approvals | Admin (mutate) / Auditor (read) |
| `/demo` | Prompt Injection Demo | Admin / Auditor |
| `/alerts` | Security Alerts & Acknowledgement | Admin (acknowledge) / Auditor (read) |
| `/agents` | Agent Registry, API Keys, Tools & Permissions | Admin (mutate) / Auditor (read) |
| `/logs` | Audit Logs & On-Chain Hash Verification | Admin / Auditor |

> **Important**: Signing out (`#logoutBtn`) must clear auth state and redirect to `/` (the landing page).

---

## 4. Backend API Endpoints

- **Health**: `GET /health`
- **Auth**: `POST /api/v1/auth/login`, `GET /api/v1/auth/me`
- **Registry**: `GET/POST /api/v1/registry/agents`, `POST /api/v1/registry/agents/{id}/rotate-key`, `PATCH /api/v1/registry/agents/{id}/status`, `GET/POST /api/v1/registry/tools`, `GET/PUT /api/v1/registry/permissions`
- **Gateway**: `POST /api/v1/gateway/execute`
- **Approvals**: `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/approve`, `POST /api/v1/approvals/{id}/reject`
- **Alerts**: `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/acknowledge`
- **Audit & Chain**: `GET /api/v1/audit/logs`, `GET /api/v1/audit/chain-status`, `POST /api/v1/audit/verify`
- **Demo**: `POST /api/v1/demo/prompt-injection`

---

## 5. Running & Verifying Frontend Changes

### Start the Local Server

```bash
set -a; source .env; set +a
cd backend
../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8123
```

### Run Playwright Browser E2E Tests

```bash
set -a; source .env; set +a
AGENTGUARD_E2E_MODE=live \
AGENTGUARD_BASE_URL=http://127.0.0.1:8123 \
AGENTGUARD_FRONTEND_URL=http://127.0.0.1:8123 \
e2e/.venv/bin/pytest -c e2e/pyproject.toml e2e/tests/test_browser_e2e.py -v
```

This suite verifies all interactive buttons, checkboxes, inputs, RBAC flows, `1440px` / `1024px` / `390px` responsiveness, `>= 44px` tap targets, and Steep design tokens.
