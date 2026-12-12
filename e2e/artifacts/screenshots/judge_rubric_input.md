# AgentGuard Visual & UX Judge Rubric Input (Notion Style Reference + `/design-taste-frontend`)

- **Generated at**: `2026-12-12T07:53:20.426341+00:00`
- **Frontend URL**: `http://127.0.0.1:8123`
- **Design System**: `Notion Style Reference (@theme / :root CSS custom properties: --color-paper-warmth #f6f5f4, --color-notion-blue #0075de, --surface-page-canvas #f6f5f4, --surface-card-surface #ffffff, --font-notioninter, --font-lyon-text, --radius-lg 8px, --radius-xl 12px, --radius-full 9999px)`
- **Screenshots captured**: `15 / 15`
- **Runtime hygiene clean**: `True`
- **DOM design invariants passed**: `True`
- **Pass threshold**: `>= 4/5` per axis and `0` critical failures.

## Exact Notion `@theme` / `:root` CSS Custom Property Checks

- `--color-paper-warmth`: `#f6f5f4` | `--surface-page-canvas`: `#f6f5f4`
- `--color-pure-white`: `#ffffff` | `--surface-card-surface`: `#ffffff`
- `--color-notion-blue`: `#0075de` | `--color-sky-tint`: `#e6f3fe` | `--color-sky-wash`: `#62aef0`
- `--color-charcoal`: `#111111` | `--color-ink-black`: `#000000` | `--color-graphite`: `#615d59` | `--color-stone`: `#757575`
- `--color-marigold`: `#ffb110` | `--color-coral`: `#f64932` | `--color-midnight-ink`: `#02093a`
- `--font-notioninter`: `NotionInter` / `Inter` | `--font-lyon-text`: `Lyon Text` / `Source Serif Pro`
- `--radius-lg`: `8px` | `--radius-xl`: `12px` | `--radius-full`: `9999px`

## 5-Axis Evaluation Rubric

1. **Palette & Visual Restraint** (`palette_visual_restraint`): Notion Style Reference light theme & exact :root / @theme tokens: warm paper canvas (--color-paper-warmth: #f6f5f4, --surface-page-canvas: #f6f5f4), card surfaces (--surface-card-surface: #ffffff, --color-pure-white: #ffffff) with 1px solid rgba(0,0,0,0.08) hairline borders and zero drop shadows on content cards (including flat accent cards under <main>), flat accent fills (--color-marigold: #ffb110, --color-coral: #f64932, --color-sky-wash: #62aef0, --color-sky-tint: #e6f3fe, --color-midnight-ink: #02093a, zero gradients), single chromatic --color-notion-blue (#0075de) primary action button, ink hierarchy (--color-ink-black: #000000 alphas / --color-charcoal: #111111 / --color-graphite: #615d59 / --color-stone: #757575 / --color-slate: #696969), zero violet/lavender hues (OKLCH 270-330 deg), and zero glassmorphism (backdrop-filter: none).
2. **Typography & Data Legibility** (`typography_data_legibility`): Exact typography tokens: --font-notioninter (NotionInter / Inter: 400 body, 500 nav/UI, 600-700 headings with tight negative tracking on display sizes, OpenType 'lnum', 'locl' 0), --font-lyon-text (Lyon Text / Source Serif Pro: 400, 18px/32px) used sparingly for section intros/subheads, readable body >= 14px, and tabular monospace typography on 0x hashes/IDs.
3. **Layout Geometry & Responsiveness** (`layout_geometry_responsiveness`): Exact shape & spacing tokens: 4px base unit, --page-max-width: 1440px, --card-padding: 24px, --radius-xl: 12px card radius, --radius-lg: 8px primary button radius, --radius-md: 4px small radius, --radius-full: 9999px pill status badges, 200ms ease transitions, photography-free flat marks (40-48px circles with 2px colored borders), single-screen master-detail approvals without forced modal hops, >= 44px interactive tap targets, and zero horizontal overflow at 1440x900, 1024x768, and 390x844.
4. **Copy & Domain Clarity** (`copy_domain_clarity`): Dry technical copy free of [TBD]/lorem ipsum/(sample) leftovers, verb+object buttons, and unmistakable ALLOW/BLOCK/HOLD and VERIFIED/MISMATCH state communication.
5. **Error-Free Rendering** (`error_free_rendering`): Zero console.error, zero uncaught pageerror, zero HTTP 5xx responses, zero CSS token violations, and clean empty/fallback states across admin and viewer workflows.

## Captured Screenshot Manifest

| # | File | Role | Route | Viewport | Image (WxH) | Overflow | Tokens | Card Shadows | Violet | Gradients | Backdrop | Body Font | Description |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | `01_login_1440.png` | `anonymous` | `/login` | `1440x900` | `1440x900` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Desktop sign-in surface at 1440x900. |
| 2 | `01_login_390.png` | `anonymous` | `/login` | `390x844` | `390x1227` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Mobile sign-in surface at 390x844 with full-width controls. |
| 3 | `02_overview_admin_1440.png` | `admin` | `/overview` | `1440x900` | `1440x1480` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Admin overview with live simulator decision, <1s latency, and AI explanation at 1440x900. |
| 4 | `02_overview_admin_1024.png` | `admin` | `/overview` | `1024x768` | `1024x2178` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Admin overview layout at 1024x768 laptop/tablet width. |
| 5 | `02_overview_admin_390.png` | `admin` | `/overview` | `390x844` | `390x2985` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Admin overview layout at 390x844 mobile width. |
| 6 | `03_approvals_pending_detail_1440.png` | `admin` | `/approvals` | `1440x900` | `1440x900` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Single-screen master-detail approvals view with selected PENDING payload and AI explanation. |
| 7 | `03_approvals_pending_390.png` | `admin` | `/approvals` | `390x844` | `390x844` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Approvals view stacked cleanly at 390x844 mobile width. |
| 8 | `04_demo_prompt_injection_1440.png` | `admin` | `/demo` | `1440x900` | `1440x1302` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Prompt injection 6-step causal trace showing BLOCK decision, AI analysis, and hash. |
| 9 | `04_demo_alerts_1024.png` | `admin` | `/alerts` | `1024x768` | `1024x1697` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Administrator security alerts surface (/alerts or /demo) at 1024x768. |
| 10 | `05_agents_permissions_key_banner_1440.png` | `admin` | `/agents` | `1440x900` | `1440x2379` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Agents & permissions matrix with one-time ag_ credential reveal banner. |
| 11 | `05_agents_390.png` | `admin` | `/agents` | `390x844` | `390x3496` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Agents & permissions view at 390x844 mobile width. |
| 12 | `06_logs_verified_1440.png` | `admin` | `/logs` | `1440x900` | `1440x1413` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Audit logs verification showing VERIFIED on-chain match with tabular hashes. |
| 13 | `06_logs_tamper_mismatch_1440.png` | `admin` | `/logs` | `1440x900` | `1440x1413` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Audit logs verification after PostgreSQL tamper showing MISMATCH and differing hashes. |
| 14 | `06_logs_390.png` | `admin` | `/logs` | `390x844` | `390x2793` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Audit logs view at 390x844 mobile width. |
| 15 | `07_viewer_readonly_logs_1440.png` | `viewer` | `/logs` | `1440x900` | `1440x1413` | `False` | `0` | `0` | `0` | `0` | `0` | `16px` | Read-only auditor/viewer perspective on /logs with verify enabled and mutations locked. |

## Absolute File Paths for Vision Inspection

- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/01_login_1440.png` — Desktop sign-in surface at 1440x900.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/01_login_390.png` — Mobile sign-in surface at 390x844 with full-width controls.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/02_overview_admin_1440.png` — Admin overview with live simulator decision, <1s latency, and AI explanation at 1440x900.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/02_overview_admin_1024.png` — Admin overview layout at 1024x768 laptop/tablet width.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/02_overview_admin_390.png` — Admin overview layout at 390x844 mobile width.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/03_approvals_pending_detail_1440.png` — Single-screen master-detail approvals view with selected PENDING payload and AI explanation.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/03_approvals_pending_390.png` — Approvals view stacked cleanly at 390x844 mobile width.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/04_demo_prompt_injection_1440.png` — Prompt injection 6-step causal trace showing BLOCK decision, AI analysis, and hash.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/04_demo_alerts_1024.png` — Administrator security alerts surface (/alerts or /demo) at 1024x768.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/05_agents_permissions_key_banner_1440.png` — Agents & permissions matrix with one-time ag_ credential reveal banner.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/05_agents_390.png` — Agents & permissions view at 390x844 mobile width.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/06_logs_verified_1440.png` — Audit logs verification showing VERIFIED on-chain match with tabular hashes.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/06_logs_tamper_mismatch_1440.png` — Audit logs verification after PostgreSQL tamper showing MISMATCH and differing hashes.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/06_logs_390.png` — Audit logs view at 390x844 mobile width.
- `/home/sera1i/Desktop/AgentGuard/e2e/artifacts/screenshots/07_viewer_readonly_logs_1440.png` — Read-only auditor/viewer perspective on /logs with verify enabled and mutations locked.
