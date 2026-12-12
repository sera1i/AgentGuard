"""Playwright Judge manifest builder, Notion Style Reference + /design-taste-frontend telemetry, and resilient UI helpers."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image
from playwright.sync_api import Locator, Page

from helpers.browser import (
    BrowserAuditSession,
    check_taste_design_invariants,
    collect_taste_design_invariants,
)

JUDGE_PASS_THRESHOLD_PER_AXIS = 4
JUDGE_MAX_SCORE_PER_AXIS = 5

JUDGE_AXES: tuple[dict[str, str], ...] = (
    {
        "id": "palette_visual_restraint",
        "name": "Palette & Visual Restraint",
        "criteria": (
            "Notion Style Reference light theme & exact :root / @theme tokens: warm paper canvas "
            "(--color-paper-warmth: #f6f5f4, --surface-page-canvas: #f6f5f4), card surfaces "
            "(--surface-card-surface: #ffffff, --color-pure-white: #ffffff) with 1px solid rgba(0,0,0,0.08) "
            "hairline borders and zero drop shadows on content cards (including flat accent cards under <main>), "
            "flat accent fills (--color-marigold: #ffb110, --color-coral: #f64932, --color-sky-wash: #62aef0, "
            "--color-sky-tint: #e6f3fe, --color-midnight-ink: #02093a, zero gradients), single chromatic "
            "--color-notion-blue (#0075de) primary action button, ink hierarchy (--color-ink-black: #000000 alphas / "
            "--color-charcoal: #111111 / --color-graphite: #615d59 / --color-stone: #757575 / --color-slate: #696969), "
            "zero violet/lavender hues (OKLCH 270-330 deg), and zero glassmorphism (backdrop-filter: none)."
        ),
    },
    {
        "id": "typography_data_legibility",
        "name": "Typography & Data Legibility",
        "criteria": (
            "Exact typography tokens: --font-notioninter (NotionInter / Inter: 400 body, 500 nav/UI, 600-700 headings "
            "with tight negative tracking on display sizes, OpenType 'lnum', 'locl' 0), --font-lyon-text "
            "(Lyon Text / Source Serif Pro: 400, 18px/32px) used sparingly for section intros/subheads, "
            "readable body >= 14px, and tabular monospace typography on 0x hashes/IDs."
        ),
    },
    {
        "id": "layout_geometry_responsiveness",
        "name": "Layout Geometry & Responsiveness",
        "criteria": (
            "Exact shape & spacing tokens: 4px base unit, --page-max-width: 1440px, --card-padding: 24px, "
            "--radius-xl: 12px card radius, --radius-lg: 8px primary button radius, --radius-md: 4px small radius, "
            "--radius-full: 9999px pill status badges, 200ms ease transitions, photography-free flat marks "
            "(40-48px circles with 2px colored borders), single-screen master-detail approvals without forced modal hops, "
            ">= 44px interactive tap targets, and zero horizontal overflow at 1440x900, 1024x768, and 390x844."
        ),
    },
    {
        "id": "copy_domain_clarity",
        "name": "Copy & Domain Clarity",
        "criteria": (
            "Dry technical copy free of [TBD]/lorem ipsum/(sample) leftovers, verb+object buttons, "
            "and unmistakable ALLOW/BLOCK/HOLD and VERIFIED/MISMATCH state communication."
        ),
    },
    {
        "id": "error_free_rendering",
        "name": "Error-Free Rendering",
        "criteria": (
            "Zero console.error, zero uncaught pageerror, zero HTTP 5xx responses, "
            "zero CSS token violations, and clean empty/fallback states across admin and viewer workflows."
        ),
    },
)

EXPECTED_SCREENSHOT_SPECS: tuple[dict[str, Any], ...] = (
    {
        "filename": "01_login_1440.png",
        "route": "/login",
        "viewport": [1440, 900],
        "role": "anonymous",
        "description": "Desktop sign-in surface at 1440x900.",
    },
    {
        "filename": "01_login_390.png",
        "route": "/login",
        "viewport": [390, 844],
        "role": "anonymous",
        "description": "Mobile sign-in surface at 390x844 with full-width controls.",
    },
    {
        "filename": "02_overview_admin_1440.png",
        "route": "/overview",
        "viewport": [1440, 900],
        "role": "admin",
        "description": "Admin overview with live simulator decision, <1s latency, and AI explanation at 1440x900.",
    },
    {
        "filename": "02_overview_admin_1024.png",
        "route": "/overview",
        "viewport": [1024, 768],
        "role": "admin",
        "description": "Admin overview layout at 1024x768 laptop/tablet width.",
    },
    {
        "filename": "02_overview_admin_390.png",
        "route": "/overview",
        "viewport": [390, 844],
        "role": "admin",
        "description": "Admin overview layout at 390x844 mobile width.",
    },
    {
        "filename": "03_approvals_pending_detail_1440.png",
        "route": "/approvals",
        "viewport": [1440, 900],
        "role": "admin",
        "description": "Single-screen master-detail approvals view with selected PENDING payload and AI explanation.",
    },
    {
        "filename": "03_approvals_pending_390.png",
        "route": "/approvals",
        "viewport": [390, 844],
        "role": "admin",
        "description": "Approvals view stacked cleanly at 390x844 mobile width.",
    },
    {
        "filename": "04_demo_prompt_injection_1440.png",
        "route": "/demo",
        "viewport": [1440, 900],
        "role": "admin",
        "description": "Prompt injection 6-step causal trace showing BLOCK decision, AI analysis, and hash.",
    },
    {
        "filename": "04_demo_alerts_1024.png",
        "route": "/alerts",
        "viewport": [1024, 768],
        "role": "admin",
        "description": "Administrator security alerts surface (/alerts or /demo) at 1024x768.",
    },
    {
        "filename": "05_agents_permissions_key_banner_1440.png",
        "route": "/agents",
        "viewport": [1440, 900],
        "role": "admin",
        "description": "Agents & permissions matrix with one-time ag_ credential reveal banner.",
    },
    {
        "filename": "05_agents_390.png",
        "route": "/agents",
        "viewport": [390, 844],
        "role": "admin",
        "description": "Agents & permissions view at 390x844 mobile width.",
    },
    {
        "filename": "06_logs_verified_1440.png",
        "route": "/logs",
        "viewport": [1440, 900],
        "role": "admin",
        "description": "Audit logs verification showing VERIFIED on-chain match with tabular hashes.",
    },
    {
        "filename": "06_logs_tamper_mismatch_1440.png",
        "route": "/logs",
        "viewport": [1440, 900],
        "role": "admin",
        "description": "Audit logs verification after PostgreSQL tamper showing MISMATCH and differing hashes.",
    },
    {
        "filename": "06_logs_390.png",
        "route": "/logs",
        "viewport": [390, 844],
        "role": "admin",
        "description": "Audit logs view at 390x844 mobile width.",
    },
    {
        "filename": "07_viewer_readonly_logs_1440.png",
        "route": "/logs",
        "viewport": [1440, 900],
        "role": "viewer",
        "description": "Read-only auditor/viewer perspective on /logs with verify enabled and mutations locked.",
    },
)

ROUTE_DEFINITIONS: dict[str, dict[str, Any]] = {
    "login": {"paths": ("/login",), "link_regex": r"sign\s*in|log\s*in|login"},
    "overview": {"paths": ("/overview", "/"), "link_regex": r"overview|dashboard|simulator"},
    "approvals": {"paths": ("/approvals",), "link_regex": r"approvals?"},
    "demo": {"paths": ("/demo",), "link_regex": r"prompt\s*(injection|demo)|demo"},
    "alerts": {"paths": ("/alerts", "/demo"), "link_regex": r"alerts?|prompt\s*(injection|demo)|demo"},
    "agents": {"paths": ("/agents",), "link_regex": r"agents?|permissions?"},
    "logs": {"paths": ("/logs",), "link_regex": r"audit\s*logs?|logs?|verify"},
}

_EXTENDED_TELEMETRY_JS = """
() => {
  const parseRgb = (str) => {
    if (!str || str === "transparent" || str === "none") return null;
    const m = str.match(/rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/i);
    if (!m) return null;
    return {
      r: Math.round(Number(m[1])),
      g: Math.round(Number(m[2])),
      b: Math.round(Number(m[3])),
      a: m[4] === undefined ? 1 : Number(m[4]),
      raw: str,
    };
  };

  const relLuminance = (rgb) => {
    if (!rgb) return null;
    const chan = (v) => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return Math.round((0.2126 * chan(rgb.r) + 0.7152 * chan(rgb.g) + 0.0722 * chan(rgb.b)) * 1000) / 1000;
  };

  const bodyCs = getComputedStyle(document.body);
  const htmlCs = getComputedStyle(document.documentElement);
  const rawBg = parseRgb(bodyCs.backgroundColor);
  const htmlBg = parseRgb(htmlCs.backgroundColor);
  let effectiveBg = rawBg && rawBg.a > 0.05 ? rawBg : (htmlBg && htmlBg.a > 0.05 ? htmlBg : null);
  if (!effectiveBg) {
    for (const candidate of document.querySelectorAll("#root, #root > *, main")) {
      const candBg = parseRgb(getComputedStyle(candidate).backgroundColor);
      if (candBg && candBg.a > 0.05) {
        effectiveBg = candBg;
        break;
      }
    }
  }
  const bodyInk = parseRgb(bodyCs.color);

  const visibleText = (document.body.innerText || "").trim();
  const placeholderHits = [];
  const placeholderPatterns = [
    /\\[tbd\\]/gi,
    /lorem\\s+ipsum/gi,
    /\\(sample\\)/gi,
  ];
  for (const re of placeholderPatterns) {
    const matches = visibleText.match(re);
    if (matches) {
      placeholderHits.push(...matches.slice(0, 3));
    }
  }

  const hashFontSamples = [];
  const hashRe = /\\b0x[0-9a-fA-F]{16,}\\b/;
  for (const el of document.querySelectorAll("code, pre, span, div, td, dd, p")) {
    if (el.children.length > 0) continue;
    const txt = (el.textContent || "").trim();
    if (!hashRe.test(txt)) continue;
    const cs = getComputedStyle(el);
    if (cs.display === "none" || cs.visibility === "hidden") continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    const ff = (cs.fontFamily || "").toLowerCase();
    const isMono = /mono|consolas|menlo|courier|fira|inconsolata|sfmono|jetbrains|ibm plex/.test(ff);
    hashFontSamples.push({
      tag: el.tagName.toLowerCase(),
      fontFamily: cs.fontFamily,
      fontVariantNumeric: cs.fontVariantNumeric,
      isMonospace: isMono,
    });
    if (hashFontSamples.length >= 10) break;
  }

  const primaryButtons = [];
  for (const btn of document.querySelectorAll('button, [role="button"], a[class*="btn"]')) {
    const cs = getComputedStyle(btn);
    if (cs.display === "none" || cs.visibility === "hidden") continue;
    const rect = btn.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    const bg = parseRgb(cs.backgroundColor);
    if (bg && bg.a > 0.5 && (bg.b > bg.r + 30 || bg.r > 200 || bg.g > 200)) {
      primaryButtons.push({
        text: (btn.textContent || "").trim().slice(0, 32),
        backgroundColor: cs.backgroundColor,
        borderRadius: cs.borderRadius,
        height: Math.round(rect.height * 100) / 100,
      });
      if (primaryButtons.length >= 6) break;
    }
  }

  const gradientViolations = [];
  for (const el of document.querySelectorAll("*")) {
    const cs = getComputedStyle(el);
    if (cs.display === "none" || cs.visibility === "hidden") continue;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    const bgImg = cs.backgroundImage || "none";
    if (bgImg && bgImg !== "none" && /(linear|radial|conic)-gradient\\(/i.test(bgImg)) {
      gradientViolations.push({
        tag: el.tagName.toLowerCase(),
        backgroundImage: bgImg.slice(0, 80),
      });
      if (gradientViolations.length >= 5) break;
    }
  }

  const headingSamples = [];
  for (const h of document.querySelectorAll("h1, h2")) {
    const cs = getComputedStyle(h);
    if (cs.display === "none" || cs.visibility === "hidden") continue;
    const rect = h.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    const fwRaw = cs.fontWeight;
    const fw = fwRaw === "normal" ? 400 : fwRaw === "bold" ? 700 : parseInt(fwRaw, 10) || 400;
    headingSamples.push({
      tag: h.tagName.toLowerCase(),
      fontWeight: fw,
      fontFamily: cs.fontFamily,
      fontSize: cs.fontSize,
    });
    if (headingSamples.length >= 6) break;
  }

  return {
    title: document.title,
    url: window.location.href,
    bodyFontFamily: bodyCs.fontFamily,
    bodyBackground: effectiveBg,
    bodyBackgroundLuminance: relLuminance(effectiveBg),
    bodyInk: bodyInk,
    bodyInkLuminance: relLuminance(bodyInk),
    isPureBlackBodyInk: Boolean(bodyInk && bodyInk.r === 0 && bodyInk.g === 0 && bodyInk.b === 0),
    placeholderHits,
    hashFontSamples,
    primaryButtons,
    headingSamples,
    gradientViolations,
    textLength: visibleText.length,
  };
}
"""


def collect_extended_design_telemetry(
    page: Page,
    *,
    check_tap_targets: bool = True,
    require_notion_tokens: bool = True,
) -> dict[str, Any]:
    """Collect base Notion + `/design-taste-frontend` DOM invariants plus palette, copy, and hash typography."""
    base = collect_taste_design_invariants(
        page,
        check_tap_targets=check_tap_targets,
        require_notion_tokens=require_notion_tokens,
    )
    extra = dict(page.evaluate(_EXTENDED_TELEMETRY_JS))
    return {**base, **extra}


def audit_page_design_and_hygiene(
    page: Page,
    audit_session: BrowserAuditSession | None = None,
    *,
    check_tap_targets: bool = True,
    require_clean_runtime: bool = True,
    require_light_ground: bool = True,
    require_flat_fills: bool = True,
    require_monospace_hashes: bool = True,
    require_notion_tokens: bool = True,
) -> dict[str, Any]:
    """Enforce runtime hygiene + Notion Style Reference + `/design-taste-frontend` invariants."""
    if require_clean_runtime and audit_session is not None:
        audit_session.assert_clean()

    check_taste_design_invariants(
        page,
        check_tap_targets=check_tap_targets,
        require_notion_tokens=require_notion_tokens,
    )
    telemetry = collect_extended_design_telemetry(
        page,
        check_tap_targets=check_tap_targets,
        require_notion_tokens=require_notion_tokens,
    )

    failures: list[str] = []
    if telemetry.get("placeholderHits"):
        failures.append(f"Placeholder copy detected: {telemetry['placeholderHits']}")

    bg_lum = telemetry.get("bodyBackgroundLuminance")
    if require_light_ground and bg_lum is not None and bg_lum < 0.70:
        failures.append(
            f"Expected light warm paper ground (luminance >= 0.70), got {bg_lum} ({telemetry.get('bodyBackground')})"
        )

    ink_lum = telemetry.get("bodyInkLuminance")
    if ink_lum is not None and ink_lum > 0.30:
        failures.append(
            f"Expected dark readable body ink (luminance <= 0.30), got {ink_lum} ({telemetry.get('bodyInk')})"
        )

    if require_flat_fills and telemetry.get("gradientViolations"):
        failures.append(
            f"Disallowed CSS gradients (Notion Style Reference requires flat fills): {telemetry['gradientViolations']}"
        )

    if require_monospace_hashes:
        non_mono = [
            sample
            for sample in telemetry.get("hashFontSamples", [])
            if not sample.get("isMonospace")
        ]
        if non_mono:
            failures.append(f"Hex hash elements missing monospace fontFamily: {non_mono[:3]}")

    if failures:
        raise AssertionError("Design-taste hygiene violation(s): " + "; ".join(failures))
    return telemetry


def _first_visible(locator: Locator) -> Locator | None:
    try:
        count = locator.count()
    except Exception:
        return None
    for idx in range(count):
        cand = locator.nth(idx)
        try:
            if cand.is_visible():
                return cand
        except Exception:
            continue
    return None


def open_mobile_menu_if_present(page: Page) -> bool:
    """Open collapsed mobile navigation drawer/menu if a toggle button is visible."""
    toggle = _first_visible(
        page.get_by_role("button", name=re.compile(r"menu|nav|toggle|drawer", re.IGNORECASE))
    )
    if toggle is None:
        toggle = _first_visible(page.locator("button[aria-expanded]"))
    if toggle is None:
        return False
    expanded = toggle.get_attribute("aria-expanded")
    if expanded == "true":
        return True
    toggle.click()
    page.wait_for_timeout(150)
    return True


def navigate_to_route(
    page: Page,
    frontend_url: str,
    route_key: str,
    *,
    prefer_nav_click: bool = True,
) -> str:
    """Navigate resiliently to a named route (`login`, `overview`, `approvals`, `demo`, `alerts`, `agents`, `logs`)."""
    spec = ROUTE_DEFINITIONS.get(route_key)
    if spec is None:
        raise KeyError(f"Unknown route_key={route_key!r}")

    base = frontend_url.rstrip("/")
    paths: tuple[str, ...] = spec["paths"]
    link_re = re.compile(spec["link_regex"], re.IGNORECASE)

    if prefer_nav_click and "/login" not in page.url:
        nav_patterns = [re.compile(r"alerts?", re.IGNORECASE), link_re] if route_key == "alerts" else [link_re]
        nav_link: Locator | None = None
        for pat in nav_patterns:
            nav_link = _first_visible(page.get_by_role("link", name=pat))
            if nav_link is None:
                open_mobile_menu_if_present(page)
                nav_link = _first_visible(page.get_by_role("link", name=pat))
            if nav_link is not None:
                break
        if nav_link is not None:
            nav_link.click()
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(150)
            return page.url

    for idx, rel_path in enumerate(paths):
        target_url = f"{base}{rel_path}"
        resp = page.goto(target_url, wait_until="networkidle")
        page.wait_for_timeout(150)
        status = resp.status if resp is not None else 200
        body_text = ""
        try:
            body_text = page.locator("body").inner_text().strip().lower()
        except Exception:
            pass
        looks_not_found = (
            status == 404
            or ("404" in body_text[:300] and "not found" in body_text[:300])
            or "page not found" in body_text[:300]
        )
        if not looks_not_found or idx == len(paths) - 1:
            return page.url

    return page.url


def find_login_controls(page: Page) -> tuple[Locator, Locator, Locator]:
    """Locate username input, password input, and submit button using resilient semantic selectors."""
    username_input = (
        _first_visible(page.get_by_label(re.compile(r"username|user\s*name|user|account", re.IGNORECASE)))
        or _first_visible(page.get_by_placeholder(re.compile(r"username|user", re.IGNORECASE)))
        or page.locator('input[name="username"], input[autocomplete="username"], input[type="text"]').first
    )
    password_input = (
        _first_visible(page.get_by_label(re.compile(r"password|passcode", re.IGNORECASE)))
        or _first_visible(page.get_by_placeholder(re.compile(r"password", re.IGNORECASE)))
        or page.locator('input[type="password"], input[name="password"]').first
    )
    submit_btn = (
        _first_visible(page.get_by_role("button", name=re.compile(r"sign\s*in|log\s*in|login|submit", re.IGNORECASE)))
        or page.locator('button[type="submit"]').first
    )
    return username_input, password_input, submit_btn


def ui_login(
    page: Page,
    frontend_url: str,
    username: str,
    password: str,
    *,
    expect_success: bool = True,
    timeout_ms: int = 10_000,
) -> None:
    """Perform resilient UI sign-in through `/login`."""
    base = frontend_url.rstrip("/")
    if not page.url.rstrip("/").endswith("/login"):
        page.goto(f"{base}/login", wait_until="networkidle")

    username_input, password_input, submit_btn = find_login_controls(page)
    username_input.fill(username)
    password_input.fill(password)
    submit_btn.click()

    if expect_success:
        page.wait_for_function(
            "() => !window.location.pathname.endsWith('/login')",
            timeout=timeout_ms,
        )
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(150)
    else:
        page.wait_for_load_state("networkidle")
        page.wait_for_timeout(200)


def ui_logout(page: Page, frontend_url: str) -> None:
    """Sign out via UI control (expanding mobile menu if needed) and verify return to `/login`."""
    sign_out_btn = _first_visible(
        page.get_by_role("button", name=re.compile(r"sign\s*out|log\s*out|logout", re.IGNORECASE))
    )
    if sign_out_btn is None:
        sign_out_btn = _first_visible(
            page.get_by_role("link", name=re.compile(r"sign\s*out|log\s*out|logout", re.IGNORECASE))
        )
    if sign_out_btn is None:
        open_mobile_menu_if_present(page)
        sign_out_btn = _first_visible(
            page.get_by_role("button", name=re.compile(r"sign\s*out|log\s*out|logout", re.IGNORECASE))
        )

    if sign_out_btn is None:
        raise AssertionError("No visible Sign out / Log out control found in dashboard UI.")

    sign_out_btn.click()
    page.wait_for_function(
        "() => window.location.pathname === '/' || window.location.pathname.endsWith('/login')",
        timeout=10_000,
    )
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(150)


def find_form_container(
    page: Page,
    *,
    field_label_pattern: str | None = None,
    heading_pattern: str | None = None,
) -> Locator | Page:
    """Locate the enclosing `<form>` or `<section>` for a specific form, falling back to `page`."""
    if field_label_pattern:
        field_re = re.compile(field_label_pattern, re.IGNORECASE)
        forms = page.locator("form").filter(has=page.get_by_label(field_re))
        visible_form = _first_visible(forms)
        if visible_form is not None:
            return visible_form
    if heading_pattern:
        head_re = re.compile(heading_pattern, re.IGNORECASE)
        sections = page.locator("form, section, article").filter(has=page.get_by_role("heading", name=head_re))
        visible_section = _first_visible(sections)
        if visible_section is not None:
            return visible_section
    return page


def fill_field_resilient(
    page: Page,
    label_pattern: str,
    value: str,
    *,
    placeholder_pattern: str | None = None,
    css_fallback: str | None = None,
    scope: Locator | Page | None = None,
) -> Locator:
    """Locate a visible input/textarea by label, placeholder, or CSS fallback and fill it."""
    root = scope if scope is not None else page
    target = _first_visible(root.get_by_label(re.compile(label_pattern, re.IGNORECASE)))
    if target is None and placeholder_pattern:
        target = _first_visible(root.get_by_placeholder(re.compile(placeholder_pattern, re.IGNORECASE)))
    if target is None and css_fallback:
        target = _first_visible(root.locator(css_fallback))
    if target is None:
        raise AssertionError(
            f"Could not find visible form field matching label=/{label_pattern}/i"
        )
    target.fill(value)
    return target


def select_option_resilient(
    page: Page,
    label_pattern: str,
    value_or_label: str,
    *,
    css_fallback: str | None = None,
    scope: Locator | Page | None = None,
) -> Locator:
    """Select an option on a `<select>` (or ARIA combobox) using value or case-insensitive label."""
    root = scope if scope is not None else page
    select_el = _first_visible(root.get_by_label(re.compile(label_pattern, re.IGNORECASE)))
    if select_el is None:
        select_el = _first_visible(
            root.get_by_role("combobox", name=re.compile(label_pattern, re.IGNORECASE))
        )
    if select_el is None and css_fallback:
        select_el = _first_visible(root.locator(css_fallback))
    if select_el is None:
        raise AssertionError(
            f"Could not find visible select/combobox matching /{label_pattern}/i"
        )

    tag_name = select_el.evaluate("el => el.tagName.toLowerCase()")
    if tag_name == "select":
        options = select_el.evaluate(
            """el => Array.from(el.options).map(o => ({ value: o.value, label: (o.textContent || '').trim() }))"""
        )
        needle = value_or_label.strip().lower()
        chosen_value: str | None = None
        for opt in options:
            if str(opt["value"]).strip().lower() == needle or str(opt["label"]).strip().lower() == needle:
                chosen_value = str(opt["value"])
                break
        if chosen_value is None:
            for opt in options:
                if needle in str(opt["value"]).lower() or needle in str(opt["label"]).lower():
                    chosen_value = str(opt["value"])
                    break
        if chosen_value is None:
            raise AssertionError(
                f"Option {value_or_label!r} not found in select /{label_pattern}/i options={options}"
            )
        select_el.select_option(chosen_value)
    else:
        select_el.click()
        opt_loc = _first_visible(
            page.get_by_role("option", name=re.compile(re.escape(value_or_label), re.IGNORECASE))
        )
        if opt_loc is None:
            raise AssertionError(f"Combobox option matching {value_or_label!r} not visible")
        opt_loc.click()
    return select_el


def click_button_resilient(
    page: Page,
    name_pattern: str,
    *,
    exact: bool = False,
    scope: Locator | Page | None = None,
    timeout: float = 15_000.0,
) -> Locator:
    """Find the first visible enabled button matching `name_pattern` and click it.

    Polls until `timeout` ms because route views may render their controls after an async fetch.
    """
    root = scope if scope is not None else page
    regex = re.compile(f"^{re.escape(name_pattern)}$" if exact else name_pattern, re.IGNORECASE)
    btn = None
    waited = 0.0
    step = 100.0
    while waited < timeout:
        btn = _first_visible(root.get_by_role("button", name=regex))
        if btn is not None:
            break
        page.wait_for_timeout(step)
        waited += step
    if btn is None:
        raise AssertionError(f"Could not find visible button matching /{name_pattern}/i on {page.url}")
    btn.click()
    return btn


def click_row_verify(
    page: Page,
    marker: str,
    log_id: str,
) -> None:
    """Click the Verify button for a specific audit log row identified by `marker` or `log_id`."""
    row_re = re.compile(f"{re.escape(marker)}|{re.escape(log_id[:8])}", re.IGNORECASE)
    semantic_rows = page.locator("tr, [role='row'], li, article").filter(has_text=row_re)
    row_loc = _first_visible(semantic_rows)
    if row_loc is None:
        div_rows = page.locator("div").filter(has_text=row_re)
        count = div_rows.count()
        for idx in range(count - 1, -1, -1):
            cand = div_rows.nth(idx)
            try:
                if cand.is_visible() and cand.get_by_role("button", name=re.compile(r"verify", re.IGNORECASE)).count() > 0:
                    row_loc = cand
                    break
            except Exception:
                continue

    if row_loc is not None:
        row_verify = _first_visible(row_loc.get_by_role("button", name=re.compile(r"verify", re.IGNORECASE)))
        if row_verify is not None:
            row_verify.click()
            return
        row_loc.click()

    click_button_resilient(page, r"verify")


def assert_viewer_readonly_surface(
    page: Page,
    *,
    forbidden_action_patterns: tuple[str, ...] = (
        r"approve",
        r"reject",
        r"acknowledge",
        r"register\s*agent",
        r"create\s*agent",
        r"add\s*tool",
        r"create\s*tool",
        r"rotate",
        r"disable",
        r"save\s*permission",
        r"run\s*simulation",
        r"run\s*prompt\s*injection",
    ),
) -> None:
    """Assert mutating UI controls are either absent/hidden or disabled for the `viewer` role."""
    for pattern in forbidden_action_patterns:
        regex = re.compile(pattern, re.IGNORECASE)
        matches = page.get_by_role("button", name=regex)
        for idx in range(matches.count()):
            btn = matches.nth(idx)
            if not btn.is_visible():
                continue
            is_disabled = btn.is_disabled() or btn.get_attribute("aria-disabled") == "true"
            if not is_disabled:
                btn_text = (btn.inner_text() or "").strip()
                raise AssertionError(
                    f"Viewer role should not have enabled mutating button {btn_text!r} "
                    f"(matched /{pattern}/i) on {page.url}"
                )


@dataclass
class JudgeShotRecord:
    """Metadata for a single captured Judge screenshot."""

    filename: str
    path: str
    route: str
    role: str
    viewport: list[int]
    description: str
    image_width: int
    image_height: int
    dom_invariants_passed: bool
    runtime_clean: bool
    telemetry: dict[str, Any]


@dataclass
class JudgeManifestBuilder:
    """Captures the 15-screenshot manifest and exports `manifest.json` + `judge_rubric_input.md`."""

    output_dir: Path
    frontend_url: str
    records: list[JudgeShotRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.output_dir = Path(self.output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def capture_shot(
        self,
        page: Page,
        audit_session: BrowserAuditSession,
        *,
        filename: str,
        route: str,
        role: str,
        viewport: tuple[int, int],
        description: str,
        full_page: bool = True,
        check_tap_targets: bool = True,
        require_monospace_hashes: bool = False,
    ) -> JudgeShotRecord:
        """Resize viewport, verify runtime & design invariants, capture PNG, and record metadata."""
        width, height = viewport
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_timeout(150)

        audit_session.assert_clean()
        telemetry = audit_page_design_and_hygiene(
            page,
            audit_session,
            check_tap_targets=check_tap_targets,
            require_clean_runtime=True,
            require_monospace_hashes=require_monospace_hashes,
            require_notion_tokens=True,
        )

        shot_path = self.output_dir / filename
        page.screenshot(path=str(shot_path), full_page=full_page)
        with Image.open(shot_path) as img:
            img_w, img_h = img.size
            assert img_w > 0 and img_h > 0, f"Captured empty screenshot: {shot_path}"

        record = JudgeShotRecord(
            filename=filename,
            path=str(shot_path),
            route=route,
            role=role,
            viewport=[width, height],
            description=description,
            image_width=img_w,
            image_height=img_h,
            dom_invariants_passed=True,
            runtime_clean=True,
            telemetry=telemetry,
        )
        self.records.append(record)
        return record

    def build_manifest_dict(self) -> dict[str, Any]:
        """Build JSON-serializable manifest dictionary."""
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "frontend_url": self.frontend_url,
            "output_dir": str(self.output_dir),
            "expected_count": len(EXPECTED_SCREENSHOT_SPECS),
            "captured_count": len(self.records),
            "pass_threshold_per_axis": JUDGE_PASS_THRESHOLD_PER_AXIS,
            "max_score_per_axis": JUDGE_MAX_SCORE_PER_AXIS,
            "rubric_axes": list(JUDGE_AXES),
            "all_runtime_clean": all(r.runtime_clean for r in self.records),
            "all_dom_invariants_passed": all(r.dom_invariants_passed for r in self.records),
            "screenshots": [
                {
                    "filename": r.filename,
                    "path": r.path,
                    "route": r.route,
                    "role": r.role,
                    "viewport": r.viewport,
                    "description": r.description,
                    "image_width": r.image_width,
                    "image_height": r.image_height,
                    "dom_invariants_passed": r.dom_invariants_passed,
                    "runtime_clean": r.runtime_clean,
                    "telemetry": r.telemetry,
                }
                for r in self.records
            ],
        }

    def build_rubric_markdown(self, manifest: dict[str, Any]) -> str:
        """Render `judge_rubric_input.md` for the independent M5 Agent-as-Judge visual audit."""
        lines: list[str] = [
            "# AgentGuard Visual & UX Judge Rubric Input (Notion Style Reference + `/design-taste-frontend`)",
            "",
            f"- **Generated at**: `{manifest['generated_at']}`",
            f"- **Frontend URL**: `{manifest['frontend_url']}`",
            (
                "- **Design System**: `Notion Style Reference (@theme / :root CSS custom properties: "
                "--color-paper-warmth #f6f5f4, --color-notion-blue #0075de, --surface-page-canvas #f6f5f4, "
                "--surface-card-surface #ffffff, --font-notioninter, --font-lyon-text, --radius-lg 8px, "
                "--radius-xl 12px, --radius-full 9999px)`"
            ),
            f"- **Screenshots captured**: `{manifest['captured_count']} / {manifest['expected_count']}`",
            f"- **Runtime hygiene clean**: `{manifest['all_runtime_clean']}`",
            f"- **DOM design invariants passed**: `{manifest['all_dom_invariants_passed']}`",
            f"- **Pass threshold**: `>= {JUDGE_PASS_THRESHOLD_PER_AXIS}/{JUDGE_MAX_SCORE_PER_AXIS}` per axis and `0` critical failures.",
            "",
            "## Exact Notion `@theme` / `:root` CSS Custom Property Checks",
            "",
            "- `--color-paper-warmth`: `#f6f5f4` | `--surface-page-canvas`: `#f6f5f4`",
            "- `--color-pure-white`: `#ffffff` | `--surface-card-surface`: `#ffffff`",
            "- `--color-notion-blue`: `#0075de` | `--color-sky-tint`: `#e6f3fe` | `--color-sky-wash`: `#62aef0`",
            "- `--color-charcoal`: `#111111` | `--color-ink-black`: `#000000` | `--color-graphite`: `#615d59` | `--color-stone`: `#757575`",
            "- `--color-marigold`: `#ffb110` | `--color-coral`: `#f64932` | `--color-midnight-ink`: `#02093a`",
            "- `--font-notioninter`: `NotionInter` / `Inter` | `--font-lyon-text`: `Lyon Text` / `Source Serif Pro`",
            "- `--radius-lg`: `8px` | `--radius-xl`: `12px` | `--radius-full`: `9999px`",
            "",
            "## 5-Axis Evaluation Rubric",
            "",
        ]
        for idx, axis in enumerate(JUDGE_AXES, start=1):
            lines.append(f"{idx}. **{axis['name']}** (`{axis['id']}`): {axis['criteria']}")
        lines.extend(
            [
                "",
                "## Captured Screenshot Manifest",
                "",
                "| # | File | Role | Route | Viewport | Image (WxH) | Overflow | Tokens | Card Shadows | Violet | Gradients | Backdrop | Body Font | Description |",
                "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for idx, shot in enumerate(manifest["screenshots"], start=1):
            tel = shot["telemetry"]
            vp = f"{shot['viewport'][0]}x{shot['viewport'][1]}"
            dims = f"{shot['image_width']}x{shot['image_height']}"
            overflow = tel.get("hasHorizontalOverflow", False)
            token_cnt = len(tel.get("tokenViolations", []))
            shadow_cnt = len(tel.get("cardShadowViolations", []))
            violet_cnt = len(tel.get("violetViolations", []))
            grad_cnt = len(tel.get("gradientViolations", []))
            backdrop_cnt = len(tel.get("backdropViolations", []))
            body_px = tel.get("bodyFontSize", "?")
            lines.append(
                f"| {idx} | `{shot['filename']}` | `{shot['role']}` | `{shot['route']}` | "
                f"`{vp}` | `{dims}` | `{overflow}` | `{token_cnt}` | `{shadow_cnt}` | `{violet_cnt}` | `{grad_cnt}` | `{backdrop_cnt}` | "
                f"`{body_px}px` | {shot['description']} |"
            )
        lines.extend(
            [
                "",
                "## Absolute File Paths for Vision Inspection",
                "",
            ]
        )
        for shot in manifest["screenshots"]:
            lines.append(f"- `{shot['path']}` — {shot['description']}")
        lines.append("")
        return "\n".join(lines)

    def export(self) -> tuple[Path, Path]:
        """Write `manifest.json` and `judge_rubric_input.md` into `self.output_dir`."""
        manifest = self.build_manifest_dict()
        manifest_path = self.output_dir / "manifest.json"
        rubric_path = self.output_dir / "judge_rubric_input.md"

        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        rubric_path.write_text(self.build_rubric_markdown(manifest), encoding="utf-8")
        return manifest_path, rubric_path
