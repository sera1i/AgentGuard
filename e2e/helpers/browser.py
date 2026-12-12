"""Playwright cached-Chromium launcher, runtime audit listener, DOM taste checks, and screenshots."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from playwright.sync_api import Browser, BrowserContext, Page, Playwright

DEFAULT_VIEWPORTS: tuple[tuple[int, int], ...] = (
    (1440, 900),
    (1024, 768),
    (390, 844),
)


def resolve_chromium_executable(
    headless: bool = True,
    explicit_path: str | None = None,
) -> str | None:
    """Resolve pre-cached Playwright Chromium executable without triggering network downloads."""
    env_override = explicit_path or os.environ.get("PLAYWRIGHT_EXECUTABLE_PATH", "").strip()
    if env_override and Path(env_override).is_file():
        return env_override

    cache_root = Path.home() / ".cache" / "ms-playwright"
    if not cache_root.is_dir():
        return None

    patterns = (
        [
            "chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell",
            "chromium-*/chrome-linux64/chrome",
        ]
        if headless
        else [
            "chromium-*/chrome-linux64/chrome",
            "chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell",
        ]
    )
    for pattern in patterns:
        matches = sorted(cache_root.glob(pattern), reverse=True)
        for match in matches:
            if match.is_file():
                return str(match)
    return None


def launch_chromium(
    playwright: Playwright,
    *,
    headless: bool = True,
    executable_path: str | None = None,
) -> Browser:
    """Launch Chromium using explicit/cached executable path."""
    resolved = resolve_chromium_executable(headless=headless, explicit_path=executable_path)
    launch_kwargs: dict[str, Any] = {
        "headless": headless,
        "args": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if resolved:
        launch_kwargs["executable_path"] = resolved
    return playwright.chromium.launch(**launch_kwargs)


@dataclass
class BrowserAuditSession:
    """Collects console errors, uncaught page errors, and HTTP 5xx responses on a Page."""

    console_errors: list[str] = field(default_factory=list)
    page_errors: list[str] = field(default_factory=list)
    http_5xx_responses: list[dict[str, Any]] = field(default_factory=list)

    def attach(self, page: Page) -> BrowserAuditSession:
        def _on_console(msg: Any) -> None:
            if getattr(msg, "type", "") == "error":
                self.console_errors.append(str(msg.text))

        def _on_pageerror(err: Any) -> None:
            self.page_errors.append(str(err))

        def _on_response(resp: Any) -> None:
            if int(getattr(resp, "status", 0)) >= 500:
                self.http_5xx_responses.append(
                    {"url": str(resp.url), "status": int(resp.status)}
                )

        page.on("console", _on_console)
        page.on("pageerror", _on_pageerror)
        page.on("response", _on_response)
        return self

    def reset(self) -> None:
        self.console_errors.clear()
        self.page_errors.clear()
        self.http_5xx_responses.clear()

    def assert_clean(self) -> None:
        failures: list[str] = []
        if self.console_errors:
            failures.append(f"console.error({len(self.console_errors)}): {self.console_errors}")
        if self.page_errors:
            failures.append(f"pageerror({len(self.page_errors)}): {self.page_errors}")
        if self.http_5xx_responses:
            failures.append(f"http_5xx({len(self.http_5xx_responses)}): {self.http_5xx_responses}")
        if failures:
            raise AssertionError("Browser runtime audit failed: " + "; ".join(failures))


_TASTE_AUDIT_JS = """
({ checkTapTargets, requireNotionTokens }) => {
  const lin = (c) => (c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
  const parseCssColor = (str) => {
    if (!str || str === "transparent" || str === "none") return null;
    const m = str.match(/rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/i);
    if (!m) return null;
    const r = Number(m[1]) / 255;
    const g = Number(m[2]) / 255;
    const b = Number(m[3]) / 255;
    const a = m[4] === undefined ? 1 : Number(m[4]);
    if (a <= 0.05) return null;
    const rl = lin(r);
    const gl = lin(g);
    const bl = lin(b);
    const relLum = 0.2126 * rl + 0.7152 * gl + 0.0722 * bl;
    const l = 0.4122214708 * rl + 0.5363325363 * gl + 0.0514459929 * bl;
    const m_ = 0.2119034982 * rl + 0.6806995451 * gl + 0.1073969566 * bl;
    const s = 0.0883024619 * rl + 0.2817188376 * gl + 0.6299787005 * bl;
    const l3 = Math.cbrt(l);
    const m3 = Math.cbrt(m_);
    const s3 = Math.cbrt(s);
    const okA = 1.9779984951 * l3 - 2.4285922050 * m3 + 0.4505937099 * s3;
    const okB = 0.0259040371 * l3 + 0.7827717662 * m3 - 0.8086757660 * s3;
    const chroma = Math.hypot(okA, okB);
    let hue = (Math.atan2(okB, okA) * 180) / Math.PI;
    if (hue < 0) hue += 360;
    return {
      r: Math.round(Number(m[1])),
      g: Math.round(Number(m[2])),
      b: Math.round(Number(m[3])),
      a,
      relLum,
      chroma,
      hue,
      raw: str,
    };
  };

  const normalizeHexColor = (val) => {
    if (!val) return "";
    const s = val.trim().toLowerCase();
    const hex6 = s.match(/^#([0-9a-f]{6})$/);
    if (hex6) return `#${hex6[1]}`;
    const hex3 = s.match(/^#([0-9a-f]{3})$/);
    if (hex3) {
      const [r, g, b] = hex3[1];
      return `#${r}${r}${g}${g}${b}${b}`;
    }
    const rgb = s.match(/^rgba?\\(\\s*(\\d+)\\s*,\\s*(\\d+)\\s*,\\s*(\\d+)(?:\\s*,\\s*[\\d.]+\\s*)?\\)$/);
    if (rgb) {
      const toHex = (n) => Math.max(0, Math.min(255, Number(n))).toString(16).padStart(2, "0");
      return `#${toHex(rgb[1])}${toHex(rgb[2])}${toHex(rgb[3])}`;
    }
    return s;
  };

  const isVisible = (el) => {
    const cs = getComputedStyle(el);
    if (cs.display === "none" || cs.visibility === "hidden" || Number(cs.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };

  const hasDropShadow = (boxShadow) => {
    if (!boxShadow || boxShadow === "none") return false;
    // Split multi-shadow lists outside rgb()/rgba() parentheses.
    const layers = boxShadow.split(/,(?![^()]*\\))/);
    for (const rawLayer of layers) {
      const layer = rawLayer.trim();
      if (!layer || layer.startsWith("inset")) continue;
      // Extract px length tokens before/after color: offsetX offsetY [blur] [spread]
      const cleaned = layer.replace(/rgba?\\([^)]*\\)|hsla?\\([^)]*\\)|#[0-9a-fA-F]+/gi, " ").trim();
      const nums = (cleaned.match(/-?\\d+(?:\\.\\d+)?(?:px)?/g) || []).map((t) => parseFloat(t));
      const ox = nums[0] || 0;
      const oy = nums[1] || 0;
      const blur = nums[2] || 0;
      // Allow zero-offset zero-blur 1px hairline rings; reject drop shadows with offset or blur.
      if (Math.abs(ox) >= 2 || Math.abs(oy) >= 2 || blur >= 2) {
        return true;
      }
    }
    return false;
  };

  const scrollWidth = document.documentElement.scrollWidth;
  const innerWidth = window.innerWidth;
  const bodyCs = getComputedStyle(document.body);
  const htmlCs = getComputedStyle(document.documentElement);
  const bodyFontSize = parseFloat(bodyCs.fontSize || "0");
  const bodyFontFamily = bodyCs.fontFamily || "";

  const backdropViolations = [];
  const violetViolations = [];
  const gradientViolations = [];
  const headingViolations = [];
  const tapTargetViolations = [];
  const canvasViolations = [];
  const cardShadowViolations = [];
  const tokenViolations = [];

  // Exact Notion Style Reference (@theme / :root) CSS custom property verification.
  const EXPECTED_COLOR_TOKENS = {
    "--color-paper-warmth": "#f6f5f4",
    "--color-notion-blue": "#0075de",
    "--color-pure-white": "#ffffff",
    "--color-charcoal": "#111111",
    "--color-ink-black": "#000000",
    "--color-stone": "#757575",
    "--color-graphite": "#615d59",
    "--color-sky-tint": "#e6f3fe",
    "--color-marigold": "#ffb110",
    "--color-coral": "#f64932",
    "--color-sky-wash": "#62aef0",
    "--color-midnight-ink": "#02093a",
    "--surface-page-canvas": "#f6f5f4",
    "--surface-card-surface": "#ffffff",
  };
  const EXPECTED_RADIUS_TOKENS = {
    "--radius-lg": "8px",
    "--radius-xl": "12px",
    "--radius-full": "9999px",
  };
  const EXPECTED_FONT_TOKENS = {
    "--font-notioninter": {
      label: "NotionInter or Inter",
      pattern: /notioninter|\\binter\\b/i,
    },
    "--font-lyon-text": {
      label: "Lyon Text or Source Serif Pro",
      pattern: /lyon\\s*text|source\\s*serif\\s*pro/i,
    },
  };

  const notionTokens = {};
  for (const name of Object.keys(EXPECTED_COLOR_TOKENS)) {
    const raw = (htmlCs.getPropertyValue(name) || "").trim();
    notionTokens[name] = raw ? normalizeHexColor(raw) : "";
  }
  for (const name of Object.keys(EXPECTED_RADIUS_TOKENS)) {
    notionTokens[name] = (htmlCs.getPropertyValue(name) || "").trim();
  }
  for (const name of Object.keys(EXPECTED_FONT_TOKENS)) {
    notionTokens[name] = (htmlCs.getPropertyValue(name) || "").trim();
  }

  const hasAnyNotionToken = Object.values(notionTokens).some((val) => val !== "");
  if (requireNotionTokens || hasAnyNotionToken) {
    for (const [name, expected] of Object.entries(EXPECTED_COLOR_TOKENS)) {
      const actual = notionTokens[name];
      if (!actual) {
        tokenViolations.push({ token: name, expected, actual: "", reason: "missing CSS custom property" });
      } else if (actual !== expected) {
        tokenViolations.push({ token: name, expected, actual, reason: "color token mismatch" });
      }
    }
    for (const [name, expected] of Object.entries(EXPECTED_RADIUS_TOKENS)) {
      const actual = notionTokens[name];
      if (!actual) {
        tokenViolations.push({ token: name, expected, actual: "", reason: "missing CSS custom property" });
      } else if (actual.toLowerCase() !== expected) {
        tokenViolations.push({ token: name, expected, actual, reason: "radius token mismatch" });
      }
    }
    for (const [name, spec] of Object.entries(EXPECTED_FONT_TOKENS)) {
      const actual = notionTokens[name];
      if (!actual) {
        tokenViolations.push({ token: name, expected: spec.label, actual: "", reason: "missing CSS custom property" });
      } else if (!spec.pattern.test(actual)) {
        tokenViolations.push({ token: name, expected: spec.label, actual, reason: "font token mismatch" });
      }
    }
  }

  // Light warm paper canvas check (Paper Warmth #f6f5f4 family; reject dark mode / #000000 / saturated / cool canvas).
  let effectiveCanvas = parseCssColor(bodyCs.backgroundColor) || parseCssColor(htmlCs.backgroundColor);
  if (!effectiveCanvas) {
    for (const rootCand of document.querySelectorAll("#root, #root > *, main")) {
      const candColor = parseCssColor(getComputedStyle(rootCand).backgroundColor);
      if (candColor) {
        effectiveCanvas = candColor;
        break;
      }
    }
  }
  if (effectiveCanvas) {
    if (effectiveCanvas.relLum < 0.70) {
      canvasViolations.push({
        reason: "Canvas background is dark; expected light Paper Warmth (#f6f5f4 family)",
        color: effectiveCanvas.raw,
        luminance: Math.round(effectiveCanvas.relLum * 1000) / 1000,
      });
    } else if (effectiveCanvas.chroma >= 0.04 || (effectiveCanvas.b - effectiveCanvas.r) > 8) {
      canvasViolations.push({
        reason: "Canvas background is not warm neutral (#f6f5f4 family)",
        color: effectiveCanvas.raw,
        oklchChroma: Math.round(effectiveCanvas.chroma * 1000) / 1000,
      });
    }
  }

  const surfaceSelector = 'body, main, section, article, aside, header, nav, footer, .card, [data-testid*="card"]';

  for (const el of document.querySelectorAll("*")) {
    if (!isVisible(el)) continue;
    const cs = getComputedStyle(el);
    const tag = el.tagName.toLowerCase();

    const bf = cs.backdropFilter || cs.webkitBackdropFilter || "none";
    if (bf && bf !== "none") {
      backdropViolations.push({ tag, value: bf });
    }

    const bgImg = cs.backgroundImage || "none";
    if (bgImg && bgImg !== "none") {
      if (/gradient\\(/i.test(bgImg) || el.matches(surfaceSelector)) {
        gradientViolations.push({
          tag,
          backgroundImage: bgImg.slice(0, 80),
        });
      }
    }

    for (const prop of ["backgroundColor", "color", "borderTopColor"]) {
      const parsed = parseCssColor(cs[prop]);
      if (parsed && parsed.chroma >= 0.04) {
        if (parsed.hue >= 270 && parsed.hue <= 330) {
          violetViolations.push({
            tag,
            prop,
            color: parsed.raw,
            oklchHue: Math.round(parsed.hue),
            oklchChroma: Math.round(parsed.chroma * 1000) / 1000,
          });
        }
      }
    }

    // Content card drop-shadow restraint (shadows reserved for sticky/fixed nav, modals, dialogs).
    const isModalOrStickyNav =
      cs.position === "sticky" ||
      cs.position === "fixed" ||
      el.matches('nav, header, [role="dialog"], [role="alertdialog"], [aria-modal="true"], dialog') ||
      Boolean(el.closest('nav, header, [role="dialog"], [role="alertdialog"], [aria-modal="true"], dialog'));
    if (!isModalOrStickyNav && !el.matches("button, a, input, select, textarea, span")) {
      const radiusPx = parseFloat(cs.borderTopLeftRadius || "0");
      const isRoundedContainer = radiusPx >= 10 && radiusPx <= 16;
      const isCardSelector = el.matches('[data-testid*="card"], .card, article, section > div, main > div');
      if ((isCardSelector || isRoundedContainer) && hasDropShadow(cs.boxShadow)) {
        cardShadowViolations.push({
          tag,
          className: typeof el.className === "string" ? el.className.slice(0, 40) : "",
          radiusPx,
          boxShadow: cs.boxShadow.slice(0, 80),
        });
      }
    }
  }

  for (const h of document.querySelectorAll("h1, h2")) {
    if (!isVisible(h)) continue;
    const cs = getComputedStyle(h);
    const fwRaw = cs.fontWeight;
    const fw = fwRaw === "normal" ? 400 : fwRaw === "bold" ? 700 : parseInt(fwRaw, 10) || 400;
    const ff = cs.fontFamily || "";
    const badWeight = fw < 500 || fw > 700;
    const missingInter = !/(?:\\binter\\b|notioninter)/i.test(ff);
    if (badWeight || missingInter) {
      headingViolations.push({
        tag: h.tagName.toLowerCase(),
        text: (h.textContent || "").trim().slice(0, 40),
        fontWeight: fw,
        fontFamily: ff.slice(0, 60),
        reason: badWeight ? "fontWeight outside [500, 700]" : "fontFamily missing Inter/NotionInter",
      });
    }
  }

  if (checkTapTargets) {
    const controls = document.querySelectorAll(
      'button, input:not([type="hidden"]), select, textarea, nav a, [role="button"]'
    );
    for (const ctrl of controls) {
      if (!isVisible(ctrl)) continue;
      if (ctrl.disabled || ctrl.getAttribute("aria-disabled") === "true") continue;
      const rect = ctrl.getBoundingClientRect();
      if (rect.height < 44) {
        tapTargetViolations.push({
          tag: ctrl.tagName.toLowerCase(),
          text: (ctrl.textContent || ctrl.getAttribute("aria-label") || ctrl.getAttribute("name") || "").trim().slice(0, 40),
          height: Math.round(rect.height * 100) / 100,
        });
      }
    }
  }

  const hasHorizontalOverflow = scrollWidth > innerWidth;
  return {
    scrollWidth,
    innerWidth,
    hasHorizontalOverflow,
    bodyFontSize,
    bodyFontFamily,
    canvasBackground: effectiveCanvas ? effectiveCanvas.raw : null,
    notionTokens,
    tokenViolations,
    backdropViolations,
    violetViolations,
    gradientViolations,
    canvasViolations,
    cardShadowViolations,
    headingViolations,
    tapTargetViolations,
    metrics: {
      scrollWidth,
      innerWidth,
      bodyFontSize,
      bodyFontFamily,
      canvasBackground: effectiveCanvas ? effectiveCanvas.raw : null,
      notionTokens,
    },
  };
}
"""


def _collect_invariant_failures(report: dict[str, Any]) -> list[str]:
    failures: list[str] = []
    if report["hasHorizontalOverflow"]:
        failures.append(
            f"Horizontal overflow: scrollWidth={report['scrollWidth']} > innerWidth={report['innerWidth']}"
        )
    if report.get("tokenViolations"):
        failures.append(f"Notion CSS token violation(s): {report['tokenViolations'][:5]}")
    if report["backdropViolations"]:
        failures.append(f"Disallowed backdrop-filter: {report['backdropViolations'][:5]}")
    if report.get("gradientViolations"):
        failures.append(f"Disallowed gradient/background-image: {report['gradientViolations'][:5]}")
    if report["violetViolations"]:
        failures.append(f"Disallowed violet/lavender hue (270-330): {report['violetViolations'][:5]}")
    if report.get("canvasViolations"):
        failures.append(f"Canvas surface violation (expected light Paper Warmth #f6f5f4): {report['canvasViolations'][:3]}")
    if report.get("cardShadowViolations"):
        failures.append(f"Disallowed drop shadow on content card: {report['cardShadowViolations'][:5]}")
    if report["headingViolations"]:
        failures.append(f"Heading typography violation (expected Inter 500-700): {report['headingViolations'][:5]}")
    if report["bodyFontSize"] < 14:
        failures.append(f"Body fontSize {report['bodyFontSize']} < 14px")
    if report["tapTargetViolations"]:
        failures.append(f"Tap targets < 44px: {report['tapTargetViolations'][:5]}")
    return failures


def collect_taste_design_invariants(
    page: Page,
    *,
    check_tap_targets: bool = True,
    require_notion_tokens: bool = False,
) -> dict[str, Any]:
    """Evaluate Notion Style Reference + `/design-taste-frontend` DOM invariants on the active page."""
    report = dict(
        page.evaluate(
            _TASTE_AUDIT_JS,
            {"checkTapTargets": check_tap_targets, "requireNotionTokens": require_notion_tokens},
        )
    )
    failures = _collect_invariant_failures(report)
    report["violations"] = failures
    report["ok"] = len(failures) == 0
    return report


def check_taste_design_invariants(
    page: Page,
    *,
    check_tap_targets: bool = True,
    require_notion_tokens: bool = False,
) -> dict[str, Any]:
    """Assert Notion Style Reference + `/design-taste-frontend` invariants and return the diagnostic report."""
    report = collect_taste_design_invariants(
        page,
        check_tap_targets=check_tap_targets,
        require_notion_tokens=require_notion_tokens,
    )
    failures = report["violations"]
    if failures:
        raise AssertionError("Design-taste DOM invariant violation(s): " + "; ".join(failures))
    return report


def capture_viewport_screenshots(
    page: Page,
    output_dir: str | Path,
    name_prefix: str,
    *,
    viewports: tuple[tuple[int, int], ...] = DEFAULT_VIEWPORTS,
    full_page: bool = True,
    verify_design: bool = True,
) -> list[Path]:
    """Capture viewport screenshots across desktop/tablet/mobile and optionally verify DOM invariants."""
    dest_dir = Path(output_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    saved: list[Path] = []
    for width, height in viewports:
        page.set_viewport_size({"width": width, "height": height})
        page.wait_for_timeout(100)
        if verify_design:
            check_taste_design_invariants(page)
        shot_path = dest_dir / f"{name_prefix}_{width}x{height}.png"
        page.screenshot(path=str(shot_path), full_page=full_page)
        saved.append(shot_path)
    return saved


def new_audited_page(context: BrowserContext) -> tuple[Page, BrowserAuditSession]:
    """Create a fresh page inside `context` with `BrowserAuditSession` attached."""
    page = context.new_page()
    audit = BrowserAuditSession().attach(page)
    return page, audit
