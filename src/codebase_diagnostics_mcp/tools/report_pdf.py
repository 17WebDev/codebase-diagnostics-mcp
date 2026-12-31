"""OneSeven Tech branded Codebase executive brief PDF (ReportLab).

Mirrors the AWS Diagnostics MCP executive brief (PR #30 / build_pdf): 1–2 pages
for leadership with deck colors, Inter typography, logo cover/footer, grade
letter + headline verdict, KPI tiles, top risks with business impact, priority
actions, and the dark book-a-call CTA.

Optional eight-pillar scorecard slot: when ``rep["scorecard"]`` (or
``rep["pillars"]``) is present, a compact scorecard section is rendered; otherwise
the slot is skipped so concurrent scorecard work can land without breaking this
brief.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..untrusted import (
    format_untrusted_for_html,
    format_untrusted_plain,
)

ASSETS = Path(__file__).resolve().parent.parent / "assets"

# Deck palette (shared with AWS Diagnostics MCP)
BG = "#FFFFFF"
DARK = "#010101"
NAVY = "#141414"
NAVY_2 = "#1C1C1E"
NAVY_3 = "#26262A"
ACCENT = "#6C80FC"
ACCENT_SOFT = "#B7BEE7"
ACCENT_DARK = "#4F63E0"
MINT = "#60F4D0"
INK = "#0F1117"
BODY = "#374151"
MUTED = "#4B5563"
LINE = "#E5E7EB"
SURFACE = "#F7F8FA"
SURFACE_2 = "#F1F2F5"
WHITE = "#FFFFFF"

SEVERITY_STYLE = {
    "critical": {"label": "Critical", "fg": "#B42318", "bg": "#FEE4E2", "bar": "#D92D20", "group": "#FEF3F2"},
    "high": {"label": "High", "fg": "#B93815", "bg": "#FFE6D5", "bar": "#F97316", "group": "#FFF4ED"},
    "medium": {"label": "Medium", "fg": "#854A0E", "bg": "#FEF0C7", "bar": "#E0B13A", "group": "#FFFAEB"},
    "low": {"label": "Low", "fg": "#344054", "bg": "#E4E7EC", "bar": "#64748B", "group": "#F2F4F7"},
    "info": {"label": "Info", "fg": "#344054", "bg": "#E4E7EC", "bar": "#94A3B8", "group": "#F2F4F7"},
}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

PAGE_W, PAGE_H = 612.0, 792.0
MARGIN_X = 42.0
CONTENT_W = PAGE_W - 2 * MARGIN_X
FOOTER_Y = 30.0

_FONTS: dict[str, str] | None = None

# Plain-English business impact for leadership (codebase finding categories).
BUSINESS_IMPACT = {
    "legacy_hotspot": "Legacy hotspots slow delivery and raise change risk for anyone inheriting the code.",
    "file_bloat": "Oversized files hide defects and make reviews slow, delaying releases.",
    "repo_structure": "Confusing structure increases onboarding time and ownership gaps.",
    "todo_density": "Deferred TODOs accumulate into silent debt that surfaces during incidents.",
    "outdated_dependencies": "Stale dependencies miss security patches and inflate upgrade cost later.",
    "complexity_hotspot": "Complex modules are expensive to change and easy to break under pressure.",
    "license_risk": "License issues can block deals, M&A, or redistribution of the product.",
    "wrapper_indicator": "Thin wrappers can hide vendor lock-in and inflate perceived product IP.",
    "ai_generated_indicator": "Unreviewed generated code raises defect and compliance risk.",
    "architecture_context": "Architecture gaps make scaling and hiring harder than they need to be.",
    "keep_vs_rewrite": "A wrong keep-vs-rewrite call wastes budget and burns engineering morale.",
    "risk_factor": "Material risk factors threaten delivery timelines and customer commitments.",
    "coverage_gap": "Untested paths mean defects reach customers and erode trust.",
    "ci_workflow": "Missing or weak CI lets regressions ship and slows every release.",
    "brittle_flaky_signal": "Flaky tests train teams to ignore failures — quality collapses quietly.",
    "untested_critical_path": "Critical paths without tests create outage and rollback risk.",
    "bus_factor": "Knowledge concentrated in few people is a single point of failure for delivery.",
    "cycle_time": "Long cycle time delays value and raises the cost of every change.",
    "deployment_frequency": "Infrequent deploys batch risk and slow learning from production.",
    "languages": "Unclear language footprint complicates hiring and support planning.",
    "dependencies": "Opaque dependency trees hide supply-chain and upgrade risk.",
    "cloud_infra": "Infra gaps raise outage risk and make capacity planning guesswork.",
    "security": "Security gaps can become incidents, fines, and lost customer trust.",
}


def _fonts() -> dict[str, str]:
    """Register bundled Inter fonts; fall back to Helvetica if unavailable."""
    global _FONTS
    if _FONTS is not None:
        return _FONTS
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.pdfmetrics import registerFontFamily
    from reportlab.pdfbase.ttfonts import TTFont

    names = {"r": "OSTInter", "m": "OSTInter-Medium", "sb": "OSTInter-SemiBold", "b": "OSTInter-Bold"}
    try:
        for key, fname in (
            ("r", "Inter-Regular"),
            ("m", "Inter-Medium"),
            ("sb", "Inter-SemiBold"),
            ("b", "Inter-Bold"),
        ):
            pdfmetrics.registerFont(TTFont(names[key], str(ASSETS / f"{fname}.ttf")))
        registerFontFamily(
            "OSTInter",
            normal=names["r"],
            bold=names["b"],
            italic=names["r"],
            boldItalic=names["b"],
        )
        _FONTS = names
    except Exception:
        _FONTS = {"r": "Helvetica", "m": "Helvetica", "sb": "Helvetica-Bold", "b": "Helvetica-Bold"}
    return _FONTS


def _hex(c: str):
    from reportlab.lib.colors import HexColor

    return HexColor(c)


def _logo(variant: str) -> Path | None:
    p = ASSETS / f"oneseven-logo-{variant}.png"
    return p if p.exists() else None


LOGO_RATIO = 1563 / 3316


def _fmt_date(iso: str | None) -> str:
    if not iso:
        return "n/a"
    try:
        dt = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%B %-d, %Y (UTC)")
    except Exception:
        return str(iso)[:10]


def _wrap(text: str, font: str, size: float, width: float) -> list[str]:
    from reportlab.pdfbase import pdfmetrics

    words = str(text).split()
    lines: list[str] = []
    cur = ""
    for w in words:
        trial = f"{cur} {w}".strip()
        if pdfmetrics.stringWidth(trial, font, size) <= width:
            cur = trial
            continue
        if cur:
            lines.append(cur)
        while pdfmetrics.stringWidth(w, font, size) > width and len(w) > 1:
            k = len(w)
            while k > 1 and pdfmetrics.stringWidth(w[:k], font, size) > width:
                k -= 1
            lines.append(w[:k])
            w = w[k:]
        cur = w
    if cur:
        lines.append(cur)
    return lines or [""]


# Path-like tokens (unix/windows) — strip from leadership titles/actions.
_PATH_TOKEN_RE = re.compile(
    r"(?:`[^`]+`)|"
    r"(?:(?<=\s)|^|(?<=[:(\['\"]))"
    r"(?:(?:\.{1,2}/)|(?:[A-Za-z]:\\)|/)"
    r"[\w./\\+-]+"
    r"|(?:(?<=\s)|^)"
    r"[\w.-]+(?:/[\w.-]+){1,}/\S*"
)

# Plain-English leadership titles when the raw finding title is path-heavy.
LEADERSHIP_TITLES = {
    "legacy_hotspot": "Legacy code still in the critical path",
    "file_bloat": "Oversized modules slowing change",
    "repo_structure": "Repository structure is hard to navigate",
    "todo_density": "Deferred work is piling up in the code",
    "outdated_dependencies": "Dependencies are drifting without lock-in",
    "complexity_hotspot": "Complex modules raising change risk",
    "license_risk": "License exposure that can block deals",
    "wrapper_indicator": "Thin wrappers may hide vendor lock-in",
    "ai_generated_indicator": "Unreviewed generated code in the tree",
    "architecture_context": "Architecture gaps slowing delivery",
    "keep_vs_rewrite": "Keep-vs-rewrite decision needs clarity",
    "risk_factor": "Material delivery risk factors",
    "coverage_gap": "Important paths ship without tests",
    "ci_workflow": "Continuous integration is missing or weak",
    "brittle_flaky_signal": "Flaky tests eroding trust in CI",
    "untested_critical_path": "Critical customer paths lack tests",
    "bus_factor": "Delivery knowledge concentrated in too few people",
    "cycle_time": "Change cycle time is too long",
    "deployment_frequency": "Releases are too infrequent",
    "languages": "Language footprint is unclear for hiring",
    "dependencies": "Dependency landscape is opaque",
    "cloud_infra": "Infrastructure posture needs attention",
    "security": "Security gaps that can become incidents",
}


def _plain_title(title: str | None) -> str:
    text = format_untrusted_plain(title or "")
    for prefix in ("[DEMO] ", "[DEMO]"):
        if text.startswith(prefix):
            text = text[len(prefix) :].lstrip()
    return text


def _contains_path(text: str) -> bool:
    if not text:
        return False
    if "/" in text or "\\" in text:
        return True
    if "`" in text and any(ch in text for ch in "./\\"):
        return True
    return bool(_PATH_TOKEN_RE.search(text))


def _strip_paths(text: str) -> str:
    """Remove raw file/dir paths so leadership copy stays plain English."""
    cleaned = _PATH_TOKEN_RE.sub(" ", text or "")
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip(" -–—:,.")
    return cleaned


def _leadership_title(finding: dict[str, Any]) -> str:
    """Prefer plain-English titles; never surface raw file paths."""
    cat = str(finding.get("category") or "")
    raw = _plain_title(finding.get("title"))
    if raw and not _contains_path(raw):
        return raw
    if cat in LEADERSHIP_TITLES:
        return LEADERSHIP_TITLES[cat]
    stripped = _strip_paths(raw)
    if stripped and not _contains_path(stripped):
        return stripped
    if cat:
        return cat.replace("_", " ").capitalize()
    return "Codebase risk needing attention"


def _leadership_action(text: str | None) -> str:
    """Plain-English action line without embedded file paths."""
    action = format_untrusted_plain(text or "")
    if not action:
        return ""
    if _contains_path(action):
        cleaned = _strip_paths(action)
        # Soften leftover path debris into generic wording.
        cleaned = re.sub(r"\b(file|path|module)\b\s*$", "the affected code", cleaned, flags=re.I)
        if cleaned and not _contains_path(cleaned):
            return cleaned
        return "Review and remediate the affected code with the team."
    return action


def _business_impact(finding: dict[str, Any]) -> str:
    cat = str(finding.get("category") or "")
    if cat in BUSINESS_IMPACT:
        return BUSINESS_IMPACT[cat]
    detail = _strip_paths(format_untrusted_plain(finding.get("detail") or ""))
    if detail and not _contains_path(detail):
        return detail if len(detail) <= 140 else detail[:137] + "..."
    return "This issue increases delivery risk, cost, or operational drag."


def _error_total(rep: dict[str, Any]) -> int:
    total = rep.get("errors_total")
    if isinstance(total, int) and total >= 0:
        return total
    errs = rep.get("errors")
    return len(errs) if isinstance(errs, list) else 0


def _incomplete_scan_plain(rep: dict[str, Any]) -> str | None:
    n = _error_total(rep)
    if n <= 0:
        return None
    unit = "error" if n == 1 else "errors"
    msg = f"Some checks could not be completed ({n} {unit})."
    truncated = bool(rep.get("errors_truncated")) or (
        isinstance(rep.get("errors"), list) and n > len(rep.get("errors") or [])
    )
    if truncated:
        msg += " Error list shortened."
    return msg


def _risk_grade(counts: dict[str, Any], *, incomplete: bool) -> dict[str, str]:
    """Letter grade + label for the executive score visual."""
    # Prefer an explicit overall grade from a future eight-pillar scorecard.
    explicit = counts.get("_explicit_grade") if isinstance(counts, dict) else None
    if isinstance(explicit, dict) and explicit.get("grade"):
        return {
            "grade": str(explicit["grade"]),
            "label": str(explicit.get("label") or "Scorecard grade"),
            "color": str(explicit.get("color") or ACCENT_DARK),
            "blurb": str(explicit.get("blurb") or ""),
        }
    crit = int(counts.get("critical") or 0)
    high = int(counts.get("high") or 0)
    med = int(counts.get("medium") or 0)
    low = int(counts.get("low") or 0)
    if incomplete and crit + high + med + low == 0:
        return {
            "grade": "?",
            "label": "Incomplete scan",
            "color": MUTED,
            "blurb": "Do not treat this repository as clean until checks finish.",
        }
    if crit:
        return {
            "grade": "F",
            "label": "Critical attention",
            "color": "#D92D20",
            "blurb": "Critical codebase risks need containment before they become incidents.",
        }
    if high:
        return {
            "grade": "D",
            "label": "High risk",
            "color": "#F97316",
            "blurb": "High-severity gaps leave delivery and quality open to avoidable damage.",
        }
    if med >= 3:
        return {
            "grade": "C",
            "label": "Elevated risk",
            "color": "#E0B13A",
            "blurb": "Medium issues are stacking into material business risk.",
        }
    if med or low:
        return {
            "grade": "B",
            "label": "Watch list",
            "color": ACCENT_DARK,
            "blurb": "No critical gaps, but hygiene items still deserve a plan.",
        }
    return {
        "grade": "A",
        "label": "Healthy",
        "color": "#1FB89A",
        "blurb": "No material findings in the completed read-only checks.",
    }


def _headline_verdict(rep: dict[str, Any], grade: dict[str, str]) -> str:
    counts = rep.get("severity_counts") or {}
    crit = int(counts.get("critical") or 0)
    high = int(counts.get("high") or 0)
    incomplete = _incomplete_scan_plain(rep) is not None
    if incomplete and crit + high == 0 and not (rep.get("findings") or []):
        return "Scan incomplete — leadership should not treat this repository as clean yet."
    if crit or high:
        parts = []
        if crit:
            parts.append(f"{crit} critical")
        if high:
            parts.append(f"{high} high-severity")
        risk = " and ".join(parts) + (" risk" if len(parts) == 1 else " risks")
        return f"Action needed: {risk} in the codebase that leadership should prioritize this week."
    modules = len(rep.get("tools_run") or [])
    if modules:
        return grade.get("blurb") or (
            f"Read-only diagnostics across {modules} modules found no critical exposures."
        )
    return grade.get("blurb") or "Read-only codebase diagnostics summary for leadership."


def _top_risks(findings: list[dict[str, Any]], limit: int = 5) -> list[dict[str, Any]]:
    sev_rank = {s: i for i, s in enumerate(SEV_ORDER)}
    ordered = sorted(
        [f for f in findings if f.get("severity") in ("critical", "high", "medium", "low")],
        key=lambda f: sev_rank.get(str(f.get("severity")), 99),
    )
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for f in ordered:
        title = _leadership_title(f)
        key = title.lower()
        if not title or key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "severity": f.get("severity") or "info",
                "title": title,
                "impact": _business_impact(f),
                "waste": None,
            }
        )
        if len(out) >= limit:
            break
    return out


def _priority_actions(rep: dict[str, Any], findings: list[dict[str, Any]], limit: int = 5) -> list[str]:
    actions: list[str] = []
    seen: set[str] = set()
    for row in rep.get("remediation_roadmap") or []:
        action = _leadership_action(row.get("action") or row.get("finding") or "")
        if not action:
            continue
        key = action.lower()
        if key in seen:
            continue
        seen.add(key)
        actions.append(action)
        if len(actions) >= limit:
            return actions
    for f in findings:
        if f.get("severity") not in ("critical", "high", "medium"):
            continue
        action = _leadership_action(f.get("recommendation") or "")
        if not action:
            continue
        key = action.lower()
        if key in seen:
            continue
        seen.add(key)
        actions.append(action)
        if len(actions) >= limit:
            break
    return actions


def _scorecard_pillars(rep: dict[str, Any]) -> list[dict[str, Any]]:
    """Optional eight-pillar A–F scorecard data (rendered only when present).

    Expected shapes (either works):
      rep["scorecard"] = {"pillars": [{"name": "...", "grade": "B"}, ...], "overall_grade": "C"}
      rep["pillars"] = [{"name": "...", "grade": "B"}, ...]
    """
    # --- OPTIONAL SCORECARD SLOT (concurrent eight-pillar work) ---
    # Rendered only when pillar data is present. Leave this hook intact so a
    # parallel scorecard branch can populate `scorecard` / `pillars` without
    # rewriting the executive brief layout.
    raw = rep.get("scorecard")
    if isinstance(raw, dict):
        pillars = raw.get("pillars") or raw.get("scores") or []
        if isinstance(pillars, list) and pillars:
            return [p for p in pillars if isinstance(p, dict)]
    pillars = rep.get("pillars")
    if isinstance(pillars, list) and pillars:
        return [p for p in pillars if isinstance(p, dict)]
    return []
    # --- END OPTIONAL SCORECARD SLOT ---


def _make_flowables():
    from reportlab.platypus import Flowable

    F = _fonts()

    class KPICards(Flowable):
        # ~94pt with caption directly under the value. AWS PR #30's 82pt
        # overlapped; 110pt cleared the overlap but pushed top risks to page 2.
        # Match AWS PR #31: mid-90s height, caption under value, no empty gap.
        def __init__(self, cards: list[dict[str, str]], height: float = 94):
            super().__init__()
            self.cards = cards
            self.height = height

        def wrap(self, aw, ah):
            self.width = aw
            # Floor so label + value + caption never collide (do not regress to 82).
            self.height = max(float(self.height), 90.0)
            return aw, self.height

        def draw(self):
            c = self.canv
            n = len(self.cards)
            gap = 10
            w = (self.width - gap * (n - 1)) / n
            h = self.height
            for i, card in enumerate(self.cards):
                x = i * (w + gap)
                c.setFillColor(_hex(SURFACE))
                c.setStrokeColor(_hex(LINE))
                c.setLineWidth(0.6)
                c.roundRect(x, 0, w, h, 8, stroke=1, fill=1)
                c.setFillColor(_hex(card.get("accent", ACCENT)))
                c.roundRect(x + 12, h - 16, 22, 3, 1.5, stroke=0, fill=1)
                c.setFillColor(_hex(MUTED))
                c.setFont(F["sb"], 6.6)
                c.drawString(x + 12, h - 30, card["label"].upper(), charSpace=0.6)
                c.setFillColor(_hex(card.get("value_color", INK)))
                size = 21
                while size > 12 and c.stringWidth(card["value"], F["b"], size) > w - 24:
                    size -= 1
                c.setFont(F["b"], size)
                # Value in the upper-middle band; caption sits directly under it.
                value_y = h - 52
                c.drawString(x + 12, value_y, card["value"])
                c.setFillColor(_hex(MUTED))
                sub = card.get("sub", "") or ""
                sub_size = 7.0
                lines: list[str] = []
                while sub_size >= 5.5:
                    lines = _wrap(sub, F["r"], sub_size, w - 22)
                    if len(lines) <= 3:
                        break
                    sub_size -= 0.4
                lines = lines[:3]
                # Clear gap under the value glyph (ascent ~0.8*size); no bottom-pin.
                gap_under_value = 9
                sub_top = value_y - (size * 0.15) - gap_under_value
                line_step = sub_size + 2.2
                # Drop trailing caption lines rather than clip or overlap.
                while lines and (sub_top - (len(lines) - 1) * line_step) < 8:
                    lines = lines[:-1]
                c.setFont(F["r"], sub_size)
                for j, ln in enumerate(lines):
                    c.drawString(x + 12, sub_top - j * line_step, ln)

    class SeverityBreakdown(Flowable):
        def __init__(self, counts: dict[str, int], height: float = 44):
            super().__init__()
            self.counts = counts
            self.height = height

        def wrap(self, aw, ah):
            self.width = aw
            return aw, self.height

        def draw(self):
            c = self.canv
            sevs = [s for s in SEV_ORDER if s != "info" or self.counts.get("info")]
            total = sum(self.counts.get(s, 0) for s in sevs)
            bar_y, bar_h = self.height - 12, 12
            c.setFillColor(_hex("#E5E7EB"))
            c.roundRect(0, bar_y, self.width, bar_h, bar_h / 2, stroke=0, fill=1)
            if total:
                x = 0.0
                c.saveState()
                p = c.beginPath()
                p.roundRect(0, bar_y, self.width, bar_h, bar_h / 2)
                c.clipPath(p, stroke=0, fill=0)
                drawn = [s for s in sevs if self.counts.get(s, 0)]
                for i, s in enumerate(drawn):
                    w = self.width * self.counts.get(s, 0) / total
                    c.setFillColor(_hex(SEVERITY_STYLE[s]["bar"]))
                    c.rect(x, bar_y, w + 0.3, bar_h, stroke=0, fill=1)
                    x += w
                    if i < len(drawn) - 1:
                        c.setFillColor(_hex(WHITE))
                        c.rect(x - 0.75, bar_y, 1.5, bar_h, stroke=0, fill=1)
                c.restoreState()
            x = 0.0
            pill_h = 20
            pill_y = 2
            for s in sevs:
                st = SEVERITY_STYLE[s]
                text = f"{st['label']}   {self.counts.get(s, 0)}"
                tw = c.stringWidth(text, F["sb"], 8.5)
                pw = tw + 27
                c.setFillColor(_hex(st["bg"]))
                c.roundRect(x, pill_y, pw, pill_h, pill_h / 2, stroke=0, fill=1)
                c.setFillColor(_hex(st["bar"]))
                c.circle(x + 11, pill_y + pill_h / 2, 3.2, stroke=0, fill=1)
                c.setFillColor(_hex(st["fg"]))
                c.setFont(F["sb"], 8.5)
                c.drawString(x + 19, pill_y + 6, text)
                x += pw + 8

    class SectionTitle(Flowable):
        def __init__(self, title: str, subtitle: str = ""):
            super().__init__()
            self.title, self.subtitle = title, subtitle
            # Slightly tighter than 34pt so page 1 can hold top risks.
            self.height = 30 if subtitle else 20

        def wrap(self, aw, ah):
            self.width = aw
            return aw, self.height

        def draw(self):
            c = self.canv
            top = self.height
            c.setFillColor(_hex(ACCENT))
            c.rect(0, top - 14, 3, 13, stroke=0, fill=1)
            c.setFillColor(_hex(INK))
            c.setFont(F["b"], 12.5)
            c.drawString(11, top - 12.5, self.title)
            if self.subtitle:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 7.8)
                for ln in _wrap(self.subtitle, F["r"], 7.8, self.width - 11)[:1]:
                    c.drawString(11, top - 25, ln)

    class CTABox(Flowable):
        def __init__(self, link: str, headline: str, height: float = 124):
            super().__init__()
            self.link, self.headline, self.height = link, headline, height

        def wrap(self, aw, ah):
            self.width = aw
            return aw, self.height

        def draw(self):
            c = self.canv
            w, h = self.width, self.height
            c.setFillColor(_hex(DARK))
            c.roundRect(0, 0, w, h, 10, stroke=0, fill=1)
            c.saveState()
            clip = c.beginPath()
            clip.roundRect(0, 0, w, h, 10)
            c.clipPath(clip, stroke=0, fill=0)
            c.setFillColor(_hex(NAVY_2))
            c.circle(w - 30, h + 10, 90, stroke=0, fill=1)
            c.setFillColor(_hex(NAVY_3))
            c.circle(w - 10, -20, 60, stroke=0, fill=1)
            c.restoreState()
            c.setFillColor(_hex(MINT))
            c.roundRect(22, h - 26, 24, 3, 1.5, stroke=0, fill=1)
            c.setFillColor(_hex(ACCENT_SOFT))
            c.setFont(F["sb"], 7.2)
            c.drawString(52, h - 26.5, "ONESEVEN TECH   ·   NEXT STEPS", charSpace=0.8)
            c.setFillColor(_hex(WHITE))
            c.setFont(F["b"], 16)
            c.drawString(22, h - 52, self.headline)
            c.setFillColor(_hex("#B3B3B3"))
            c.setFont(F["r"], 8.8)
            text = (
                "Our senior engineers remediate these findings with you: reduce debt, "
                "stabilize delivery, and harden quality. Read-only review first, fixed-scope plan after."
            )
            for j, ln in enumerate(_wrap(text, F["r"], 8.8, w - 220)[:3]):
                c.drawString(22, h - 70 - j * 11.5, ln)
            # Approved site CTA copy — keep linked to oneseventech.com/book-a-call.
            label = "Book a call to fix the findings  →"
            btn_size = 9.0
            c.setFont(F["sb"], btn_size)
            bw = c.stringWidth(label, F["sb"], btn_size) + 28
            # Keep the button from colliding with the body copy column.
            max_bw = max(120.0, w * 0.48)
            while bw > max_bw and btn_size > 7.0:
                btn_size -= 0.4
                c.setFont(F["sb"], btn_size)
                bw = c.stringWidth(label, F["sb"], btn_size) + 28
            bh = 30
            bx, by = w - 22 - bw, 30
            c.setFillColor(_hex(ACCENT))
            c.roundRect(bx, by, bw, bh, 15, stroke=0, fill=1)
            c.setFillColor(_hex(WHITE))
            c.drawString(bx + 14, by + 10.5, label)
            c.linkURL(self.link, (bx, by, bx + bw, by + bh), relative=1, thickness=0)
            short = "oneseventech.com/book-a-call"
            c.setFillColor(_hex(ACCENT_SOFT))
            c.setFont(F["m"], 8.2)
            ly = 20
            c.drawString(22, ly, short)
            sw = c.stringWidth(short, F["m"], 8.2)
            c.setStrokeColor(_hex(ACCENT_SOFT))
            c.setLineWidth(0.5)
            c.line(22, ly - 1.5, 22 + sw, ly - 1.5)
            c.linkURL(self.link, (22, ly - 3, 22 + sw, ly + 9), relative=1, thickness=0)

    class GradeVerdict(Flowable):
        def __init__(self, grade: dict[str, str], verdict: str, height: float = 70):
            super().__init__()
            self.grade, self.verdict, self.height = grade, verdict, height

        def wrap(self, aw, ah):
            self.width = aw
            return aw, self.height

        def draw(self):
            c = self.canv
            w, h = self.width, self.height
            c.setFillColor(_hex(SURFACE))
            c.setStrokeColor(_hex(LINE))
            c.setLineWidth(0.6)
            c.roundRect(0, 0, w, h, 10, stroke=1, fill=1)
            box = 58
            c.setFillColor(_hex(self.grade.get("color", ACCENT)))
            c.roundRect(12, (h - box) / 2, box, box, 10, stroke=0, fill=1)
            c.setFillColor(_hex(WHITE))
            c.setFont(F["b"], 28 if len(self.grade.get("grade", "?")) == 1 else 22)
            c.drawCentredString(12 + box / 2, h / 2 - 9, self.grade.get("grade", "?"))
            x = 12 + box + 16
            c.setFillColor(_hex(self.grade.get("color", ACCENT)))
            c.setFont(F["sb"], 7.2)
            c.drawString(x, h - 22, self.grade.get("label", "Risk grade").upper(), charSpace=0.7)
            c.setFillColor(_hex(INK))
            c.setFont(F["b"], 12.5)
            y = h - 42
            for ln in _wrap(self.verdict, F["b"], 12.5, w - x - 14)[:3]:
                c.drawString(x, y, ln)
                y -= 15

    class TopRiskCards(Flowable):
        def __init__(self, risks: list[dict[str, Any]]):
            super().__init__()
            self.risks = risks

        def _layout(self, width: float):
            rows = []
            text_w = width - 110
            h = 0.0
            for r in self.risks:
                t_lines = _wrap(r["title"], F["sb"], 9.2, text_w)[:2]
                i_lines = _wrap(r["impact"], F["r"], 8.0, text_w)[:2]
                rows.append((r, t_lines, i_lines))
                h += 14 + len(t_lines) * 12 + len(i_lines) * 10 + 10
            return rows, max(h, 24)

        def wrap(self, aw, ah):
            self.width = aw
            self.rows, self.height = self._layout(aw)
            return aw, self.height

        def draw(self):
            c = self.canv
            y = self.height
            if not self.rows:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.5)
                c.drawString(0, y - 14, "No prioritized risks in this scan.")
                return
            for r, t_lines, i_lines in self.rows:
                block = 14 + len(t_lines) * 12 + len(i_lines) * 10 + 6
                y -= block
                c.setFillColor(_hex(SURFACE))
                c.setStrokeColor(_hex(LINE))
                c.setLineWidth(0.5)
                c.roundRect(0, y, self.width, block - 4, 8, stroke=1, fill=1)
                sev = r["severity"] if r["severity"] in SEVERITY_STYLE else "info"
                st = SEVERITY_STYLE[sev]
                label = st["label"].upper()
                c.setFont(F["b"], 6.2)
                tw = c.stringWidth(label, F["b"], 6.2) + 0.3 * len(label)
                pw = tw + 12
                c.setFillColor(_hex(st["bg"]))
                c.roundRect(10, y + block - 22, pw, 13, 6.5, stroke=0, fill=1)
                c.setFillColor(_hex(st["fg"]))
                c.drawString(16, y + block - 18.1, label, charSpace=0.3)
                tx = 10 + max(pw, 66) + 10
                ty = y + block - 20
                c.setFillColor(_hex(INK))
                c.setFont(F["sb"], 9.2)
                for ln in t_lines:
                    c.drawString(tx, ty, ln)
                    ty -= 12
                c.setFillColor(_hex(BODY))
                c.setFont(F["r"], 8.0)
                for ln in i_lines:
                    c.drawString(tx, ty, ln)
                    ty -= 10

    class PriorityActions(Flowable):
        """Numbered action list. Height must match draw — under-reporting lets the CTA overlap #5."""

        MAX_ACTIONS = 5

        def __init__(self, actions: list[str]):
            super().__init__()
            # Hard cap so the brief stays scannable and the CTA always has room below.
            self.actions = list(actions or [])[: self.MAX_ACTIONS]

        def _layout(self, width: float):
            rows = []
            text_w = width - 36
            # top pad + per-item (marker row + lines + gap) + bottom pad — must match draw()
            top_pad, marker, line_h, item_gap, bottom_pad = 4.0, 11.0, 12.0, 4.0, 6.0
            h = top_pad
            for a in self.actions:
                lines = _wrap(a, F["r"], 9.0, text_w) or [""]
                rows.append(lines)
                h += marker + len(lines) * line_h + item_gap
            h += bottom_pad
            return rows, max(h, 24.0)

        def wrap(self, aw, ah):
            self.width = aw
            self.rows, self.height = self._layout(aw)
            return aw, self.height

        def draw(self):
            c = self.canv
            top_pad, marker, line_h, item_gap = 4.0, 11.0, 12.0, 4.0
            y = self.height - top_pad
            if not self.rows:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.5)
                c.drawString(0, y - 12, "No priority actions — re-run diagnostics after connecting a repository.")
                return
            for idx, lines in enumerate(self.rows, start=1):
                y -= marker
                c.setFillColor(_hex(ACCENT))
                c.circle(10, y + 3, 7, stroke=0, fill=1)
                c.setFillColor(_hex(WHITE))
                c.setFont(F["b"], 7.2)
                c.drawCentredString(10, y + 0.6, str(idx))
                c.setFillColor(_hex(INK))
                c.setFont(F["r"], 9.0)
                for ln in lines:
                    c.drawString(24, y, ln)
                    y -= line_h
                y -= item_gap

    class ModuleSummary(Flowable):
        """Compact module roll-up for leadership (name + findings + key signal)."""

        ROW_H = 16.0
        TOP_PAD = 12.0
        BOTTOM_PAD = 4.0

        def __init__(self, modules: list[dict[str, str]]):
            super().__init__()
            self.modules = list(modules or [])

        def wrap(self, aw, ah):
            self.width = aw
            # Match draw(): top pad + one row per module + bottom pad.
            n = max(1, len(self.modules))
            self.height = self.TOP_PAD + n * self.ROW_H + self.BOTTOM_PAD
            return aw, self.height

        def draw(self):
            c = self.canv
            y = self.height - self.TOP_PAD
            if not self.modules:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.5)
                c.drawString(0, y, "No modules assessed yet.")
                return
            for mod in self.modules:
                c.setFillColor(_hex(INK))
                c.setFont(F["sb"], 8.5)
                c.drawString(0, y, mod.get("label", ""))
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.0)
                c.drawRightString(self.width, y, mod.get("detail", ""))
                y -= self.ROW_H

    class ScorecardStrip(Flowable):
        """Optional eight-pillar A–F strip — only drawn when pillar data exists.

        Kept compact (~40pt) so KPIs, verdict, severity, scorecard, and top risks
        can still share page 1 of the executive brief.
        """

        def __init__(self, pillars: list[dict[str, Any]]):
            super().__init__()
            self.pillars = pillars[:8]

        def wrap(self, aw, ah):
            self.width = aw
            self.height = 40 if self.pillars else 0
            return aw, self.height

        def draw(self):
            if not self.pillars:
                return
            c = self.canv
            n = len(self.pillars)
            gap = 4
            w = (self.width - gap * (n - 1)) / n
            for i, p in enumerate(self.pillars):
                x = i * (w + gap)
                grade = str(p.get("grade") or p.get("score") or "?")
                name = format_untrusted_plain(p.get("name") or p.get("pillar") or f"P{i+1}")
                c.setFillColor(_hex(SURFACE))
                c.setStrokeColor(_hex(LINE))
                c.setLineWidth(0.5)
                c.roundRect(x, 0, w, 38, 5, stroke=1, fill=1)
                c.setFillColor(_hex(ACCENT_DARK))
                c.setFont(F["b"], 12)
                c.drawCentredString(x + w / 2, 16, grade[:2])
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 5.2)
                # Prefer short labels so eight pillars fit on one row.
                short = {
                    "Maintainability": "Maintain",
                    "Scalability": "Scale",
                    "Readability": "Read",
                    "Documentation": "Docs",
                    "Technical Debt": "Debt",
                    "Complexity": "Complex",
                    "Security Hotspots": "Security",
                    "Delivery & Code Activity": "Delivery",
                }.get(name, name)
                label = short if len(short) <= 10 else short[:9] + "…"
                c.drawCentredString(x + w / 2, 5, label)

    return {
        "KPICards": KPICards,
        "SeverityBreakdown": SeverityBreakdown,
        "SectionTitle": SectionTitle,
        "CTABox": CTABox,
        "GradeVerdict": GradeVerdict,
        "TopRiskCards": TopRiskCards,
        "PriorityActions": PriorityActions,
        "ModuleSummary": ModuleSummary,
        "ScorecardStrip": ScorecardStrip,
    }


def _draw_background(c):
    c.saveState()
    c.setFillColor(_hex(BG))
    c.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)
    c.restoreState()


def _draw_footer(c, page_num: int, page_count: int | None):
    F = _fonts()
    c.saveState()
    c.setStrokeColor(_hex(LINE))
    c.setLineWidth(0.6)
    c.line(MARGIN_X, FOOTER_Y + 14, PAGE_W - MARGIN_X, FOOTER_Y + 14)
    logo = _logo("dark")
    x = MARGIN_X
    if logo:
        lw = 24
        lh = lw * LOGO_RATIO
        c.drawImage(str(logo), x, FOOTER_Y - lh / 2 + 2.5, lw, lh, mask="auto")
        x += lw + 8
    c.setFillColor(_hex(MUTED))
    c.setFont(F["r"], 7.2)
    c.drawString(x, FOOTER_Y, "Prepared by OneSeven Tech  ·  oneseventech.com  ·  Strictly Confidential")
    c.setFont(F["m"], 7.2)
    label = f"Page {page_num} of {page_count}" if page_count else f"Page {page_num}"
    c.drawRightString(PAGE_W - MARGIN_X, FOOTER_Y, label)
    c.restoreState()


def _draw_cover_header(c, rep: dict[str, Any]):
    F = _fonts()
    hh = 206
    top = PAGE_H
    c.saveState()
    c.setFillColor(_hex(DARK))
    c.rect(0, top - hh, PAGE_W, hh, stroke=0, fill=1)
    c.saveState()
    clip = c.beginPath()
    clip.rect(0, top - hh, PAGE_W, hh)
    c.clipPath(clip, stroke=0, fill=0)
    c.setFillColor(_hex("#121214"))
    c.circle(PAGE_W - 40, top - 20, 150, stroke=0, fill=1)
    c.setFillColor(_hex("#1A1A1E"))
    c.circle(PAGE_W + 10, top - 150, 80, stroke=0, fill=1)
    c.restoreState()
    c.setFillColor(_hex(ACCENT))
    c.rect(0, top - hh - 4, PAGE_W, 4, stroke=0, fill=1)

    logo = _logo("white")
    if logo:
        lw = 62
        lh = lw * LOGO_RATIO
        c.drawImage(str(logo), MARGIN_X, top - 34 - lh, lw, lh, mask="auto")
    else:
        c.setFillColor(_hex(WHITE))
        c.setFont(F["b"], 18)
        c.drawString(MARGIN_X, top - 56, "ost")
    c.setFillColor(_hex(ACCENT_SOFT))
    c.setFont(F["sb"], 7.4)
    c.drawRightString(
        PAGE_W - MARGIN_X,
        top - 48,
        "CODEBASE DIAGNOSTICS   ·   EXECUTIVE BRIEF",
        charSpace=1.0,
    )

    c.setFillColor(_hex(MINT))
    c.rect(MARGIN_X, top - 92, 26, 3, stroke=0, fill=1)
    c.setFillColor(_hex(WHITE))
    c.setFont(F["b"], 24)
    c.drawString(MARGIN_X, top - 118, "Codebase Risk & Delivery")
    c.drawString(MARGIN_X, top - 146, "Executive Brief")

    repo = format_untrusted_plain(rep.get("repository") or "n/a") or "n/a"
    ref = format_untrusted_plain(rep.get("ref") or "n/a") or "n/a"
    meta = [
        ("REPOSITORY", repo[:42]),
        ("SCAN DATE", _fmt_date(rep.get("generated_at"))),
        ("REF", ref[:28]),
        ("MODULES RUN", f"{len(rep.get('tools_run') or [])} modules"),
    ]
    y_lab, y_val = top - 176, top - 190
    x = MARGIN_X
    for lab, val in meta:
        c.setFillColor(_hex(ACCENT_SOFT))
        c.setFont(F["sb"], 6.4)
        c.drawString(x, y_lab, lab, charSpace=0.7)
        c.setFillColor(_hex(WHITE))
        c.setFont(F["sb"], 9.5)
        c.drawString(x, y_val, val)
        x += max(122, c.stringWidth(val, F["sb"], 9.5) + 30)
    c.restoreState()


def _draw_inner_header(c, rep: dict[str, Any]):
    F = _fonts()
    c.saveState()
    logo = _logo("dark")
    y = PAGE_H - 40
    x = MARGIN_X
    if logo:
        lw = 30
        lh = lw * LOGO_RATIO
        c.drawImage(str(logo), x, y - lh / 2 + 3, lw, lh, mask="auto")
        x += lw + 10
    c.setFillColor(_hex(INK))
    c.setFont(F["sb"], 8.2)
    c.drawString(x, y, "Codebase Risk & Delivery  ·  Executive Brief")
    c.setFillColor(_hex(MUTED))
    c.setFont(F["r"], 7.6)
    repo = format_untrusted_plain(rep.get("repository") or "n/a") or "n/a"
    c.drawRightString(PAGE_W - MARGIN_X, y, repo[:40])
    c.setStrokeColor(_hex(LINE))
    c.setLineWidth(0.6)
    c.line(MARGIN_X, y - 12, PAGE_W - MARGIN_X, y - 12)
    c.setFillColor(_hex(ACCENT))
    c.rect(MARGIN_X, y - 13, 40, 2, stroke=0, fill=1)
    c.restoreState()


def _leadership_module_signal(key: str, value: Any) -> str:
    """Plain-English module signal for leadership (never raw snake_case keys)."""
    score_labels = {
        "health_score": "Health score",
        "debt_score": "Debt score",
        "qa_maturity_score": "QA maturity",
        "plugin_readiness_score": "Plugin readiness",
    }
    if key in score_labels:
        try:
            num = int(round(float(value)))
        except (TypeError, ValueError):
            num = value
        return f"{score_labels[key]} {num}/100"
    if key.endswith("_score"):
        label = key[: -len("_score")].replace("_", " ").strip().capitalize()
        try:
            num = int(round(float(value)))
        except (TypeError, ValueError):
            return f"{label} {value}"
        return f"{label} {num}/100"
    if key == "primary_language":
        return f"Primary language {format_untrusted_plain(str(value))}"
    if key == "decision":
        return f"Decision: {format_untrusted_plain(str(value))}"
    nice = key.replace("_", " ").strip().capitalize()
    return f"{nice} {format_untrusted_plain(str(value))}"


def _module_rows(rep: dict[str, Any]) -> list[dict[str, str]]:
    """One summary row per module that actually ran (tools_run), not a subset."""
    from .report import MODULE_LABELS

    modules = rep.get("modules") or {}
    tools_run = [str(t) for t in (rep.get("tools_run") or []) if t]
    if not tools_run:
        tools_run = [str(k) for k in modules.keys()]
    tools_set = set(tools_run)
    # Known tools first (stable MODULE_LABELS order), then any extras in tools_run.
    ordered: list[str] = [key for key in MODULE_LABELS if key in tools_set]
    ordered.extend(key for key in tools_run if key not in MODULE_LABELS)

    rows: list[dict[str, str]] = []
    for key in ordered:
        mod = modules.get(key) or {}
        label = MODULE_LABELS.get(key) or key.replace("_", " ").strip().title()
        summary = mod.get("summary") or {}
        signal = None
        for sk in (
            "health_score",
            "debt_score",
            "qa_maturity_score",
            "decision",
            "plugin_readiness_score",
            "primary_language",
        ):
            if sk in summary and summary[sk] is not None:
                signal = _leadership_module_signal(sk, summary[sk])
                break
        if signal is None:
            for sk, sv in summary.items():
                if str(sk).endswith("_score") and sv is not None:
                    signal = _leadership_module_signal(str(sk), sv)
                    break
        try:
            n = int(mod.get("findings_count", 0) or 0)
        except (TypeError, ValueError):
            n = 0
        finding_word = "finding" if n == 1 else "findings"
        detail = f"{n} {finding_word}"
        if signal:
            detail = f"{detail}  ·  {signal}"
        rows.append({"label": label, "detail": detail, "tool": key})
    return rows


def build_pdf(rep: dict[str, Any], link: str, path: Path) -> None:
    """Render the OneSeven Tech branded 1–2 page executive brief for leadership."""
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfgen import canvas as pdfcanvas
    from reportlab.platypus import (
        BaseDocTemplate,
        CondPageBreak,
        Frame,
        KeepTogether,
        NextPageTemplate,
        PageTemplate,
        Paragraph,
        Spacer,
    )

    F = _fonts()
    fl = _make_flowables()
    findings = list(rep.get("findings") or [])
    counts = dict(rep.get("severity_counts") or {})
    total = sum(int(counts.get(s, 0) or 0) for s in SEV_ORDER) or len(findings)
    crit_high = int(counts.get("critical", 0) or 0) + int(counts.get("high", 0) or 0)
    incomplete = _incomplete_scan_plain(rep)
    modules_run = len(rep.get("tools_run") or [])

    # Optional scorecard may override the letter grade.
    scorecard = rep.get("scorecard") if isinstance(rep.get("scorecard"), dict) else {}
    if scorecard.get("overall_grade"):
        counts["_explicit_grade"] = {
            "grade": str(scorecard["overall_grade"]),
            "label": str(scorecard.get("overall_label") or "Scorecard grade"),
            "color": str(scorecard.get("overall_color") or ACCENT_DARK),
            "blurb": str(scorecard.get("overall_blurb") or ""),
        }
    grade = _risk_grade(counts, incomplete=bool(incomplete))
    if rep.get("overall_grade") and not scorecard.get("overall_grade"):
        grade = {
            "grade": str(rep["overall_grade"]),
            "label": str(rep.get("overall_label") or grade.get("label") or "Overall grade"),
            "color": str(rep.get("overall_color") or grade.get("color") or ACCENT_DARK),
            "blurb": str(rep.get("overall_blurb") or grade.get("blurb") or ""),
        }
    verdict = rep.get("verdict") or _headline_verdict(rep, grade)
    risks = _top_risks(findings, limit=5)
    actions = _priority_actions(rep, findings, limit=5)
    pillars = _scorecard_pillars(rep)
    module_rows = _module_rows(rep)

    cards = [
        {
            "label": "Overall grade",
            "value": str(grade.get("grade") or "?"),
            "sub": grade.get("label") or "Risk grade",
            "accent": grade.get("color") or ACCENT,
            "value_color": grade.get("color") or INK,
        },
        {
            "label": "Critical & high",
            "value": str(crit_high),
            "sub": f"{counts.get('critical', 0)} critical · {counts.get('high', 0)} high",
            "accent": "#E5484D",
            "value_color": "#B42318" if crit_high else INK,
        },
        {
            "label": "Modules assessed",
            "value": str(modules_run),
            "sub": "Diagnostic modules in this session",
            "accent": ACCENT,
        },
        {
            "label": "Total findings",
            "value": str(total),
            "sub": "Across all completed checks",
            "accent": ACCENT,
        },
    ]

    body = ParagraphStyle("body", fontName=F["r"], fontSize=8.4, leading=11.8, textColor=_hex(BODY))
    disc = ParagraphStyle("disc", parent=body, fontSize=7.0, leading=9.4, textColor=_hex(MUTED))

    doc = BaseDocTemplate(
        str(path),
        pagesize=(PAGE_W, PAGE_H),
        title="Codebase Risk & Delivery Executive Brief",
        author="OneSeven Tech",
        subject="Executive codebase diagnostics brief for leadership",
        creator="OneSeven Tech Codebase Diagnostics MCP",
    )
    bottom = FOOTER_Y + 28
    cover_top = 206 + 4 + 18
    frame_cover = Frame(
        MARGIN_X,
        bottom,
        CONTENT_W,
        PAGE_H - cover_top - bottom,
        id="cover",
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
    )
    inner_top = 68
    frame_inner = Frame(
        MARGIN_X,
        bottom,
        CONTENT_W,
        PAGE_H - inner_top - bottom,
        id="inner",
        leftPadding=0,
        rightPadding=0,
        topPadding=0,
        bottomPadding=0,
    )
    doc.addPageTemplates(
        [
            PageTemplate(
                id="cover",
                frames=[frame_cover],
                onPage=lambda c, d: (_draw_background(c), _draw_cover_header(c, rep)),
            ),
            PageTemplate(
                id="inner",
                frames=[frame_inner],
                onPage=lambda c, d: (_draw_background(c), _draw_inner_header(c, rep)),
            ),
        ]
    )

    story: list[Any] = [NextPageTemplate("inner")]
    # Compact page-1 stack: KPIs → verdict → [scorecard] → severity → top risks.
    # When the optional eight-pillar strip is present, tighten the stack so
    # top risks still land on page 1 with the scorecard.
    tight = bool(pillars)
    if tight:
        story.append(fl["KPICards"](cards, height=90))
    else:
        story.append(fl["KPICards"](cards, height=94))
    story.append(Spacer(1, 4 if tight else 8))
    story.append(fl["GradeVerdict"](grade, str(verdict), height=54 if tight else 64))
    story.append(Spacer(1, 4 if tight else 8))

    # Optional scorecard strip (eight-pillar A–F) — skipped when empty.
    if pillars:
        story.append(
            fl["SectionTitle"](
                "Engineering scorecard",
                "CodeOps eight-pillar A–F grades.",
            )
        )
        story.append(Spacer(1, 2))
        story.append(fl["ScorecardStrip"](pillars))
        story.append(Spacer(1, 3))

    story.append(
        fl["SectionTitle"](
            "Severity snapshot",
            "Distribution of codebase health, debt, QA, and delivery findings.",
        )
    )
    story.append(Spacer(1, 2 if tight else 3))
    story.append(fl["SeverityBreakdown"](counts, height=34 if tight else 40))
    story.append(Spacer(1, 2 if tight else 4))
    if incomplete:
        notice = incomplete
        if not findings:
            notice = (
                f"Scan incomplete — {incomplete[0].lower() + incomplete[1:]} "
                "Do not treat this repository as clean."
            )
        story.append(Paragraph(format_untrusted_for_html(notice), body))
        story.append(Spacer(1, 3 if tight else 4))
    elif not findings:
        story.append(Paragraph("The read-only scan identified no findings.", body))
        story.append(Spacer(1, 3 if tight else 4))
    # Untrusted GitHub text is still sanitized via format_untrusted_* helpers;
    # do not print a customer-facing untrusted-data disclaimer in the leadership brief.

    top_n = 3 if tight else 4
    story.append(
        KeepTogether(
            [
                fl["SectionTitle"](
                    "Top risks for leadership",
                    "Plain-English risks with business impact. Full technical detail stays in Markdown.",
                ),
                Spacer(1, 2 if tight else 4),
                fl["TopRiskCards"](risks[:top_n]),
            ]
        )
    )
    story.append(Spacer(1, 8))

    if module_rows:
        story.append(
            KeepTogether(
                [
                    fl["SectionTitle"](
                        "Summary by module",
                        "What each diagnostic module surfaced for this repository.",
                    ),
                    Spacer(1, 3),
                    fl["ModuleSummary"](module_rows),
                ]
            )
        )
        story.append(Spacer(1, 8))

    headline = "Need help fixing these gaps?" if findings or crit_high else "Want a deeper codebase review?"
    # Cap at 5; keep actions together, then flow the CTA below (or onto the next
    # page) — never KeepTogether actions+CTA, which hid a height-underrun overlap.
    story.append(
        KeepTogether(
            [
                fl["SectionTitle"](
                    "Priority actions",
                    "What to ask the team to do first — sequenced by business risk.",
                ),
                Spacer(1, 4),
                fl["PriorityActions"](actions[:5]),
            ]
        )
    )
    story.append(Spacer(1, 12))
    cta_block_h = 124 + 4 + 28  # CTABox default + spacer + disclaimer lines
    story.append(CondPageBreak(cta_block_h))
    story.append(
        KeepTogether(
            [
                fl["CTABox"](link, headline),
                Spacer(1, 4),
                Paragraph(
                    "Prepared by OneSeven Tech for leadership sharing. This assessment used "
                    "read-only GitHub access and did not change any repository contents. "
                    "Book a call: https://www.oneseventech.com/book-a-call",
                    disc,
                ),
            ]
        )
    )

    class NumberedCanvas(pdfcanvas.Canvas):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._saved = []

        def showPage(self):
            self._saved.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            n = len(self._saved)
            for st in self._saved:
                self.__dict__.update(st)
                _draw_footer(self, self._pageNumber, n)
                super().showPage()
            super().save()

    doc.build(story, canvasmaker=NumberedCanvas)
