"""OneSeven Tech branded Codebase executive brief PDF (ReportLab).

Keeps the AWS Diagnostics executive brief visual system (Inter, deck colors,
cover header, inner header, footer, CTA) and organizes the Codebase brief as:

- Page 1: hero grade + verdict, three KPI tiles, engineering scorecard table
- Page 2: severity snapshot and top risks
- Page 3 (or the rest of page 2 when it fits): priority actions, module summary, CTA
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

# One spacing scale for the brief.
SPACE_XS = 4.0
SPACE_SM = 8.0
SPACE_MD = 12.0
SPACE_LG = 16.0
SPACE_XL = 24.0

PILLAR_DISPLAY_NAMES = {
    "maintainability": "Maintainability",
    "scalability": "Scalability",
    "readability": "Readability",
    "documentation": "Documentation",
    "technical_debt": "Technical debt",
    "complexity": "Complexity",
    "security_hotspots": "Security hotspots",
    "delivery_code_activity": "Delivery & code activity",
    "Maintainability": "Maintainability",
    "Scalability": "Scalability",
    "Readability": "Readability",
    "Documentation": "Documentation",
    "Technical Debt": "Technical debt",
    "Complexity": "Complexity",
    "Security Hotspots": "Security hotspots",
    "Delivery & Code Activity": "Delivery & code activity",
}

PILLAR_WHY = {
    "maintainability": "How safely the team can change this code.",
    "scalability": "Headroom and packaging as the product grows.",
    "readability": "Whether people can find and follow the code.",
    "documentation": "README, docs, and security-policy signals.",
    "technical_debt": "Deferred work that slows every change.",
    "complexity": "Modules that are costly to change or easy to break.",
    "security_hotspots": "Licenses, secret patterns, and dependency pins.",
    "delivery_code_activity": "Cycle time, releases, and recent activity.",
}

GRADE_COLORS = {
    "A": "#1FB89A",
    "B": ACCENT_DARK,
    "C": "#C48A12",
    "D": "#E07A2F",
    "F": "#D92D20",
}

GRADE_CHIP = {
    "A": ("#067647", "#D1FADF"),
    "B": (ACCENT_DARK, "#E8EBFF"),
    "C": ("#854A0E", "#FEF0C7"),
    "D": ("#B93815", "#FFE6D5"),
    "F": ("#B42318", "#FEE4E2"),
}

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
    warnings = rep.get("warnings") if isinstance(rep.get("warnings"), list) else []
    warn_n = len(warnings)
    partial = bool(rep.get("partial"))
    if n <= 0 and warn_n <= 0 and not partial:
        return None
    if n > 0:
        unit = "error" if n == 1 else "errors"
        msg = f"Some checks could not be completed ({n} {unit})."
        truncated = bool(rep.get("errors_truncated")) or (
            isinstance(rep.get("errors"), list) and n > len(rep.get("errors") or [])
        )
        if truncated:
            msg += " Error list shortened."
        return msg
    if warn_n > 0:
        unit = "warning" if warn_n == 1 else "warnings"
        return f"Some checks completed only partially ({warn_n} {unit})."
    return "Some checks completed only partially (fetch warnings)."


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


_SNAKE_RE = re.compile(r"\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)\b")


def _plain_leadership_text(text: str) -> str:
    """Strip internal jargon and raw keys from customer-facing scorecard copy."""
    cleaned = format_untrusted_plain(text or "")
    cleaned = re.sub(r"(?i)codeops", "engineering", cleaned)
    cleaned = _SNAKE_RE.sub(lambda m: m.group(1).replace("_", " "), cleaned)
    return re.sub(r"\s{2,}", " ", cleaned).strip()


def _pillar_display_name(pillar: dict[str, Any]) -> str:
    pid = str(pillar.get("id") or "")
    name = str(pillar.get("name") or pillar.get("pillar") or "")
    return (
        PILLAR_DISPLAY_NAMES.get(pid)
        or PILLAR_DISPLAY_NAMES.get(name)
        or _plain_leadership_text(name)
        or "Pillar"
    )


def _pillar_key(pillar: dict[str, Any]) -> str:
    pid = str(pillar.get("id") or "").strip()
    if pid:
        return pid
    name = str(pillar.get("name") or pillar.get("pillar") or "")
    for key, label in PILLAR_DISPLAY_NAMES.items():
        if "_" in key and label.lower() == name.lower():
            return key
    return name.lower().replace(" ", "_").replace("&", "").replace("__", "_")


def _pillar_assessed(pillar: dict[str, Any]) -> bool:
    if pillar.get("assessed") is False:
        return False
    grade = str(pillar.get("grade") or "").strip()
    if grade in {"", "—", "-", "n/a", "N/A", "?"}:
        return False
    return pillar.get("score") is not None or grade in GRADE_COLORS


def _format_score(score: Any) -> str:
    if score is None or score == "":
        return "—"
    try:
        num = float(score)
    except (TypeError, ValueError):
        return "—"
    if abs(num - round(num)) < 0.05:
        return f"{int(round(num))}/100"
    return f"{num:.1f}/100"


def _leadership_pillar_why(pillar: dict[str, Any], *, assessed: bool) -> str:
    key = _pillar_key(pillar)
    if assessed:
        canned = PILLAR_WHY.get(key)
        if canned:
            return canned
        why = _plain_leadership_text(str(pillar.get("why") or ""))
        return why or "Assessed from the completed diagnostic checks."
    reason = _plain_leadership_text(str(pillar.get("reason") or pillar.get("why") or ""))
    lowered = reason.lower()
    if "documentation" in lowered:
        return "Documentation signals were unavailable."
    if "dora" in lowered or "cycle time" in lowered or "delivery" in lowered:
        return "Delivery metrics were unavailable."
    if not reason:
        return "Required checks were not completed for this pillar."
    if "unavailable" in lowered or "not run" in lowered or "not assessed" in lowered:
        return reason[0].upper() + reason[1:]
    return reason


def prepared_scorecard_rows(rep: dict[str, Any]) -> list[dict[str, Any]]:
    """Scorecard rows for the PDF: worst assessed first, not-assessed last."""
    rows: list[dict[str, Any]] = []
    for pillar in _scorecard_pillars(rep):
        assessed = _pillar_assessed(pillar)
        score = pillar.get("score") if assessed else None
        try:
            score_num = float(score) if score is not None else None
        except (TypeError, ValueError):
            score_num = None
            assessed = False
        grade = str(pillar.get("grade") or "—") if assessed else "—"
        rows.append(
            {
                "id": _pillar_key(pillar),
                "name": _pillar_display_name(pillar),
                "grade": grade if assessed else "—",
                "score": score_num,
                "score_label": _format_score(score_num) if assessed else "—",
                "why": _leadership_pillar_why(pillar, assessed=assessed),
                "assessed": assessed,
            }
        )
    assessed_rows = sorted(
        [r for r in rows if r["assessed"]],
        key=lambda r: (float(r["score"] if r["score"] is not None else 999), r["name"]),
    )
    missing = [r for r in rows if not r["assessed"]]
    return assessed_rows + missing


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
            self.height = max(float(self.height), 88.0)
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

    class GradeHero(Flowable):
        """One hero row: grade tile (letter, score, Engineering grade) + verdict."""

        TILE = 88.0
        PAD = 12.0
        VERDICT_SIZE = 12.0
        VERDICT_LEADING = 15.0
        CONTEXT_SIZE = 8.0

        def __init__(
            self,
            grade: dict[str, str],
            verdict: str,
            context: str,
            score_label: str,
        ):
            super().__init__()
            self.grade = grade
            self.verdict = verdict
            self.context = context
            self.score_label = score_label
            self.height = self.TILE + 2 * self.PAD

        def _layout(self, width: float):
            text_x = self.PAD + self.TILE + SPACE_LG
            text_w = max(80.0, width - text_x - self.PAD)
            lines = _wrap(self.verdict, F["b"], self.VERDICT_SIZE, text_w)[:3]
            context = _wrap(self.context, F["r"], self.CONTEXT_SIZE, text_w)[:1]
            text_h = (
                len(lines) * self.VERDICT_LEADING
                + SPACE_SM
                + (self.CONTEXT_SIZE + 2 if context and context[0] else 0)
            )
            height = max(self.TILE + 2 * self.PAD, text_h + 2 * self.PAD)
            return lines, context, text_x, height

        def wrap(self, aw, ah):
            self.width = aw
            self.lines, self.context_lines, self.text_x, self.height = self._layout(aw)
            return aw, self.height

        def draw(self):
            c = self.canv
            w, h = self.width, self.height
            c.setFillColor(_hex(SURFACE))
            c.setStrokeColor(_hex(LINE))
            c.setLineWidth(0.6)
            c.roundRect(0, 0, w, h, 10, stroke=1, fill=1)

            tile_x = self.PAD
            tile_y = (h - self.TILE) / 2
            letter = str(self.grade.get("grade") or "?")
            color = self.grade.get("color") or GRADE_COLORS.get(letter, ACCENT)
            c.setFillColor(_hex(color))
            c.roundRect(tile_x, tile_y, self.TILE, self.TILE, 12, stroke=0, fill=1)
            c.setFillColor(_hex(WHITE))
            c.setFont(F["b"], 32 if len(letter) == 1 else 22)
            c.drawCentredString(tile_x + self.TILE / 2, tile_y + 42, letter)
            c.setFont(F["sb"], 8.6)
            c.drawCentredString(tile_x + self.TILE / 2, tile_y + 26, self.score_label)
            c.setFont(F["sb"], 5.8)
            c.drawCentredString(
                tile_x + self.TILE / 2,
                tile_y + 13,
                "ENGINEERING GRADE",
                charSpace=0.3,
            )

            x = self.text_x
            y = h - self.PAD - self.VERDICT_SIZE
            c.setFillColor(_hex(INK))
            c.setFont(F["b"], self.VERDICT_SIZE)
            for ln in self.lines:
                c.drawString(x, y, ln)
                y -= self.VERDICT_LEADING
            if self.context_lines and self.context_lines[0]:
                y -= SPACE_XS
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], self.CONTEXT_SIZE)
                c.drawString(x, y, self.context_lines[0])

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
                h += 18 + len(t_lines) * 12 + len(i_lines) * 10 + 14
            return rows, max(h, 28)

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
                block = 18 + len(t_lines) * 12 + len(i_lines) * 10 + 10
                y -= block
                c.setFillColor(_hex(SURFACE))
                c.setStrokeColor(_hex(LINE))
                c.setLineWidth(0.5)
                c.roundRect(0, y, self.width, block - 6, 8, stroke=1, fill=1)
                sev = r["severity"] if r["severity"] in SEVERITY_STYLE else "info"
                st = SEVERITY_STYLE[sev]
                label = st["label"].upper()
                c.setFont(F["b"], 6.2)
                tw = c.stringWidth(label, F["b"], 6.2) + 0.3 * len(label)
                pw = tw + 12
                c.setFillColor(_hex(st["bg"]))
                c.roundRect(10, y + block - 26, pw, 13, 6.5, stroke=0, fill=1)
                c.setFillColor(_hex(st["fg"]))
                c.drawString(16, y + block - 22.1, label, charSpace=0.3)
                tx = 10 + max(pw, 66) + 10
                ty = y + block - 24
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

        ROW_H = 22.0
        TOP_PAD = 10.0
        BOTTOM_PAD = 6.0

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
            for i, mod in enumerate(self.modules):
                row_bottom = y - self.ROW_H + 6
                if i % 2 == 0:
                    c.setFillColor(_hex(SURFACE))
                    c.roundRect(0, row_bottom, self.width, self.ROW_H - 2, 6, stroke=0, fill=1)
                c.setFillColor(_hex(INK))
                c.setFont(F["sb"], 8.5)
                c.drawString(10, y - 8, mod.get("label", ""))
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.0)
                c.drawRightString(self.width - 10, y - 8, mod.get("detail", ""))
                y -= self.ROW_H

    class ScorecardTable(Flowable):
        """Eight-pillar table: name, grade chip, score, bar, one-line why."""

        HEADER_H = 16.0
        ROW_H = 24.0
        NAME_W = 138.0
        CHIP_W = 36.0
        SCORE_W = 58.0
        BAR_W = 62.0

        def __init__(self, rows: list[dict[str, Any]]):
            super().__init__()
            self.rows = list(rows or [])[:8]

        def wrap(self, aw, ah):
            self.width = aw
            n = max(1, len(self.rows))
            self.height = self.HEADER_H + n * self.ROW_H
            return aw, self.height

        def draw(self):
            c = self.canv
            w, h = self.width, self.height
            c.setFillColor(_hex(SURFACE))
            c.setStrokeColor(_hex(LINE))
            c.setLineWidth(0.6)
            c.roundRect(0, 0, w, h, 8, stroke=1, fill=1)

            y = h - self.HEADER_H
            c.setFillColor(_hex(SURFACE_2))
            c.rect(1, y, w - 2, self.HEADER_H - 1, stroke=0, fill=1)
            c.setFillColor(_hex(MUTED))
            c.setFont(F["sb"], 6.4)
            why_x = 10 + self.NAME_W + self.CHIP_W + self.SCORE_W + self.BAR_W + 10
            c.drawString(10, y + 6, "PILLAR", charSpace=0.4)
            c.drawString(10 + self.NAME_W, y + 6, "GRADE", charSpace=0.4)
            c.drawString(10 + self.NAME_W + self.CHIP_W, y + 6, "SCORE", charSpace=0.4)
            c.drawString(10 + self.NAME_W + self.CHIP_W + self.SCORE_W, y + 6, "", charSpace=0.4)
            c.drawString(why_x, y + 6, "WHY", charSpace=0.4)

            if not self.rows:
                c.setFillColor(_hex(MUTED))
                c.setFont(F["r"], 8.0)
                c.drawString(10, self.ROW_H / 2 - 2, "No pillar scores in this scan.")
                return

            for i, row in enumerate(self.rows):
                row_top = h - self.HEADER_H - i * self.ROW_H
                row_y = row_top - self.ROW_H
                assessed = bool(row.get("assessed"))
                if i % 2 == 1:
                    c.setFillColor(_hex("#FBFBFC" if assessed else "#F4F5F7"))
                    c.rect(1, row_y, w - 2, self.ROW_H, stroke=0, fill=1)
                elif not assessed:
                    c.setFillColor(_hex("#F4F5F7"))
                    c.rect(1, row_y, w - 2, self.ROW_H, stroke=0, fill=1)
                c.setStrokeColor(_hex(LINE))
                c.setLineWidth(0.4)
                c.line(8, row_y, w - 8, row_y)

                ink = INK if assessed else MUTED
                muted = MUTED
                baseline = row_y + 9
                c.setFillColor(_hex(ink))
                c.setFont(F["sb"], 8.0)
                name = str(row.get("name") or "Pillar")
                c.drawString(10, baseline, name)

                grade = str(row.get("grade") or "—")
                chip_x = 10 + self.NAME_W
                chip_y = row_y + 6
                if assessed and grade in GRADE_CHIP:
                    fg, bg = GRADE_CHIP[grade]
                    c.setFillColor(_hex(bg))
                    c.roundRect(chip_x, chip_y, 22, 14, 7, stroke=0, fill=1)
                    c.setFillColor(_hex(fg))
                    c.setFont(F["b"], 8.0)
                    c.drawCentredString(chip_x + 11, chip_y + 3.5, grade)
                else:
                    c.setFillColor(_hex("#E4E7EC"))
                    c.roundRect(chip_x, chip_y, 22, 14, 7, stroke=0, fill=1)
                    c.setFillColor(_hex(MUTED))
                    c.setFont(F["sb"], 7.0)
                    c.drawCentredString(chip_x + 11, chip_y + 4, "—")

                c.setFillColor(_hex(ink))
                c.setFont(F["m"], 7.6)
                c.drawString(10 + self.NAME_W + self.CHIP_W, baseline, str(row.get("score_label") or "—"))

                bar_x = 10 + self.NAME_W + self.CHIP_W + self.SCORE_W
                bar_y = row_y + 10
                bar_h = 6
                c.setFillColor(_hex("#E5E7EB"))
                c.roundRect(bar_x, bar_y, self.BAR_W, bar_h, 3, stroke=0, fill=1)
                if assessed and row.get("score") is not None:
                    fill_w = max(3.0, self.BAR_W * max(0.0, min(100.0, float(row["score"]))) / 100.0)
                    c.setFillColor(_hex(GRADE_COLORS.get(grade, ACCENT)))
                    c.roundRect(bar_x, bar_y, fill_w, bar_h, 3, stroke=0, fill=1)

                why = str(row.get("why") or "")
                if not assessed and not why.lower().startswith("not assessed"):
                    why = f"Not assessed — {why}" if why else "Not assessed"
                c.setFillColor(_hex(muted))
                c.setFont(F["r"], 7.0)
                max_why = w - why_x - 10
                wrapped = _wrap(why, F["r"], 7.0, max_why) or [""]
                line = wrapped[0]
                if len(wrapped) > 1 or c.stringWidth(line, F["r"], 7.0) > max_why:
                    while line and c.stringWidth(line + "…", F["r"], 7.0) > max_why:
                        line = line[:-1]
                    line = line.rstrip(" ,;.") + "…"
                c.drawString(why_x, baseline, line)

    return {
        "KPICards": KPICards,
        "SeverityBreakdown": SeverityBreakdown,
        "SectionTitle": SectionTitle,
        "CTABox": CTABox,
        "GradeHero": GradeHero,
        "TopRiskCards": TopRiskCards,
        "PriorityActions": PriorityActions,
        "ModuleSummary": ModuleSummary,
        "ScorecardTable": ScorecardTable,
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
    """Render the OneSeven Tech branded executive brief for leadership."""
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfgen import canvas as pdfcanvas
    from reportlab.platypus import (
        BaseDocTemplate,
        Frame,
        KeepTogether,
        NextPageTemplate,
        PageBreak,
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
    letter = str(grade.get("grade") or "?")
    if letter in GRADE_COLORS:
        grade["color"] = GRADE_COLORS[letter]
        if scorecard.get("overall_grade"):
            grade["label"] = f"Engineering grade {letter}"
    verdict = rep.get("verdict") or _headline_verdict(rep, grade)
    risks = _top_risks(findings, limit=5)
    actions = _priority_actions(rep, findings, limit=5)
    score_rows = prepared_scorecard_rows(rep)
    module_rows = _module_rows(rep)
    overall_score = scorecard.get("overall_score")
    if overall_score is None:
        overall_score = rep.get("overall_score")
    score_label = _format_score(overall_score) if overall_score is not None else "—"
    context = _plain_leadership_text(
        str(scorecard.get("overall_blurb") or grade.get("blurb") or grade.get("label") or "")
    )
    if context and context.lower() in str(verdict).lower():
        context = ""

    cards = [
        {
            "label": "Critical & high",
            "value": str(crit_high),
            "sub": f"{counts.get('critical', 0)} critical · {counts.get('high', 0)} high",
            "accent": "#E5484D",
            "value_color": "#B42318" if crit_high else INK,
        },
        {
            "label": "Total findings",
            "value": str(total),
            "sub": "Across all completed checks",
            "accent": ACCENT,
        },
        {
            "label": "Modules assessed",
            "value": str(modules_run),
            "sub": "Diagnostic modules in this session",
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
    # Page 1 — the verdict: hero grade, three KPIs, engineering scorecard table.
    story.append(fl["GradeHero"](grade, str(verdict), context, score_label))
    story.append(Spacer(1, SPACE_MD))
    story.append(fl["KPICards"](cards, height=90))
    story.append(Spacer(1, SPACE_MD))
    if score_rows:
        story.append(
            fl["SectionTitle"](
                "Engineering scorecard",
                "Worst pillars first, with a plain-English reason for each grade.",
            )
        )
        story.append(Spacer(1, SPACE_SM))
        story.append(fl["ScorecardTable"](score_rows))
    story.append(PageBreak())

    # Page 2 — the risks. Remaining sections flow here or onto page 3.
    story.append(
        fl["SectionTitle"](
            "Severity snapshot",
            "Distribution of codebase health, debt, QA, and delivery findings.",
        )
    )
    story.append(Spacer(1, SPACE_SM))
    story.append(fl["SeverityBreakdown"](counts, height=44))
    story.append(Spacer(1, SPACE_MD))
    if incomplete:
        notice = incomplete
        if not findings:
            notice = (
                f"Scan incomplete — {incomplete[0].lower() + incomplete[1:]} "
                "Do not treat this repository as clean."
            )
        story.append(Paragraph(format_untrusted_for_html(notice), body))
        story.append(Spacer(1, SPACE_MD))
    elif not findings:
        story.append(Paragraph("The read-only scan identified no findings.", body))
        story.append(Spacer(1, SPACE_MD))

    story.append(
        KeepTogether(
            [
                fl["SectionTitle"](
                    "Top risks for leadership",
                    "Plain-English risks with business impact. Full technical detail stays in Markdown.",
                ),
                Spacer(1, SPACE_SM),
                fl["TopRiskCards"](risks[:5]),
            ]
        )
    )
    story.append(PageBreak())

    headline = "Need help fixing these gaps?" if findings or crit_high else "Want a deeper codebase review?"
    story.append(
        KeepTogether(
            [
                fl["SectionTitle"](
                    "Priority actions",
                    "What to ask the team to do first — sequenced by business risk.",
                ),
                Spacer(1, SPACE_SM),
                fl["PriorityActions"](actions[:5]),
            ]
        )
    )
    story.append(Spacer(1, SPACE_XL))

    closing: list[Any] = []
    if module_rows:
        closing.extend(
            [
                fl["SectionTitle"](
                    "Summary by module",
                    "What each diagnostic module surfaced for this repository.",
                ),
                Spacer(1, SPACE_SM),
                fl["ModuleSummary"](module_rows),
                Spacer(1, SPACE_LG),
            ]
        )
    closing.extend(
        [
            fl["CTABox"](link, headline),
            Spacer(1, SPACE_XS),
            Paragraph(
                "Prepared by OneSeven Tech for leadership sharing. This assessment read "
                "GitHub repository data for diagnostics and did not change any repository "
                "contents. Book a call: https://www.oneseventech.com/book-a-call",
                disc,
            ),
        ]
    )
    story.append(KeepTogether(closing))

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
