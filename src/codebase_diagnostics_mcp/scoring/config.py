"""CodeOps eight-pillar weights, grade thresholds, and check definitions.

Historical calibration (manual CodeOps audits, May 2023 era):
EDvera 38/F, Maqui 71/C, Rella 71/C, Puberry 47/F, Groove 31/F.

Those audits summed ~37 weighted checks into one 0–100 score with the same
letter bands used here. This module remaps the MCP's seven read-only modules
onto eight pillars; it does not reproduce those audits bit-for-bit (source
repos and the original check sheet are not in-tree). The bands below stay
identical so an overall ~38 still grades F and ~71 still grades C.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


# Letter grades (inclusive lower bounds). F is everything below D.
GRADE_THRESHOLDS: Mapping[str, tuple[int, int]] = {
    "A": (90, 100),
    "B": (80, 89),
    "C": (70, 79),
    "D": (60, 69),
    "F": (0, 59),
}


@dataclass(frozen=True)
class CheckDef:
    """One scored signal inside a pillar."""

    id: str
    weight: float
    docstring: str


@dataclass(frozen=True)
class PillarDef:
    """A CodeOps pillar: weight among assessed pillars + internal checks."""

    id: str
    name: str
    weight: float
    docstring: str
    checks: tuple[CheckDef, ...]


# ---------------------------------------------------------------------------
# Pillar 1 — Maintainability
# ---------------------------------------------------------------------------
# Maps: audit health_score / legacy_hotspot / repo_structure;
#       debt outdated_dependencies; refactor keep_score; QA maturity signals.
PILLAR_MAINTAINABILITY = PillarDef(
    id="maintainability",
    name="Maintainability",
    weight=0.15,
    docstring=(
        "How easy the codebase is to change safely over time: structure, "
        "legacy drag, dependency hygiene, and keep-vs-rewrite pressure."
    ),
    checks=(
        CheckDef(
            id="health_score",
            weight=0.35,
            docstring="audit_codebase_health.health_score (0–100; higher is better).",
        ),
        CheckDef(
            id="legacy_drag",
            weight=0.25,
            docstring=(
                "Penalty from legacy_hotspot / repo_structure findings "
                "(fewer / lower severity → higher score)."
            ),
        ),
        CheckDef(
            id="dependency_hygiene",
            weight=0.20,
            docstring=(
                "Lockfile presence vs manifests (assess_technical_debt "
                "outdated_dependencies)."
            ),
        ),
        CheckDef(
            id="keep_pressure",
            weight=0.20,
            docstring="assess_refactor_vs_rebuild.keep_score (higher = prefer keep/refactor).",
        ),
    ),
)

# ---------------------------------------------------------------------------
# Pillar 2 — Scalability
# ---------------------------------------------------------------------------
# Maps: file_bloat, oversized modules, cloud/infra inventory, rewrite scale.
PILLAR_SCALABILITY = PillarDef(
    id="scalability",
    name="Scalability",
    weight=0.10,
    docstring=(
        "Structural headroom for growth: oversized files/modules, infra "
        "packaging signals, and scale pressure from the rewrite rubric."
    ),
    checks=(
        CheckDef(
            id="bloat_pressure",
            weight=0.40,
            docstring="Inverse of file_bloat / oversized module counts from audit + debt.",
        ),
        CheckDef(
            id="infra_packaging",
            weight=0.30,
            docstring=(
                "Cloud/infra detections from inventory_tech_stack "
                "(Docker, k8s, IaC, CI) indicate operable scale paths."
            ),
        ),
        CheckDef(
            id="scale_factor",
            weight=0.30,
            docstring="Inverse of refactor rubric 'scale' / oversized_modules pressure.",
        ),
    ),
)

# ---------------------------------------------------------------------------
# Pillar 3 — Readability
# ---------------------------------------------------------------------------
# Maps: crowded roots, legacy naming, large modules as readability proxies.
PILLAR_READABILITY = PillarDef(
    id="readability",
    name="Readability",
    weight=0.10,
    docstring=(
        "How navigable the tree and modules look: root crowding, legacy "
        "path naming, and very large source files that obscure intent."
    ),
    checks=(
        CheckDef(
            id="structure_clarity",
            weight=0.40,
            docstring="Penalty for crowded roots / missing source structure (repo_structure).",
        ),
        CheckDef(
            id="naming_clarity",
            weight=0.30,
            docstring="Inverse density of legacy_hotspot path findings.",
        ),
        CheckDef(
            id="module_size_clarity",
            weight=0.30,
            docstring="Inverse of complexity_hotspot / huge-file readability drag.",
        ),
    ),
)

# ---------------------------------------------------------------------------
# Pillar 4 — Documentation
# ---------------------------------------------------------------------------
# Maps: diligence has_readme / has_docs / architecture_context; SECURITY.md.
PILLAR_DOCUMENTATION = PillarDef(
    id="documentation",
    name="Documentation",
    weight=0.10,
    docstring=(
        "Discoverability for inheritors: README, docs/, architecture context, "
        "and security policy surfaces."
    ),
    checks=(
        CheckDef(
            id="readme",
            weight=0.40,
            docstring="README present (run_tech_due_diligence.has_readme).",
        ),
        CheckDef(
            id="docs_dir",
            weight=0.35,
            docstring="docs/ or documentation/ tree present (has_docs_dir).",
        ),
        CheckDef(
            id="security_policy",
            weight=0.25,
            docstring="SECURITY.md or equivalent security policy path present.",
        ),
    ),
)

# ---------------------------------------------------------------------------
# Pillar 5 — Technical Debt
# ---------------------------------------------------------------------------
# Maps: debt_score, TODO/FIXME density, outdated_dependencies.
PILLAR_TECHNICAL_DEBT = PillarDef(
    id="technical_debt",
    name="Technical Debt",
    weight=0.15,
    docstring=(
        "Explicit and implicit debt: TODO/FIXME/HACK density, maintenance "
        "drag score, and unpinned dependency risk."
    ),
    checks=(
        CheckDef(
            id="debt_score_inverse",
            weight=0.40,
            docstring="100 - assess_technical_debt.debt_score (drag inverted to a quality score).",
        ),
        CheckDef(
            id="todo_density",
            weight=0.40,
            docstring=(
                "TODO/FIXME/HACK/XXX/BUG markers per sampled source file; "
                "lower density → higher score."
            ),
        ),
        CheckDef(
            id="lockfile_debt",
            weight=0.20,
            docstring="Manifests without lockfiles inflate debt (same signal as hygiene).",
        ),
    ),
)

# ---------------------------------------------------------------------------
# Pillar 6 — Complexity
# ---------------------------------------------------------------------------
# Maps: complexity_hotspot, file sizes, AST/heuristic cyclomatic proxies.
PILLAR_COMPLEXITY = PillarDef(
    id="complexity",
    name="Complexity",
    weight=0.15,
    docstring=(
        "Cyclomatic/cognitive proxies and size: AST branch density for Python, "
        "regex heuristics for JS/TS, plus oversized module counts."
    ),
    checks=(
        CheckDef(
            id="hotspot_count",
            weight=0.35,
            docstring="complexity_hotspot findings / large-module count from debt.",
        ),
        CheckDef(
            id="ast_complexity",
            weight=0.40,
            docstring=(
                "Mean cyclomatic proxy over sampled source (ast for Python; "
                "control-flow regex for JS/TS). Not assessed if no samples."
            ),
        ),
        CheckDef(
            id="file_bloat_complexity",
            weight=0.25,
            docstring="file_bloat findings as a coarse complexity ceiling.",
        ),
    ),
)

# ---------------------------------------------------------------------------
# Pillar 7 — Security Hotspots
# ---------------------------------------------------------------------------
# Maps: license_risk, secret-like patterns, lockfile gaps, SECURITY.md.
PILLAR_SECURITY = PillarDef(
    id="security_hotspots",
    name="Security Hotspots",
    weight=0.10,
    docstring=(
        "Lightweight security/liability surfaces: license risk, secret-like "
        "literals in sampled files, dependency pin gaps, missing security policy."
    ),
    checks=(
        CheckDef(
            id="license_risk",
            weight=0.30,
            docstring="Missing or copyleft SPDX license (diligence license_risk).",
        ),
        CheckDef(
            id="secret_hotspots",
            weight=0.35,
            docstring=(
                "Secret-like / dangerous-pattern hits in sampled source "
                "(API keys, passwords, shell=True, eval). Not assessed if unscanned."
            ),
        ),
        CheckDef(
            id="dependency_pins",
            weight=0.20,
            docstring="Lockfile gap as supply-chain hotspot.",
        ),
        CheckDef(
            id="security_md",
            weight=0.15,
            docstring="SECURITY.md / security policy present.",
        ),
    ),
)

# ---------------------------------------------------------------------------
# Pillar 8 — Delivery & Code Activity
# ---------------------------------------------------------------------------
# Maps: DORA module (cycle time, review lag, deploy frequency, bus factor)
# plus optional local git file churn. Excluded entirely when GitHub delivery
# signals and local git are both unavailable (never scored as zero).
PILLAR_DELIVERY = PillarDef(
    id="delivery_code_activity",
    name="Delivery & Code Activity",
    weight=0.15,
    docstring=(
        "DORA-style velocity from the GitHub API when available: PR cycle time, "
        "review cadence, deploy frequency, bus factor; plus local git file churn "
        "when a checkout is present."
    ),
    checks=(
        CheckDef(
            id="cycle_time",
            weight=0.25,
            docstring="Average PR merge cycle hours (measure_dora_velocity).",
        ),
        CheckDef(
            id="review_cadence",
            weight=0.15,
            docstring="Average review lag hours (time-to-first-update proxy).",
        ),
        CheckDef(
            id="deploy_frequency",
            weight=0.20,
            docstring="Releases-per-month proxy over the last 90 days.",
        ),
        CheckDef(
            id="bus_factor",
            weight=0.25,
            docstring="Contributor concentration / bus_factor_half_contributions.",
        ),
        CheckDef(
            id="file_churn",
            weight=0.15,
            docstring=(
                "Local git history file-churn concentration. Not assessed without "
                "a readable .git directory (never invents churn from the network)."
            ),
        ),
    ),
)


PILLARS: tuple[PillarDef, ...] = (
    PILLAR_MAINTAINABILITY,
    PILLAR_SCALABILITY,
    PILLAR_READABILITY,
    PILLAR_DOCUMENTATION,
    PILLAR_TECHNICAL_DEBT,
    PILLAR_COMPLEXITY,
    PILLAR_SECURITY,
    PILLAR_DELIVERY,
)

PILLAR_WEIGHTS: Mapping[str, float] = {p.id: p.weight for p in PILLARS}

# Severity → quality penalty points when aggregating finding-based checks.
SEVERITY_PENALTY = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 1,
}

# Soft caps so a flood of low findings cannot zero a pillar by itself.
FINDING_PENALTY_CAP = 80

# TODO density: score 100 at 0/file, approaches 0 near this per-file average.
TODO_DENSITY_ZERO_AT = 8.0

# Cyclomatic proxy: score 100 at <= this mean, 0 near COMPLEXITY_ZERO_AT.
COMPLEXITY_GOOD_AT = 5.0
COMPLEXITY_ZERO_AT = 25.0

# Cycle time hours: 100 at <=1d, 0 at >=14d.
CYCLE_GOOD_HOURS = 24.0
CYCLE_ZERO_HOURS = 24.0 * 14

# Review lag hours.
REVIEW_GOOD_HOURS = 4.0
REVIEW_ZERO_HOURS = 72.0

# Deploy frequency per month.
DEPLOY_GOOD_PER_MONTH = 4.0
DEPLOY_ZERO_PER_MONTH = 0.25

# Bus factor (people covering half of contributions): 100 at >=4, 0 at 1 with 100% top1.
BUS_FACTOR_GOOD = 4

# Local git churn: share of touches in the hottest 10% of files.
CHURN_HOT_SHARE_GOOD = 0.35
CHURN_HOT_SHARE_ZERO = 0.75
