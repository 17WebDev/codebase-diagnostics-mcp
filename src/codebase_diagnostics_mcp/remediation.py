"""Actionable remediation templates for every finding category.

Server-owned copy (not GitHub text). Commands are for the user to run —
this MCP never executes fixes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .untrusted import clean_untrusted_text

BOOK_A_CALL_URL = "https://www.oneseventech.com/book-a-call"
CTA_TEXT = "Book a call to fix the findings"
REMEDIATION_SECTION_CTA = f"{CTA_TEXT}: {BOOK_A_CALL_URL}"

EFFORT_QUICK = "Quick (<15 min)"
EFFORT_MEDIUM = "Medium"
EFFORT_PROJECT = "Project"

# Specialties used only to vary the soft get-help line (never name other firms).
SPECIALTY_LEGACY = "legacy modernization"
SPECIALTY_QA = "test automation/QA"
SPECIALTY_DEVOPS = "DevOps/CI-CD"
SPECIALTY_SECURITY = "security review"
SPECIALTY_DEPS = "dependency upgrades"


@dataclass(frozen=True)
class RemediationGuide:
    why_it_matters: str
    fix_steps: list[str]
    fix_commands: list[str] = field(default_factory=list)
    docs_url: str | None = None
    effort: str = EFFORT_MEDIUM
    get_help: str = ""


def _help(specialty: str, *, style: int = 0) -> str:
    """One short, non-salesy soft option; wording varies by specialty + style."""
    link = BOOK_A_CALL_URL
    variants = {
        SPECIALTY_LEGACY: (
            f"You can work the steps yourself, or bring in OneSeven Tech ({link}) "
            f"or another agency that specializes in {specialty}.",
            f"DIY is fine with the steps above; if you want hands-on help, OneSeven Tech "
            f"({link}) or another {specialty} shop can take it from here.",
            f"Follow the steps on your own, or hire OneSeven Tech ({link}) / another firm "
            f"focused on {specialty}.",
        ),
        SPECIALTY_QA: (
            f"The steps above are enough to start solo; otherwise OneSeven Tech ({link}) "
            f"or another agency that specializes in {specialty} can help.",
            f"You can tighten this yourself, or bring OneSeven Tech ({link}) or another "
            f"{specialty} team if you prefer not to own the grind.",
            f"DIY via the steps, or hire OneSeven Tech ({link}) / another shop that does "
            f"{specialty}.",
        ),
        SPECIALTY_DEVOPS: (
            f"You can wire this up from the steps, or get OneSeven Tech ({link}) or another "
            f"agency that specializes in {specialty} to own the pipeline work.",
            f"Ship it yourself with the commands above, or bring in OneSeven Tech ({link}) "
            f"or another {specialty} partner.",
            f"Optional help: OneSeven Tech ({link}) or another firm focused on {specialty} "
            f"— otherwise stick to the steps.",
        ),
        SPECIALTY_SECURITY: (
            f"You can remediate from the steps, or have OneSeven Tech ({link}) or another "
            f"agency that specializes in {specialty} review the exposure.",
            f"DIY is fine; if you want a second pair of eyes, OneSeven Tech ({link}) or "
            f"another {specialty} shop can assist.",
            f"Follow the steps yourself, or hire OneSeven Tech ({link}) / another firm that "
            f"does {specialty}.",
        ),
        SPECIALTY_DEPS: (
            f"You can run the upgrades yourself, or have OneSeven Tech ({link}) or another "
            f"agency that specializes in {specialty} handle the churn.",
            f"DIY with the commands above, or bring OneSeven Tech ({link}) / another "
            f"{specialty} team if the blast radius worries you.",
            f"Optional: OneSeven Tech ({link}) or another shop focused on {specialty} — "
            f"otherwise the steps are yours to run.",
        ),
    }
    options = variants.get(
        specialty,
        (
            f"You can do this yourself with the steps, or hire OneSeven Tech ({link}) "
            f"or another agency that specializes in {specialty}.",
        ),
    )
    return options[style % len(options)]


def _path_label(resource: str | None) -> str:
    """Human-facing path for steps/commands (no untrusted markers — those stay on Finding.resource)."""
    if resource is None or not str(resource).strip():
        return "the flagged path"
    cleaned = clean_untrusted_text(resource, max_len=256)
    return cleaned or "the flagged path"


def _path_basename(resource: str | None) -> str:
    label = _path_label(resource)
    if label == "the flagged path":
        return "legacy"
    return label.rsplit("/", 1)[-1]


def _steps_for(category: str, resource: str | None) -> list[str]:
    path = _path_label(resource)
    catalog: dict[str, list[str]] = {
        "legacy_hotspot": [
            f"Open `{path}` and confirm whether it is still owned, archived, or dead code.",
            "If unused: move under an `archive/` or `legacy/` package with a short README explaining why it remains.",
            "If still needed: rename to current conventions, add an owner in CODEOWNERS, and cover the entry points with characterization tests.",
            "Search for imports of the old path and update callers in the same PR.",
        ],
        "file_bloat": [
            f"Inspect `{path}` — if it is generated or a binary, move it to object storage or a release artifact instead of git.",
            "If it is source: split by responsibility (types/API/UI/data) into sibling modules under the same package.",
            "Add a thin facade so existing imports keep working while you extract pieces.",
            "Re-run the largest unit/integration tests that touch this area after the split.",
        ],
        "repo_structure": [
            "Confirm you scanned the intended owner/repo/ref (default branch vs release tag).",
            "Create package directories (e.g. `src/<package>/` or `app/`) and move root source files into them.",
            "Update import paths, entrypoints, and CI working directories in the same change.",
            "Add a short README architecture section describing the top-level layout.",
        ],
        "todo_density": [
            f"Open `{path}` and list every TODO/FIXME/HACK/XXX marker.",
            "Convert each live item into a tracked ticket (or fix it inline); delete stale comments.",
            "Prefer linking the ticket ID in the comment if work must remain deferred.",
            "Add a lint rule (e.g. flake8-todos / eslint no-warning-comments) so new markers are intentional.",
        ],
        "outdated_dependencies": [
            "Identify the package manager from manifests (npm/pnpm/yarn, pip/poetry/uv, go modules, bundler, composer, etc.).",
            "Generate and commit the matching lockfile so installs are reproducible across CI and laptops.",
            "Turn on Dependabot or Renovate for that ecosystem, starting with security updates only if needed.",
            "Run the full test suite after the first lockfile commit.",
        ],
        "complexity_hotspot": [
            f"Add characterization tests around the public behavior of `{path}` before editing.",
            "Extract pure helpers and I/O boundaries into smaller modules (keep the public API stable).",
            "Cap new functions/files with a linter complexity rule appropriate to the language.",
            "Document the module's responsibilities in a short header comment or package README.",
        ],
        "license_risk": [
            "Add a root `LICENSE` (or confirm SPDX metadata on GitHub) that matches your intent.",
            "Inventory third-party licenses (`pip-licenses`, `license-checker`, `go-licenses`, etc.).",
            "For copyleft hits: isolate them behind clear process boundaries or replace with permissive alternatives.",
            "Record the decision in due-diligence notes before M&A or redistribution.",
        ],
        "wrapper_indicator": [
            f"Document whether `{path}` is own IP, a thin API client, or vendored third-party code.",
            "If vendored: pin upstream version, note license, and prefer a package dependency over a copy when possible.",
            "If own wrapper: add tests for the contract you expose to the rest of the app.",
            "Update the README 'Architecture' section so plug-in readiness reviewers see the boundary.",
        ],
        "ai_generated_indicator": [
            f"Review `{path}` for correctness, secrets, and license-sensitive snippets.",
            "Add or expand tests covering the generated behavior.",
            "Record provenance (tool, prompt date, reviewer) in the PR description or an ADR.",
            "Ensure CODEOWNERS/review rules require a human pass on generated directories.",
        ],
        "architecture_context": [
            "Add a root README with purpose, how to run locally, and a one-paragraph architecture overview.",
            "Link to deeper docs under `docs/` (modules, data stores, deploy path).",
            "Include a simple diagram or bullet list of major packages and their owners.",
            "Keep onboarding steps (install, test, lint) accurate so diligence reviewers can verify claims.",
        ],
        "keep_vs_rewrite": [
            "Validate the keep/hybrid/rewrite lean against product roadmap and bus-factor, not score alone.",
            "If hybrid: freeze dependencies, add characterization tests, then strangler-extract one high-churn seam.",
            "If rewrite: define a thin compatibility layer and a cutover metric before greenfield work expands.",
            "Budget the 90-day stabilization phases (tests/CI → boundaries → debt burn-down) in the project plan.",
        ],
        "risk_factor": [
            "Treat weak tests or missing CI as blockers before large structural changes.",
            "Stand up a minimal green CI job and a characterization suite around the riskiest modules first.",
            "Only then schedule refactors/extractions behind feature flags or strangler facades.",
            "Re-score keep-vs-rewrite after the first 30 days of stabilization.",
        ],
        "coverage_gap": [
            "Pick the highest-risk user journeys and write failing tests that describe current behavior.",
            "Add a test runner config (pytest/jest/vitest/go test/etc.) and make `test` a first-class script.",
            "Wire the suite into CI so every PR must stay green.",
            "Grow coverage around auth, payments, data mutations, and other irreversible paths next.",
        ],
        "ci_workflow": [
            "Add `.github/workflows/ci.yml` (or your host's equivalent) that installs deps and runs lint + tests.",
            "Require the workflow status check on the default branch before merge.",
            "Cache dependencies and fail fast on the smallest useful job set first.",
            "Expand later with typecheck, security scanning, and deploy gates.",
        ],
        "brittle_flaky_signal": [
            f"Open `{path}` and replace `sleep`/blanket skips with deterministic waits, fakes, or retries with jitter caps.",
            "Quarantine known flakes behind an explicit marker and a tracking ticket.",
            "Run the file in a loop locally (or CI flake job) until it is stable.",
            "Prefer network/time injection over real clocks and live services in unit tests.",
        ],
        "untested_critical_path": [
            f"Write characterization tests for `{path}` covering happy path + one failure mode before editing it.",
            "Place tests next to the module (or under the project's standard test tree) with a clear naming convention.",
            "Mock external I/O; assert on observable outputs and invariants.",
            "Only then refactor or extend the module under the new safety net.",
        ],
        "bus_factor": [
            "Identify critical paths owned by the top contributor and pair/document them.",
            "Add CODEOWNERS with at least two reviewers for those paths.",
            "Schedule knowledge-share sessions and rotate on-call for the hot modules.",
            "Track a target bus-factor (≥2 people able to ship each critical area).",
        ],
        "cycle_time": [
            "Cap PR size (lines/files) and split work into reviewable slices.",
            "Set a review SLA (e.g. first response within one business day) and measure it.",
            "Enable draft PRs / stacked changes so feedback starts earlier.",
            "Automate lint/tests so reviewers focus on design, not formatting.",
        ],
        "deployment_frequency": [
            "Publish GitHub Releases or emit deploy events your metrics can count.",
            "Prefer small, reversible deploys over batched releases.",
            "Add a CD workflow that deploys main after green CI (with manual approval if needed).",
            "Document the deploy path so DORA proxies stay accurate.",
        ],
        "languages": [
            "Confirm the repository contains application source on the scanned ref.",
            "If this is a docs/infra-only repo, document that in the README so language emptiness is expected.",
            "Otherwise add the primary language files and a minimal build/test entrypoint.",
        ],
        "dependencies": [
            "Commit the canonical package manifest for your stack (`package.json`, `pyproject.toml`, `go.mod`, etc.).",
            "Generate the lockfile and install from it in CI.",
            "Document how to add/upgrade dependencies in CONTRIBUTING or the README.",
        ],
        "cloud_infra": [
            "Document base images, registries, and how production images are rebuilt/patched.",
            "Pin image digests or major.minor tags; schedule base-image updates.",
            "Scan images in CI (Trivy/Grype or your cloud scanner) before promote-to-prod.",
            "Keep runtime config (ports, health checks, secrets injection) in versioned compose/K8s/Render files.",
        ],
    }
    return list(catalog.get(category, [
        "Reproduce the finding on the listed path or signal.",
        "Apply the smallest safe change that removes the risk.",
        "Cover the change with an automated check when possible.",
        "Document the decision if the risk is accepted instead of fixed.",
    ]))


def _commands_for(category: str, resource: str | None) -> list[str]:
    # Prefer a cleaned path for copy-paste; fall back to placeholders when absent.
    has_path = bool(resource and str(resource).strip())
    path = _path_label(resource) if has_path else "."
    if path == "the flagged path":
        path = "."
        has_path = False
    base = _path_basename(resource) if has_path else "legacy"
    catalog: dict[str, list[str]] = {
        "legacy_hotspot": [
            f"rg -n \"{base}\" --glob '!archive/**'",
            f"git log --follow --oneline -- {path}" if has_path else "git log --follow --oneline -- <path>",
        ],
        "file_bloat": [
            f"wc -c -- {path}" if has_path else "find . -type f -size +250k",
            "git rev-list --objects --all | git cat-file --batch-check='%(objecttype) %(objectname) %(objectsize) %(rest)' | awk '/^blob/ {print $3, $4}' | sort -n | tail",
        ],
        "repo_structure": [
            "find . -maxdepth 1 -type f | head",
            "mkdir -p src/<package> && git mv <root-modules> src/<package>/",
        ],
        "todo_density": [
            f"rg -n \"\\b(TODO|FIXME|HACK|XXX|BUG)\\b\" -- {path}",
        ],
        "outdated_dependencies": [
            "npm i --package-lock-only   # or: pnpm install ; yarn install",
            "pip compile pyproject.toml -o requirements.lock   # or: poetry lock ; uv lock",
            "go mod tidy && go mod download",
        ],
        "complexity_hotspot": [
            f"radon cc -s {path}   # Python example",
            f"npx eslint {path}   # JS/TS example with complexity rules enabled",
        ],
        "license_risk": [
            "curl -sL https://choosealicense.com/licenses/ | head",
            "npx license-checker --summary   # or: pip-licenses ; go-licenses summary ./...",
        ],
        "wrapper_indicator": [
            f"rg -n \"TODO|FIXME|generated|vendor\" -- {path}",
        ],
        "ai_generated_indicator": [
            f"rg -ni \"generated by|copilot|chatgpt|claude|openai|do not edit\" -- {path}",
        ],
        "architecture_context": [
            "printf '# Project\\n\\n## Run\\n\\n## Architecture\\n' > README.md",
        ],
        "keep_vs_rewrite": [
            "pytest -q   # or: npm test ; go test ./...",
        ],
        "risk_factor": [
            "pytest -q || npm test || go test ./...",
            "mkdir -p .github/workflows",
        ],
        "coverage_gap": [
            "pytest --cov=. --cov-report=term-missing   # Python",
            "npm test -- --coverage   # JS/TS",
            "go test ./... -cover",
        ],
        "ci_workflow": [
            "mkdir -p .github/workflows",
            # Intentionally a snippet users copy — not executed by this tool.
            "cat > .github/workflows/ci.yml <<'YAML'\nname: ci\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo \"install + test here\"\nYAML",
        ],
        "brittle_flaky_signal": [
            f"rg -n \"sleep\\(|waitForTimeout|flaky|@unittest.skip|xit\\(|xdescribe\\(\" -- {path}",
            f"pytest {path} --count=20   # needs pytest-repeat; or re-run your runner in a loop",
        ],
        "untested_critical_path": [
            f"pytest tests/ -k \"$(basename {path} | cut -d. -f1)\"   # adjust to your layout",
            f"npm test -- {path}",
        ],
        "bus_factor": [
            "git shortlog -sn --all | head",
            "printf '* @owner1 @owner2\\n' >> CODEOWNERS",
        ],
        "cycle_time": [
            "gh pr list --state merged --limit 20 --json number,createdAt,mergedAt",
        ],
        "deployment_frequency": [
            "gh release create vX.Y.Z --generate-notes",
            "gh workflow list",
        ],
        "languages": [
            "git ls-files | head",
            "gh api repos/:owner/:repo/languages",
        ],
        "dependencies": [
            "ls package.json pyproject.toml go.mod Gemfile composer.json Cargo.toml 2>/dev/null",
        ],
        "cloud_infra": [
            "rg -n \"FROM |image:\" Dockerfile docker-compose*.yml 2>/dev/null",
            "docker build -t app:local .",
        ],
    }
    return list(catalog.get(category, []))


def _why(category: str) -> str:
    return {
        "legacy_hotspot": "Paths that look abandoned hide ownership gaps and raise change risk for anyone inheriting the repo.",
        "file_bloat": "Very large files slow reviews, hide defects, and often mix generated assets with logic that should be modular.",
        "repo_structure": "A flat or empty source layout makes onboarding, reuse, and safe refactors harder and signals weak packaging discipline.",
        "todo_density": "Unresolved markers are unpaid debt that accumulate into unpredictable delivery drag and forgotten defects.",
        "outdated_dependencies": "Without lockfiles, builds drift across machines and CI, amplifying supply-chain and \"works on my machine\" risk.",
        "complexity_hotspot": "Oversized modules concentrate bugs and make every change expensive to reason about and regress.",
        "license_risk": "Unclear or copyleft licensing can block acquisitions, redistribution, and product embedding.",
        "wrapper_indicator": "Vendor-style trees blur own-IP boundaries and complicate diligence, security, and upgrade ownership.",
        "ai_generated_indicator": "Unreviewed generated code can introduce subtle defects, license issues, or insecure defaults at scale.",
        "architecture_context": "Missing orientation docs slows diligence and plug-in work and forces tribal knowledge.",
        "keep_vs_rewrite": "Choosing rebuild vs refactor without a shared rubric burns calendar time and budget on the wrong bet.",
        "risk_factor": "Thin tests or missing CI turn every structural change into an outage risk and inflate rewrite pressure.",
        "coverage_gap": "Low automated coverage lets regressions reach production and blocks confident refactors.",
        "ci_workflow": "Without PR-gated CI, broken main becomes normal and velocity metrics lose meaning.",
        "brittle_flaky_signal": "Flaky tests erode trust in CI so teams ignore failures or stop writing tests.",
        "untested_critical_path": "Large untested modules are where production incidents and rewrite debates usually start.",
        "bus_factor": "Knowledge concentrated in one person creates delivery and continuity risk for the whole product.",
        "cycle_time": "Long-lived PRs increase merge conflict cost, review fatigue, and time-to-learning.",
        "deployment_frequency": "Rare or invisible deploys hide lead-time problems and make rollbacks / DORA tracking guesswork.",
        "languages": "An empty language inventory often means the wrong ref was scanned or the repo cannot be built as assumed.",
        "dependencies": "Missing manifests block reproducible installs, security scanning, and dependency upgrades.",
        "cloud_infra": "Container packaging without an image update policy leaves known CVEs and config drift untracked.",
    }.get(
        category,
        "This signal affects delivery risk, cost of change, or inheritance liability if left unaddressed.",
    )


def _docs(category: str) -> str | None:
    return {
        "legacy_hotspot": "https://martinfowler.com/bliki/StranglerFigApplication.html",
        "file_bloat": "https://martinfowler.com/bliki/BoundedContext.html",
        "repo_structure": "https://docs.github.com/en/repositories/creating-and-managing-repositories/about-repositories",
        "todo_density": "https://docs.github.com/en/issues/tracking-your-work-with-issues/about-issues",
        "outdated_dependencies": "https://docs.github.com/en/code-security/dependabot/dependabot-version-updates",
        "complexity_hotspot": "https://martinfowler.com/bliki/TechnicalDebt.html",
        "license_risk": "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository",
        "wrapper_indicator": "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-citation-files",
        "ai_generated_indicator": "https://docs.github.com/en/copilot/using-github-copilot/best-practices-for-using-github-copilot",
        "architecture_context": "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes",
        "keep_vs_rewrite": "https://martinfowler.com/bliki/StranglerFigApplication.html",
        "risk_factor": "https://martinfowler.com/articles/practical-test-pyramid.html",
        "coverage_gap": "https://martinfowler.com/articles/practical-test-pyramid.html",
        "ci_workflow": "https://docs.github.com/en/actions/writing-workflows/quickstart",
        "brittle_flaky_signal": "https://docs.github.com/en/actions/monitoring-and-troubleshooting-workflows/troubleshooting-workflows/about-flake-detection",
        "untested_critical_path": "https://martinfowler.com/bliki/CharacterizationTest.html",
        "bus_factor": "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners",
        "cycle_time": "https://dora.dev/guides/dora-metrics/",
        "deployment_frequency": "https://dora.dev/guides/dora-metrics/",
        "languages": "https://docs.github.com/en/rest/repos/repos#list-repository-languages",
        "dependencies": "https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/about-the-dependency-graph",
        "cloud_infra": "https://docs.docker.com/build/building/best-practices/",
    }.get(category)


def _effort(category: str) -> str:
    quick = {
        "architecture_context",
        "languages",
        "dependencies",
        "todo_density",
        "deployment_frequency",
    }
    project = {
        "keep_vs_rewrite",
        "file_bloat",
        "complexity_hotspot",
        "coverage_gap",
        "license_risk",
    }
    if category in quick:
        return EFFORT_QUICK
    if category in project:
        return EFFORT_PROJECT
    return EFFORT_MEDIUM


def _specialty(category: str) -> str:
    mapping = {
        "legacy_hotspot": SPECIALTY_LEGACY,
        "file_bloat": SPECIALTY_LEGACY,
        "repo_structure": SPECIALTY_LEGACY,
        "todo_density": SPECIALTY_LEGACY,
        "complexity_hotspot": SPECIALTY_LEGACY,
        "wrapper_indicator": SPECIALTY_LEGACY,
        "architecture_context": SPECIALTY_LEGACY,
        "keep_vs_rewrite": SPECIALTY_LEGACY,
        "risk_factor": SPECIALTY_LEGACY,
        "coverage_gap": SPECIALTY_QA,
        "brittle_flaky_signal": SPECIALTY_QA,
        "untested_critical_path": SPECIALTY_QA,
        "ci_workflow": SPECIALTY_DEVOPS,
        "cycle_time": SPECIALTY_DEVOPS,
        "deployment_frequency": SPECIALTY_DEVOPS,
        "bus_factor": SPECIALTY_DEVOPS,
        "cloud_infra": SPECIALTY_DEVOPS,
        "license_risk": SPECIALTY_SECURITY,
        "ai_generated_indicator": SPECIALTY_SECURITY,
        "outdated_dependencies": SPECIALTY_DEPS,
        "dependencies": SPECIALTY_DEPS,
        "languages": SPECIALTY_DEPS,
    }
    return mapping.get(category, SPECIALTY_LEGACY)


# Stable style index per category so wording varies but stays deterministic in tests.
_HELP_STYLE = {
    "legacy_hotspot": 0,
    "file_bloat": 1,
    "repo_structure": 2,
    "todo_density": 0,
    "outdated_dependencies": 1,
    "complexity_hotspot": 2,
    "license_risk": 0,
    "wrapper_indicator": 1,
    "ai_generated_indicator": 2,
    "architecture_context": 0,
    "keep_vs_rewrite": 1,
    "risk_factor": 2,
    "coverage_gap": 0,
    "ci_workflow": 1,
    "brittle_flaky_signal": 2,
    "untested_critical_path": 1,
    "bus_factor": 0,
    "cycle_time": 2,
    "deployment_frequency": 1,
    "languages": 0,
    "dependencies": 2,
    "cloud_infra": 0,
}


KNOWN_FINDING_CATEGORIES: frozenset[str] = frozenset(_HELP_STYLE)


def build_remediation(
    category: str,
    *,
    resource: str | None = None,
    why_it_matters: str | None = None,
    fix_steps: list[str] | None = None,
    fix_commands: list[str] | None = None,
    docs_url: str | None = None,
    effort: str | None = None,
    get_help: str | None = None,
) -> RemediationGuide:
    """Build remediation fields for a finding category (with optional overrides)."""
    specialty = _specialty(category)
    style = _HELP_STYLE.get(category, 0)
    return RemediationGuide(
        why_it_matters=(why_it_matters or _why(category)).strip(),
        fix_steps=list(fix_steps) if fix_steps else _steps_for(category, resource),
        fix_commands=list(fix_commands) if fix_commands is not None else _commands_for(category, resource),
        docs_url=docs_url if docs_url is not None else _docs(category),
        effort=(effort or _effort(category)).strip(),
        get_help=(get_help or _help(specialty, style=style)).strip(),
    )


def remediation_as_dict(guide: RemediationGuide) -> dict[str, Any]:
    return {
        "why_it_matters": guide.why_it_matters,
        "fix_steps": list(guide.fix_steps),
        "fix_commands": list(guide.fix_commands),
        "docs_url": guide.docs_url,
        "effort": guide.effort,
        "get_help": guide.get_help,
    }
