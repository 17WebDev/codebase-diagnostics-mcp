"""Module 5: QA & Testing Maturity."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from ..models import Severity
from ._common import (
    OWNER_DESC,
    REF_DESC,
    REPO_DESC,
    TOKEN_DESC,
    blob_paths,
    connect_repo,
    finish_result,
    finding,
    is_source_file,
    is_test_path,
    safe_tool_error,
)

TOOL = "assess_qa_testing_maturity"

FRAMEWORK_FILES = {
    "pytest": ("pytest.ini", "conftest.py", "pyproject.toml"),
    "jest": ("jest.config.js", "jest.config.ts", "jest.config.mjs"),
    "vitest": ("vitest.config.ts", "vitest.config.js"),
    "mocha": (".mocharc.json", ".mocharc.js"),
    "rspec": (".rspec",),
    "phpunit": ("phpunit.xml", "phpunit.xml.dist"),
    "go_test": (),  # detected via *_test.go
    "junit": (),
}

BRITTLE_HINTS = ("sleep(", "waitForTimeout", "flake", "flaky", "skip(", "xit(", "xdescribe(", "@unittest.skip")


def assess_qa_testing_maturity(
    owner: Annotated[str, Field(description=OWNER_DESC)],
    repo: Annotated[str, Field(description=REPO_DESC)],
    ref: Annotated[str | None, Field(description=REF_DESC)] = None,
    token: Annotated[str | None, Field(description=TOKEN_DESC)] = None,
) -> dict:
    """Assess QA/testing maturity: frameworks, test ratios, CI presence, coverage gaps, brittle signals.

    Use when evaluating automated testing posture or CI quality gates. Prefer
    ``measure_dora_velocity`` for delivery/PR cycle metrics, or
    ``run_full_codebase_audit`` for all modules. Not a substitute for running the
    test suite itself.

    Reads the tree, workflow files, and sampled test sources via the read-only
    GitHub API. Auth: optional read-only ``token``, or hosted GitHub sign-in for
    private repos.

    Returns maturity findings and ratios. Typical cost: light–medium GitHub
    quota; a few seconds on typical repos.
    """
    try:
        client, meta, tree = connect_repo(owner, repo, ref=ref, token=token)
        paths = blob_paths(tree)
        source = [p for p in paths if is_source_file(p) and not is_test_path(p)]
        tests = [p for p in paths if is_test_path(p)]
        findings = []

        frameworks = []
        lower_set = {p.lower() for p in paths}
        for name, files in FRAMEWORK_FILES.items():
            if any(f.lower() in lower_set or any(p.lower().endswith("/" + f.lower()) for p in paths) for f in files):
                frameworks.append(name)
        if any(p.endswith("_test.go") for p in paths):
            frameworks.append("go_test")
        if any("junit" in p.lower() for p in paths):
            frameworks.append("junit")
        frameworks = sorted(set(frameworks))

        test_dirs = sorted({p.split("/")[0] for p in tests if "/" in p})
        ratio = round(len(tests) / max(1, len(source)), 3)

        if not tests:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="tests:missing",
                    category="coverage_gap",
                    severity=Severity.CRITICAL,
                    title="No test files detected",
                    recommendation="Introduce a baseline automated test suite for critical paths.",
                )
            )
        elif ratio < 0.1:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="tests:low-ratio",
                    category="coverage_gap",
                    severity=Severity.HIGH,
                    title="Very low test-to-source ratio",
                    detail=f"ratio={ratio}",
                    recommendation="Expand unit/integration coverage around high-risk modules.",
                )
            )

        workflows = []
        try:
            workflows = client.list_workflows(owner, repo)
        except Exception:
            workflows = []
        if not workflows and not any(p.startswith(".github/workflows/") for p in paths):
            findings.append(
                finding(
                    tool=TOOL,
                    fid="ci:missing",
                    category="ci_workflow",
                    severity=Severity.HIGH,
                    title="No CI workflows detected",
                    recommendation="Add GitHub Actions (or equivalent) to run tests on every PR.",
                )
            )

        # Brittle/flaky signals in a sample of test files
        brittle = []
        for path in tests[:40]:
            try:
                text = client.get_file_content(owner, repo, path, ref=ref or meta.get("default_branch"))
            except Exception:
                continue
            hits = [h for h in BRITTLE_HINTS if h.lower() in text.lower()]
            if hits:
                brittle.append({"path": path, "signals": hits})
                findings.append(
                    finding(
                        tool=TOOL,
                        fid=f"brittle:{path}",
                        category="brittle_flaky_signal",
                        severity=Severity.MEDIUM,
                        title="Possible brittle/flaky test patterns",
                        detail=f"{path}: {', '.join(hits)}",
                        resource=path,
                        recommendation="Replace sleeps/skips with deterministic waits and quarantine flaky tests.",
                    )
                )

        # Untested critical paths heuristic: large source files with no sibling test
        untested = []
        test_bases = {p.lower() for p in tests}
        for path in source:
            base = path.rsplit("/", 1)[-1]
            stem = base.rsplit(".", 1)[0].lower()
            if not any(stem in t for t in test_bases):
                # only flag larger files
                size = next((i.get("size") for i in tree if i.get("path") == path), 0) or 0
                if int(size) >= 40_000:
                    untested.append(path)
        for path in untested[:15]:
            findings.append(
                finding(
                    tool=TOOL,
                    fid=f"untested:{path}",
                    category="untested_critical_path",
                    severity=Severity.MEDIUM,
                    title="Large source file without obvious paired tests",
                    resource=path,
                    recommendation="Add characterization tests before modifying this module.",
                )
            )

        maturity = max(
            0,
            min(
                100,
                int(
                    (30 if tests else 0)
                    + min(30, int(ratio * 100))
                    + (20 if workflows else 0)
                    + (10 if frameworks else 0)
                    - min(20, len(brittle) * 2)
                ),
            ),
        )

        summary = {
            "ok": True,
            "full_name": meta.get("full_name") or f"{owner}/{repo}",
            "test_file_count": len(tests),
            "source_file_count": len(source),
            "test_to_source_ratio": ratio,
            "test_directories": test_dirs[:20],
            "frameworks_detected": frameworks,
            "workflow_count": len(workflows),
            "brittle_signal_count": len(brittle),
            "untested_large_module_count": len(untested),
            "qa_maturity_score": maturity,
        }
        return finish_result(TOOL, summary, findings)
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
