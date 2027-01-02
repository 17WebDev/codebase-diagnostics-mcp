"""Module 6: DORA / Engineering Velocity Metrics."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from collections import Counter
from datetime import datetime, timezone

from ..models import Severity
from ._common import (
    OWNER_DESC,
    REF_DESC,
    REPO_DESC,
    TOKEN_DESC,
    connect_repo,
    finish_result,
    finding,
    parse_dt,
    safe_tool_error,
)

TOOL = "measure_dora_velocity"


def _hours_between(a: datetime | None, b: datetime | None) -> float | None:
    if not a or not b:
        return None
    return max(0.0, (b - a).total_seconds() / 3600.0)


def measure_dora_velocity(
    owner: Annotated[str, Field(description=OWNER_DESC)],
    repo: Annotated[str, Field(description=REPO_DESC)],
    ref: Annotated[str | None, Field(description=REF_DESC)] = None,
    token: Annotated[str | None, Field(description=TOKEN_DESC)] = None,
) -> dict:
    """Measure engineering velocity proxies: PR cycle time, review lag, deploy/release cadence, bus factor.

    Use for DORA-style delivery health questions. Prefer ``assess_qa_testing_maturity``
    for test/CI maturity alone, or ``run_full_codebase_audit`` for the combined
    pack. Heuristic proxies from GitHub metadata — not a substitute for
    production DORA tooling with deploy telemetry.

    Reads pulls, commits, contributors, and releases via the read-only GitHub
    API (paginated lists). Auth: optional read-only ``token``, or hosted GitHub
    sign-in for private repos.

    Returns velocity findings and summary metrics. Typical cost: medium quota
    (several list pages); several seconds on busy repos.
    """
    try:
        client, meta, _tree = connect_repo(owner, repo, ref=ref, token=token)
        findings = []

        pulls = client.list_pulls(owner, repo, state="all", max_pages=3)
        commits = client.list_commits(owner, repo, ref=ref or meta.get("default_branch"), max_pages=3)
        contributors = client.list_contributors(owner, repo)
        releases = []
        try:
            releases = client.list_releases(owner, repo)
        except Exception:
            releases = []

        cycle_hours: list[float] = []
        review_lags: list[float] = []
        merged = 0
        open_prs = 0
        for pr in pulls:
            created = parse_dt(pr.get("created_at"))
            merged_at = parse_dt(pr.get("merged_at"))
            closed = parse_dt(pr.get("closed_at"))
            updated = parse_dt(pr.get("updated_at"))
            if pr.get("merged_at"):
                merged += 1
                hours = _hours_between(created, merged_at)
                if hours is not None:
                    cycle_hours.append(hours)
            elif pr.get("state") == "open":
                open_prs += 1
            # Review cadence proxy: time to first update after create
            lag = _hours_between(created, updated)
            if lag is not None and lag > 0:
                review_lags.append(lag)

        avg_cycle = round(sum(cycle_hours) / len(cycle_hours), 2) if cycle_hours else None
        median_cycle = None
        if cycle_hours:
            ordered = sorted(cycle_hours)
            mid = len(ordered) // 2
            median_cycle = round(ordered[mid], 2)

        # Deployment frequency proxy: releases / 30d window + workflow presence
        now = datetime.now(timezone.utc)
        recent_releases = 0
        for rel in releases:
            published = parse_dt(rel.get("published_at") or rel.get("created_at"))
            if published and (now - published).days <= 90:
                recent_releases += 1
        deploy_freq_per_month = round(recent_releases / 3.0, 2)

        # Bus factor / contributor concentration
        contrib_counts = []
        for c in contributors:
            if not isinstance(c, dict):
                continue
            contrib_counts.append((str(c.get("login") or c.get("name") or "anon"), int(c.get("contributions") or 0)))
        contrib_counts.sort(key=lambda x: -x[1])
        total_c = sum(n for _, n in contrib_counts) or 1
        top1 = contrib_counts[0][1] / total_c if contrib_counts else 1.0
        top3 = sum(n for _, n in contrib_counts[:3]) / total_c if contrib_counts else 1.0
        bus_factor = 1
        cumulative = 0
        for _, n in contrib_counts:
            cumulative += n
            if cumulative / total_c >= 0.5:
                break
            bus_factor += 1

        if top1 >= 0.7:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="bus:concentration",
                    category="bus_factor",
                    severity=Severity.HIGH,
                    title="High contributor concentration",
                    detail=f"Top contributor owns ~{top1:.0%} of counted contributions.",
                    recommendation="Spread ownership and document critical paths.",
                )
            )
        if avg_cycle and avg_cycle > 24 * 7:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="cycle:slow",
                    category="cycle_time",
                    severity=Severity.MEDIUM,
                    title="Slow PR cycle time",
                    detail=f"Average merge cycle ≈ {avg_cycle:.1f} hours.",
                    recommendation="Shrink PR size and tighten review SLAs.",
                )
            )
        if deploy_freq_per_month < 0.5 and not releases:
            findings.append(
                finding(
                    tool=TOOL,
                    fid="deploy:rare",
                    category="deployment_frequency",
                    severity=Severity.MEDIUM,
                    title="Low/unknown deployment frequency",
                    detail="Few or no GitHub releases in the last 90 days.",
                    recommendation="Instrument deployments or publish releases for DORA visibility.",
                )
            )

        author_counts = Counter()
        for c in commits:
            login = ((c.get("author") or {}).get("login")) or "unknown"
            author_counts[str(login)] += 1

        summary = {
            "ok": True,
            "full_name": meta.get("full_name") or f"{owner}/{repo}",
            "pr_count_sampled": len(pulls),
            "prs_merged": merged,
            "prs_open": open_prs,
            "pr_churn_merged_ratio": round(merged / max(1, len(pulls)), 3),
            "avg_cycle_time_hours": avg_cycle,
            "median_cycle_time_hours": median_cycle,
            "avg_review_lag_hours": round(sum(review_lags) / len(review_lags), 2) if review_lags else None,
            "releases_last_90d": recent_releases,
            "deploy_frequency_per_month_proxy": deploy_freq_per_month,
            "contributor_count": len(contrib_counts),
            "top_contributor_share": round(top1, 3),
            "top3_contributor_share": round(top3, 3),
            "bus_factor_half_contributions": bus_factor,
            "recent_commit_count": len(commits),
            "top_commit_authors": dict(author_counts.most_common(8)),
        }
        return finish_result(TOOL, summary, findings)
    except Exception as exc:  # noqa: BLE001
        return safe_tool_error(TOOL, exc)
