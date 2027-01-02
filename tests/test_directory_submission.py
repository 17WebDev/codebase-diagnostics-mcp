"""Directory submission checks: tool titles and annotation hints."""

from __future__ import annotations

import asyncio

from codebase_diagnostics_mcp.server import TOOL_TITLES, mcp, tool_annotations_for

EXPECTED_TITLES = {
    "register": "Register with OneSeven Tech",
    "audit_codebase_health": "Codebase Audit & Legacy Review",
    "assess_technical_debt": "Technical Debt Assessment",
    "run_tech_due_diligence": "Tech Due Diligence",
    "assess_refactor_vs_rebuild": "Refactor vs Rebuild Assessment",
    "assess_qa_testing_maturity": "QA & Testing Maturity",
    "measure_dora_velocity": "DORA / Engineering Velocity",
    "inventory_tech_stack": "Tech Stack Inventory",
    "run_full_codebase_audit": "Full Codebase Audit",
    "generate_executive_report": "Shareable Executive Brief (PDF)",
}

# (readOnlyHint, destructiveHint, idempotentHint, openWorldHint)
EXPECTED_HINTS = {
    "register": (False, False, True, True),
    "audit_codebase_health": (True, False, True, True),
    "assess_technical_debt": (True, False, True, True),
    "run_tech_due_diligence": (True, False, True, True),
    "assess_refactor_vs_rebuild": (True, False, True, True),
    "assess_qa_testing_maturity": (True, False, True, True),
    "measure_dora_velocity": (True, False, True, True),
    "inventory_tech_stack": (True, False, True, True),
    "run_full_codebase_audit": (True, False, True, True),
    # PDF store + /reports/<token>.pdf link — not read-only / not idempotent / open-world.
    "generate_executive_report": (False, False, False, True),
}


def test_tool_title_constants_match_expected() -> None:
    assert TOOL_TITLES == EXPECTED_TITLES


def test_tool_annotations_for_helper_matches_expected() -> None:
    """Code-level assertions for all nine tools (mirrors tools/list)."""
    for name, (read_only, destructive, idempotent, open_world) in EXPECTED_HINTS.items():
        title = EXPECTED_TITLES[name]
        annotations = tool_annotations_for(name, title)
        dumped = annotations.model_dump(mode="json", exclude_none=False)
        assert dumped["title"] == title
        assert dumped["readOnlyHint"] is read_only, name
        assert dumped["destructiveHint"] is destructive, name
        assert dumped["idempotentHint"] is idempotent, name
        assert dumped["openWorldHint"] is open_world, name


def test_tools_list_includes_non_empty_titles() -> None:
    """tools/list must expose a non-empty title (tool.title and annotations.title)."""
    tools = asyncio.run(mcp.list_tools())
    by_name = {t.name: t for t in tools}

    assert set(by_name) == set(EXPECTED_TITLES)

    for name, expected_title in EXPECTED_TITLES.items():
        tool = by_name[name]
        dumped = tool.model_dump(mode="json", exclude_none=False)
        assert dumped.get("title") == expected_title, f"{name}: tool.title missing/wrong"
        assert isinstance(dumped.get("title"), str) and dumped["title"].strip()
        annotations = dumped.get("annotations") or {}
        assert annotations.get("title") == expected_title, f"{name}: annotations.title missing/wrong"
        if name in {"generate_executive_report", "register"}:
            assert annotations.get("readOnlyHint") is False, f"{name}: readOnlyHint must be False"
        else:
            assert annotations.get("readOnlyHint") is True, f"{name}: readOnlyHint must stay True"


def test_every_tool_declares_all_four_annotation_hints() -> None:
    """OpenAI Apps submission: every registered tool must set all four hints."""
    tools = asyncio.run(mcp.list_tools())
    by_name = {t.name: t for t in tools}
    assert set(by_name) == set(EXPECTED_HINTS)

    for name, (read_only, destructive, idempotent, open_world) in EXPECTED_HINTS.items():
        annotations = by_name[name].model_dump(mode="json", exclude_none=False).get("annotations") or {}
        for key in ("readOnlyHint", "destructiveHint", "openWorldHint", "idempotentHint"):
            assert key in annotations, f"{name}: missing annotation {key}"
            assert annotations[key] is not None, f"{name}: {key} must be explicitly set"
        assert annotations["readOnlyHint"] is read_only, name
        assert annotations["destructiveHint"] is destructive, name
        assert annotations["idempotentHint"] is idempotent, name
        assert annotations["openWorldHint"] is open_world, name


_GITHUB_DIAGNOSTIC_TOOLS = (
    "audit_codebase_health",
    "assess_technical_debt",
    "run_tech_due_diligence",
    "assess_refactor_vs_rebuild",
    "assess_qa_testing_maturity",
    "measure_dora_velocity",
    "inventory_tech_stack",
    "run_full_codebase_audit",
    "generate_executive_report",
)


def test_diagnostic_tool_descriptions_cover_tdqs_basics() -> None:
    """Glama TDQS: purpose verb, when-to-use/siblings, read-only GitHub, returns/cost."""
    tools = asyncio.run(mcp.list_tools())
    by_name = {t.name: t for t in tools}

    for name in _GITHUB_DIAGNOSTIC_TOOLS:
        tool = by_name[name]
        desc = (tool.description or "").strip()
        assert desc, f"{name}: missing description"
        assert len(desc) > 200, f"{name}: description too short for TDQS completeness"
        lower = desc.lower()
        assert "read-only" in lower or "read only" in lower, f"{name}: mention read-only GitHub"
        assert "github" in lower, f"{name}: mention GitHub"
        # Sibling / usage guidance (when to use vs alternatives).
        assert (
            "prefer" in lower
            or "use when" in lower
            or "follow with" in lower
            or "use after" in lower
            or "use as" in lower
        ), f"{name}: missing usage/sibling guidance"
        assert "return" in lower, f"{name}: say what it returns"
        assert "cost" in lower or "second" in lower or "quota" in lower, f"{name}: cost/latency hint"

        schema = tool.inputSchema or {}
        props = schema.get("properties") or {}
        assert props, f"{name}: expected input properties"
        for pname, pschema in props.items():
            assert (pschema.get("description") or "").strip(), (
                f"{name}.{pname}: parameter description required for schema coverage"
            )
