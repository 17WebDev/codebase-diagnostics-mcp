"""Lightweight read-only metrics for CodeOps pillars.

Complexity uses the stdlib ``ast`` module for Python and a control-flow regex
heuristic for JS/TS — no radon/lizard dependency required (optional radon is
used when importable). Git churn reads local ``git log`` only; it never opens
new network connections. Secret/hotspot scans are pattern-based over text the
caller already fetched via the existing GitHub API.
"""

from __future__ import annotations

import ast
import re
import subprocess
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


_CONTROL_FLOW_RE = re.compile(
    r"\b(if|else\s+if|elif|for|while|switch|case|catch|except|&&|\|\||\?)\b",
    re.IGNORECASE,
)
_SECRET_RE = re.compile(
    r"(?i)("
    r"(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password|passwd)\s*[=:]\s*['\"][^'\"]{8,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r")"
)
_DANGEROUS_RE = re.compile(
    r"(?i)(\beval\s*\(|\bexec\s*\(|shell\s*=\s*True|dangerouslySetInnerHTML|"
    r"innerHTML\s*=|child_process\.exec\(|pickle\.loads\s*\()",
)


@dataclass(frozen=True)
class ComplexitySample:
    path: str
    score: float
    method: str


@dataclass(frozen=True)
class ComplexityStats:
    samples: tuple[ComplexitySample, ...]
    mean: float | None
    max: float | None
    method_summary: str

    @property
    def assessed(self) -> bool:
        return self.mean is not None and len(self.samples) > 0


@dataclass(frozen=True)
class SecurityScanStats:
    files_scanned: int
    secret_hits: int
    dangerous_hits: int
    hit_paths: tuple[str, ...]

    @property
    def assessed(self) -> bool:
        return self.files_scanned > 0

    @property
    def total_hits(self) -> int:
        return self.secret_hits + self.dangerous_hits


@dataclass(frozen=True)
class GitChurnStats:
    commits_sampled: int
    files_touched: int
    hot_share: float | None
    top_files: tuple[tuple[str, int], ...]
    reason_if_missing: str | None = None

    @property
    def assessed(self) -> bool:
        return self.hot_share is not None and self.reason_if_missing is None


def python_cyclomatic(source: str) -> float | None:
    """Approx cyclomatic complexity via AST decision points (+1 base per function)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None

    total = 0
    functions = 0

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.score = 1

        def visit_If(self, node: ast.If) -> Any:
            self.score += 1
            self.generic_visit(node)

        def visit_For(self, node: ast.For) -> Any:
            self.score += 1
            self.generic_visit(node)

        def visit_AsyncFor(self, node: ast.AsyncFor) -> Any:
            self.score += 1
            self.generic_visit(node)

        def visit_While(self, node: ast.While) -> Any:
            self.score += 1
            self.generic_visit(node)

        def visit_ExceptHandler(self, node: ast.ExceptHandler) -> Any:
            self.score += 1
            self.generic_visit(node)

        def visit_With(self, node: ast.With) -> Any:
            self.score += 1
            self.generic_visit(node)

        def visit_AsyncWith(self, node: ast.AsyncWith) -> Any:
            self.score += 1
            self.generic_visit(node)

        def visit_Assert(self, node: ast.Assert) -> Any:
            self.score += 1
            self.generic_visit(node)

        def visit_BoolOp(self, node: ast.BoolOp) -> Any:
            self.score += max(0, len(node.values) - 1)
            self.generic_visit(node)

        def visit_comprehension(self, node: ast.comprehension) -> Any:
            self.score += 1
            self.score += len(node.ifs)
            self.generic_visit(node)

        def visit_IfExp(self, node: ast.IfExp) -> Any:
            self.score += 1
            self.generic_visit(node)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions += 1
            visitor = Visitor()
            visitor.visit(node)
            total += visitor.score
        elif isinstance(node, ast.ClassDef):
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    functions += 1
                    visitor = Visitor()
                    visitor.visit(child)
                    total += visitor.score

    if functions == 0:
        # Module-level script: treat whole file as one unit.
        visitor = Visitor()
        visitor.visit(tree)
        return float(visitor.score)
    return round(total / functions, 2)


def _radon_average(source: str) -> float | None:
    try:
        from radon.complexity import cc_visit  # type: ignore
    except Exception:
        return None
    try:
        blocks = cc_visit(source)
    except Exception:
        return None
    if not blocks:
        return None
    scores = [float(getattr(b, "complexity", 0) or 0) for b in blocks]
    if not scores:
        return None
    return round(sum(scores) / len(scores), 2)


def heuristic_js_complexity(source: str) -> float:
    """Very rough control-flow density for JS/TS when AST tooling is unavailable."""
    lines = max(1, source.count("\n") + 1)
    hits = len(_CONTROL_FLOW_RE.findall(source))
    # Normalize toward a per-function-ish scale: density * 40 lines.
    return round(hits / lines * 40.0, 2)


def complexity_for_file(path: str, source: str) -> ComplexitySample | None:
    lower = path.lower()
    if lower.endswith(".py"):
        radon = _radon_average(source)
        if radon is not None:
            return ComplexitySample(path=path, score=radon, method="radon")
        score = python_cyclomatic(source)
        if score is None:
            return None
        return ComplexitySample(path=path, score=score, method="python_ast")
    if lower.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
        return ComplexitySample(path=path, score=heuristic_js_complexity(source), method="js_heuristic")
    return None


def summarize_complexity(samples: Iterable[ComplexitySample]) -> ComplexityStats:
    items = tuple(samples)
    if not items:
        return ComplexityStats(samples=(), mean=None, max=None, method_summary="none")
    scores = [s.score for s in items]
    methods = Counter(s.method for s in items)
    return ComplexityStats(
        samples=items,
        mean=round(sum(scores) / len(scores), 2),
        max=round(max(scores), 2),
        method_summary=",".join(f"{k}:{v}" for k, v in methods.most_common()),
    )


def scan_security_text(path: str, source: str) -> tuple[int, int]:
    """Return (secret_hits, dangerous_hits) for one file."""
    secrets = len(_SECRET_RE.findall(source or ""))
    dangerous = len(_DANGEROUS_RE.findall(source or ""))
    return secrets, dangerous


def summarize_security_scans(file_texts: dict[str, str]) -> SecurityScanStats:
    secret_hits = 0
    dangerous_hits = 0
    hit_paths: list[str] = []
    for path, text in file_texts.items():
        s, d = scan_security_text(path, text)
        secret_hits += s
        dangerous_hits += d
        if s or d:
            hit_paths.append(path)
    return SecurityScanStats(
        files_scanned=len(file_texts),
        secret_hits=secret_hits,
        dangerous_hits=dangerous_hits,
        hit_paths=tuple(hit_paths[:20]),
    )


def collect_local_git_churn(
    repo_path: str | Path | None = None,
    *,
    max_commits: int = 80,
) -> GitChurnStats:
    """File-churn concentration from local git history (read-only, no network)."""
    root = Path(repo_path or ".").resolve()
    git_dir = root / ".git"
    if not git_dir.exists():
        return GitChurnStats(
            commits_sampled=0,
            files_touched=0,
            hot_share=None,
            top_files=(),
            reason_if_missing="no local .git directory",
        )
    try:
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "log",
                f"--max-count={max_commits}",
                "--name-only",
                "--pretty=format:",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return GitChurnStats(
            commits_sampled=0,
            files_touched=0,
            hot_share=None,
            top_files=(),
            reason_if_missing=f"git log failed: {exc}",
        )
    if proc.returncode != 0:
        err = (proc.stderr or "").strip() or f"exit {proc.returncode}"
        return GitChurnStats(
            commits_sampled=0,
            files_touched=0,
            hot_share=None,
            top_files=(),
            reason_if_missing=f"git log failed: {err[:160]}",
        )

    counts: Counter[str] = Counter()
    for line in proc.stdout.splitlines():
        path = line.strip()
        if path:
            counts[path] += 1
    if not counts:
        return GitChurnStats(
            commits_sampled=0,
            files_touched=0,
            hot_share=None,
            top_files=(),
            reason_if_missing="local git history had no file paths",
        )

    total = sum(counts.values()) or 1
    ordered = counts.most_common()
    hot_n = max(1, int(len(ordered) * 0.10 + 0.999))  # ceil 10%
    hot_share = sum(n for _, n in ordered[:hot_n]) / total
    # Approximate commit count from blank-line separated sections is unreliable;
    # expose files + share which is what scoring needs.
    return GitChurnStats(
        commits_sampled=max_commits,
        files_touched=len(counts),
        hot_share=round(hot_share, 3),
        top_files=tuple(ordered[:10]),
        reason_if_missing=None,
    )


def path_flags(paths: Iterable[str]) -> dict[str, bool]:
    """Documentation / security policy path flags from a blob path list."""
    lower = {p.lower().replace("\\", "/") for p in paths}
    has_readme = any(
        p == "readme.md"
        or p == "readme"
        or p == "readme.rst"
        or p.endswith("/readme.md")
        or p.endswith("/readme.rst")
        or p.endswith("/readme")
        for p in lower
    )
    has_docs = any(p == "docs" or p.startswith("docs/") or p.startswith("documentation/") for p in lower)
    has_security_md = any(
        p == "security.md" or p.endswith("/security.md") or p == ".github/security.md" for p in lower
    )
    has_dependabot = any(
        "dependabot" in p or p.endswith("renovate.json") or p.endswith(".github/renovate.json") for p in lower
    )
    return {
        "has_readme": has_readme,
        "has_docs_dir": has_docs,
        "has_security_md": has_security_md,
        "has_dependabot": has_dependabot,
    }
