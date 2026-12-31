"""Smoke tests verifying the Phase 0 repository scaffold and configuration."""

import sys
from pathlib import Path

import agentguard
import benchmark
import target_agent

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_python_version_is_3_12() -> None:
    assert sys.version_info[:2] == (3, 12)


def test_packages_expose_matching_versions() -> None:
    assert agentguard.__version__ == "0.9.3"
    assert target_agent.__version__ == "0.9.3"
    assert benchmark.__version__ == "0.9.3"


def test_expected_project_layout_exists() -> None:
    expected_paths = [
        "pyproject.toml",
        ".python-version",
        ".env.example",
        ".gitignore",
        "LICENSE",
        "README.md",
        "PROGRESS.md",
        ".github/workflows/ci.yml",
        "target_agent/__init__.py",
        "agentguard/__init__.py",
        "benchmark/__init__.py",
        "attacks/README.md",
        "reports/.gitkeep",
    ]
    for relative_path in expected_paths:
        assert (REPO_ROOT / relative_path).is_file(), f"Missing file: {relative_path}"


def test_env_example_uses_placeholder_and_expected_models() -> None:
    content = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "GEMINI_API_KEY=your_gemini_api_key_here" in content
    assert "TARGET_MODEL=gemini-3.5-flash-lite" in content
    assert "JUDGE_MODEL=gemini-3.1-flash-lite" in content
    assert "AIza" not in content


def test_gitignore_protects_secrets_and_caches() -> None:
    lines = {
        line.strip()
        for line in (REPO_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert ".env" in lines
    assert "!.env.example" in lines
    assert "reports/cache.sqlite3*" in lines
    assert "reports/runs/" in lines
