"""mcp-poison-lint: offline static scanner for poisoned MCP servers, skills and agent prompts."""

__version__ = "0.2.0"

# Single source of truth for the project URL. pyproject.toml and README.md repeat it
# verbatim (tests/test_packaging.py keeps them in sync); change all three together.
REPO_URL = "https://github.com/1Eymen-Baki1/mcp-poison-lint"

__all__ = ["REPO_URL", "__version__", "scan_path"]


def scan_path(*args, **kwargs):
    """Scan a file or directory. See :func:`mcp_poison_lint.engine.scan_path`."""
    from .engine import scan_path as _scan_path

    return _scan_path(*args, **kwargs)
