#!/usr/bin/env python3
"""
ZeroStack: Zero-Dependency Enterprise Agent Infrastructure
Self-contained wheel packaging bundling all 6 pure-stdlib pillars inside
`creativeuncommons-zerostack` (0 third-party dependencies in core; optional
`[enterprise]` extra for JWKS/AES-GCM cryptography & pooled psycopg).
"""

import os
from pathlib import Path
from setuptools import setup, find_packages

ROOT = Path(__file__).resolve().parent


def _resolve_pillar_dir(repo_name: str, pkg_dir_name: str) -> str:
    """Resolve pillar source directory from submodule (`packages/`) or sibling checkout."""
    sub = ROOT / "packages" / repo_name / pkg_dir_name
    if sub.is_dir():
        return os.path.relpath(sub, ROOT)
    sib = ROOT.parent / repo_name / pkg_dir_name
    if sib.is_dir():
        return os.path.relpath(sib, ROOT)
    raise RuntimeError(
        f"Cannot locate pillar package dir for {repo_name}/{pkg_dir_name}. "
        "Clone with `git clone --recurse-submodules https://github.com/creativeuncommons/ZeroStack.git` "
        "or install the self-contained wheel (`creativeuncommons-zerostack`)."
    )


_PILLARS = [
    ("zeromcp", "ZeroMCP", "zeromcp-py"),
    ("hypergate", "HyperGate", "hypergate-py"),
    ("zeroleak", "ZeroLeak", "zeroleak-py"),
    ("zeroloop", "ZeroLoop", "zeroloop-py"),
    ("agenttrace", "AgentTrace", "agenttrace-py"),
    ("zeroguard", "ZeroGuard", "zeroguard-py"),
]

packages = find_packages(include=["zerostack*"])
package_dir = {"zerostack": "zerostack"}
for pkg_name, repo_name, dir_name in _PILLARS:
    resolved = _resolve_pillar_dir(repo_name, dir_name)
    # Use a staging symlink-free check: setuptools allows relative paths within repo tree
    # (for sibling checkouts, copy only when building outside ZeroStack submodule layout).
    if not resolved.startswith(".."):
        packages.append(pkg_name)
        package_dir[pkg_name] = resolved
    else:
        import shutil
        staged = ROOT / "build" / "_zs_vendor" / pkg_name
        if staged.exists():
            shutil.rmtree(staged)
        shutil.copytree(ROOT / resolved, staged, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        packages.append(pkg_name)
        package_dir[pkg_name] = os.path.relpath(staged, ROOT)

setup(
    name="creativeuncommons-zerostack",
    version="2.1.0",
    description="Zero-Dependency Enterprise Agent Infrastructure: PII Firewall, Deterministic Policy Engine (ZeroGuard), BM25 Tool Pruning, Pinned SSE & Cloud Auth Gateway, MCP Server, Durable WAL Loops, and W3C Tracing.",
    long_description=open(ROOT / "README.md", encoding="utf-8").read() if (ROOT / "README.md").exists() else "",
    long_description_content_type="text/markdown",
    author="J.C. Van Ocker",
    author_email="jc@creativeuncommonssoftware.com",
    url="https://github.com/creativeuncommons/ZeroStack",
    license="MIT OR Apache-2.0",
    python_requires=">=3.10",
    py_modules=["ecosystem_loader", "zerostack_loader"],
    packages=packages,
    package_dir=package_dir,
    install_requires=[],  # 100% Python Standard Library
    extras_require={
        "enterprise": [
            "cryptography>=42.0",
            "psycopg[binary,pool]>=3.2",
        ],
    },
    entry_points={
        "console_scripts": [
            "zerostack=zerostack.cli:main",
            "zeroguard=zeroguard.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "License :: OSI Approved :: Apache Software License",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Topic :: Security",
        "Topic :: Scientific/Engineering :: Artificial Intelligence",
    ],
)
