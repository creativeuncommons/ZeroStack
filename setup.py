#!/usr/bin/env python3
"""
ZeroStack: Zero-Dependency Enterprise Agent Infrastructure
Setup script for standard packaging compatibility.
"""

import os
from setuptools import setup, find_packages

setup(
    name="creativeuncommons-zerostack",
    version="2.0.0",
    description="Zero-Dependency Enterprise Agent Infrastructure: PII Firewall, Deterministic Policy Engine (ZeroGuard), BM25 Tool Pruning, MCP Server, Durable WAL Loops, and W3C Tracing.",
    long_description=open("README.md", encoding="utf-8").read() if os.path.exists("README.md") else "",
    long_description_content_type="text/markdown",
    author="J.C. Van Ocker",
    author_email="jc@creativeuncommonssoftware.com",
    url="https://github.com/creativeuncommons/ZeroStack",
    license="MIT OR Apache-2.0",
    python_requires=">=3.10",
    py_modules=["ecosystem_loader", "zerostack_loader"],
    packages=find_packages(include=["zerostack*"]),
    install_requires=[],  # 100% Python Standard Library
    entry_points={
        "console_scripts": [
            "zerostack=zerostack.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "License :: OSI Approved :: Apache Software License",
        "Programming Language :: Python :: 3",
        "Topic :: Security",
        "Topic :: Scientific/Engineering :: Artificial Intelligence",
    ],
)
