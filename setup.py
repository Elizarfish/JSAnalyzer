#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Setup script for JS Analyzer CLI."""

from setuptools import setup, find_packages

setup(
    name="jsanalyzer",
    version="1.0.0",
    description="JavaScript static analysis tool - extract endpoints, secrets, URLs and more",
    author="Jenish Sojitra",
    author_email="",
    url="https://github.com/jensec/JSAnalyzer",
    packages=find_packages(),
    py_modules=["jsanalyzer"],
    package_dir={"": "cli"},
    entry_points={
        "console_scripts": [
            "jsanalyzer=jsanalyzer:main",
        ],
    },
    python_requires=">=3.7",
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Console",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Software Development :: Testing",
    ],
    keywords="javascript js security analysis endpoints secrets",
)
