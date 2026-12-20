#!/usr/bin/env python3
"""Executable launcher for TLS Analyzer CLI."""
import sys
import os

# Ensure workspace root is in python path
root = os.path.dirname(os.path.abspath(__file__))
if root not in sys.path:
    sys.path.insert(0, root)

from analyzer.cli.main import main

if __name__ == "__main__":
    main()
