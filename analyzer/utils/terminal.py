"""Terminal formatting and styling utilities for TLS Analyzer CLI."""
import os
import sys
import ctypes
from typing import List, Dict, Any, Tuple, Optional

# Enable VT100 sequences on Windows console
if os.name == "nt":
    try:
        kernel32 = ctypes.windll.kernel32
        hOut = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong()
        kernel32.GetConsoleMode(hOut, ctypes.byref(mode))
        mode.value |= 0x0004  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        kernel32.SetConsoleMode(hOut, mode)
    except Exception:
        pass


class Style:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    UNDERLINE = "\033[4m"
    
    # Standard Foregrounds
    BLACK = "\033[30m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    
    # Bright Foregrounds
    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_BLUE = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN = "\033[96m"
    BRIGHT_WHITE = "\033[97m"

    # Backgrounds
    BG_DARK = "\033[48;5;234m"
    BG_BLUE = "\033[48;5;18m"
    BG_RED = "\033[48;5;52m"
    BG_GREEN = "\033[48;5;22m"
    BG_AMBER = "\033[48;5;58m"


def colorize(text: str, color: str) -> str:
    return f"{color}{text}{Style.RESET}"


def print_banner():
    banner = f"""{Style.BRIGHT_CYAN}{Style.BOLD}
================================================================================
  TLS ANALYZER — Hybrid Post-Quantum TLS Security & Negotiation Framework
================================================================================{Style.RESET}
  {Style.DIM}Version 2.0.0-URE | Quantum-Resistant Cryptography Research Platform{Style.RESET}
"""
    print(banner)


def print_header(title: str, subtitle: Optional[str] = None):
    print(f"\n{Style.BOLD}{Style.BRIGHT_WHITE}=== {title.upper()} ==={Style.RESET}")
    if subtitle:
        print(f"{Style.DIM}    {subtitle}{Style.RESET}")
    print()


def badge(text: str, level: str) -> str:
    level = level.upper()
    if level in ("SUCCESS", "OK", "POLICY_COMPLIANT", "FAIL_CLOSED"):
        return f"{Style.BG_GREEN}{Style.BRIGHT_GREEN}{Style.BOLD} [{text}] {Style.RESET}"
    elif level in ("WARNING", "WARN", "MEDIUM", "FALLBACK", "HYBRID_PREFERRED"):
        return f"{Style.BG_AMBER}{Style.BRIGHT_YELLOW}{Style.BOLD} [{text}] {Style.RESET}"
    elif level in ("DANGER", "CRITICAL", "HIGH", "POLICY_VIOLATION", "DOWNGRADE", "ERROR", "FAIL"):
        return f"{Style.BG_RED}{Style.BRIGHT_RED}{Style.BOLD} [{text}] {Style.RESET}"
    elif level in ("INFO", "HYBRID_PQC"):
        return f"{Style.BG_BLUE}{Style.BRIGHT_CYAN}{Style.BOLD} [{text}] {Style.RESET}"
    else:
        return f"{Style.DIM}[{text}]{Style.RESET}"


def print_kv(key: str, value: Any, indent: int = 2):
    pad = " " * indent
    k_str = f"{Style.BRIGHT_CYAN}{key}:{Style.RESET}"
    print(f"{pad}{k_str:<32} {value}")


def print_table(headers: List[str], rows: List[List[Any]], indent: int = 2):
    if not rows:
        print(" " * indent + f"{Style.DIM}(No records to display){Style.RESET}")
        return

    col_widths = [len(h) for h in headers]
    for row in rows:
        for idx, val in enumerate(row):
            s_val = str(val)
            # Remove ANSI for width calculation
            clean_len = len(clean_ansi(s_val))
            if clean_len > col_widths[idx]:
                col_widths[idx] = clean_len

    pad = " " * indent
    header_line = pad + "  ".join(f"{Style.BOLD}{Style.BRIGHT_WHITE}{headers[i]:<{col_widths[i]}}{Style.RESET}" for i in range(len(headers)))
    divider_line = pad + "  ".join("-" * col_widths[i] for i in range(len(headers)))

    print(header_line)
    print(f"{Style.DIM}{divider_line}{Style.RESET}")

    for row in rows:
        formatted_cols = []
        for i, val in enumerate(row):
            s_val = str(val)
            clean_len = len(clean_ansi(s_val))
            spacing = col_widths[i] - clean_len
            formatted_cols.append(f"{s_val}{' ' * max(0, spacing)}")
        print(pad + "  ".join(formatted_cols))
    print()


def clean_ansi(text: str) -> str:
    import re
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)
