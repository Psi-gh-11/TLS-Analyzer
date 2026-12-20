"""Input validation and security sanitization."""
import re
import ipaddress
from typing import Tuple


def validate_target(target: str) -> Tuple[bool, str]:
    if not target or not target.strip():
        return False, "Target hostname or IP cannot be empty."
    target = target.strip()
    if target.startswith("-"):
        return False, "Target cannot start with a dash."

    # Try IP address
    try:
        ipaddress.ip_address(target)
        return True, ""
    except ValueError:
        pass

    # Try valid domain name or localhost
    if target.lower() == "localhost":
        return True, ""

    if re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*\.?", target):
        return True, ""

    return False, f"Invalid target hostname or IP: {target}"


def validate_port(port: int) -> Tuple[bool, str]:
    if not (1 <= port <= 65535):
        return False, f"Port must be between 1 and 65535, got {port}"
    return True, ""


def validate_groups(groups_str: str) -> Tuple[bool, str]:
    if not groups_str or not groups_str.strip():
        return False, "Groups string cannot be empty."
    # Prevent command injection
    if any(ch in groups_str for ch in "\r\n;|&`$<>\"'"):
        return False, "Groups string contains prohibited characters."
    return True, ""
