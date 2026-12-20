"""Configuration loader supporting YAML/JSON configuration files with safe fallback."""
import os
import json
from pathlib import Path
from typing import Dict, Any, Optional

try:
    import yaml
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False


def safe_load_yaml(file_path: Path) -> Dict[str, Any]:
    if not file_path.exists():
        return {}
    
    text = file_path.read_text(encoding="utf-8")
    if HAVE_YAML:
        try:
            return yaml.safe_load(text) or {}
        except Exception:
            pass

    # Basic JSON or simple YAML fallback parser
    try:
        return json.loads(text)
    except Exception:
        pass

    # Parse simple key-value/indent lines for standalone operation
    data: Dict[str, Any] = {}
    current_section: Optional[str] = None
    for line in text.splitlines():
        line_str = line.strip()
        if not line_str or line_str.startswith("#"):
            continue
        if ":" in line_str:
            key, val = line_str.split(":", 1)
            key = key.strip()
            val = val.strip().strip("'\"")
            if not val:
                current_section = key
                data[current_section] = {}
            elif current_section:
                data[current_section][key] = val
            else:
                data[key] = val
    return data


class ConfigManager:
    def __init__(self, config_dir: Optional[Path] = None):
        if config_dir is None:
            self.config_dir = Path(__file__).resolve().parent.parent.parent / "config"
        else:
            self.config_dir = Path(config_dir)

    def load_policies(self) -> Dict[str, Any]:
        p = self.config_dir / "policies.yaml"
        loaded = safe_load_yaml(p)
        if "policies" in loaded:
            return loaded["policies"]
        return {
            "classical_allowed": {
                "name": "CLASSICAL_ALLOWED",
                "required_group": None,
                "allow_classical": True,
                "description": "Classical key exchange is permitted without policy warning.",
            },
            "hybrid_preferred": {
                "name": "HYBRID_PREFERRED",
                "preferred_group": "X25519MLKEM768",
                "allow_classical_fallback": True,
                "description": "Hybrid negotiation is preferred; classical fallback is permitted for compatibility but flagged.",
            },
            "hybrid_required": {
                "name": "HYBRID_REQUIRED",
                "required_group": "X25519MLKEM768",
                "allow_classical_fallback": False,
                "description": "Hybrid post-quantum key exchange is strictly required. Any classical negotiation is a policy violation.",
            },
        }

    def load_implementations(self) -> Dict[str, Any]:
        p = self.config_dir / "implementations.yaml"
        return safe_load_yaml(p)

    def load_experiments(self) -> Dict[str, Any]:
        p = self.config_dir / "experiments.yaml"
        loaded = safe_load_yaml(p)
        if "scenarios" in loaded and loaded["scenarios"]:
            return loaded["scenarios"]
        # If flat dictionary with scenario keys
        scenarios = {k: v for k, v in loaded.items() if k != "scenarios"}
        if scenarios:
            return scenarios
        return {}
