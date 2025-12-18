from __future__ import annotations

import json
from pathlib import Path
from typing import Dict


_CONFIG_DIR = Path(__file__).resolve().parents[2] / "config" / "port_maps"


def _load_json_file(name: str) -> Dict:
    path = _CONFIG_DIR / name
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def get_proto_map() -> Dict[int, str]:
    data = _load_json_file("protocols.json")
    try:
        return {int(k): v for k, v in data.items()}
    except Exception:
        return {}


def get_port_service_map() -> Dict[int, str]:
    data = _load_json_file("services.json")
    try:
        return {int(k): v for k, v in data.items()}
    except Exception:
        return {}
