from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

ML_ROOT = Path(__file__).resolve().parents[3]  # .../ml


@dataclass
class Paths:
    raw: Path
    processed: Path
    artifacts: Path

    def model_dir(self, version: str) -> Path:
        return self.artifacts / version


def load_config(path: str | Path = "configs/osv_exploit.yaml") -> dict:
    p = Path(path)
    if not p.is_absolute():
        p = ML_ROOT / p
    with open(p, encoding="utf-8") as f:
        return yaml.safe_load(f)


def paths(cfg: dict) -> Paths:
    data = ML_ROOT / cfg["data_dir"]
    ps = Paths(raw=data / "raw", processed=data / "processed", artifacts=ML_ROOT / cfg["artifact_dir"])
    for d in (ps.raw, ps.processed, ps.artifacts):
        d.mkdir(parents=True, exist_ok=True)
    return ps
