"""CVSS v3 벡터 파싱. 상수는 CVSS v3.1 명세(first.org) 값 그대로."""
from __future__ import annotations

CIA_WEIGHT = {"H": 0.56, "L": 0.22, "N": 0.0}
ISS_MAX = 1 - (1 - 0.56) ** 3  # 0.914816


def parse_vector(vector: str | None) -> dict[str, str]:
    if not isinstance(vector, str) or not vector.startswith("CVSS:3"):
        return {}
    parts = vector.split("/")[1:]
    return dict(p.split(":", 1) for p in parts if ":" in p)


def impact_norm(vector: str | None) -> float | None:
    """ISS / ISS_MAX, 0~1. 벡터가 없으면 None."""
    m = parse_vector(vector)
    if not all(k in m for k in ("C", "I", "A")):
        return None
    iss = 1 - (1 - CIA_WEIGHT[m["C"]]) * (1 - CIA_WEIGHT[m["I"]]) * (1 - CIA_WEIGHT[m["A"]])
    return iss / ISS_MAX
