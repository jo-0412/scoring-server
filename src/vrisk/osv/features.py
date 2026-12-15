"""특성 만들기. 규칙: CVE 공개 시점(+7일)에 알 수 있던 값만 쓴다.

- KEV/Exploit-DB/Metasploit 등재, EPSS 는 특성에 넣지 않는다(라벨 누수).
- NVD 참조 링크의 'Exploit' 태그는 나중에 붙는 경우가 많아 빼고 센다.
- 한계: NVD 의 CVSS·CWE 는 공개 뒤 수정될 수 있다(현재 스냅샷 사용). 보고서에 한계로 적는다.
"""
from __future__ import annotations

import json
import lzma
import re
import zipfile
from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

from vrisk.common.cvss import parse_vector

CVSS_KEYS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
KEYWORDS = {
    "kw_rce": r"remote code execution|execute arbitrary (code|commands)",
    "kw_unauth": r"unauthenticated|without authentication|remote attackers?",
    "kw_deserial": r"deserializ",
    "kw_sqli": r"sql injection",
    "kw_cmdi": r"command injection|os command",
    "kw_traversal": r"path traversal|directory traversal|\.\./",
    "kw_xss": r"cross-site scripting|\bxss\b",
    "kw_ssrf": r"server-side request forgery|\bssrf\b",
    "kw_overflow": r"buffer overflow|out-of-bounds write|heap overflow",
    "kw_auth_bypass": r"authentication bypass|bypass authentication",
    "kw_dos": r"denial of service",
    "kw_poc": r"proof of concept|\bpoc\b|publicly available",
}
# 모델에 들어가는 열(순서 고정). 범주형은 CAT_COLS.
CAT_COLS = [f"cvss_{k}" for k in CVSS_KEYS] + ["cvss_version", "cwe_top", "cna_type", "ecosystem"]
NUM_COLS = ["n_cwe", "n_cpe", "n_vendors", "n_refs", "n_ref_domains", "n_patch_refs",
            "n_advisory_refs", "has_github_ref", "desc_len", "is_library"] + list(KEYWORDS)
FEATURE_COLS = CAT_COLS + NUM_COLS


# ---------- NVD ----------
def iter_nvd_items(nvd_dir: Path):
    for f in sorted(nvd_dir.glob("CVE-*.json.xz")):
        with lzma.open(f, "rt", encoding="utf-8") as fh:
            data = json.load(fh)
        yield from data.get("cve_items") or data.get("vulnerabilities") or []


def _pick_cvss(metrics: dict) -> tuple[str | None, str]:
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        ms = metrics.get(key) or []
        if ms:
            prim = [m for m in ms if m.get("type") == "Primary"] or ms
            return prim[0]["cvssData"]["vectorString"], ver
    return None, "none"


def nvd_row(item: dict) -> dict | None:
    item = item.get("cve", item)  # NVD API 형식과 fkie 형식 모두 허용
    if item.get("vulnStatus") == "Rejected":
        return None
    vector, ver = _pick_cvss(item.get("metrics") or {})
    vec = parse_vector(vector)
    cwes = sorted({d["value"] for w in item.get("weaknesses") or [] for d in w.get("description") or []
                   if d.get("value", "").startswith("CWE-")})
    cpes = [m["criteria"] for cfg in item.get("configurations") or [] for node in cfg.get("nodes") or []
            for m in node.get("cpeMatch") or [] if m.get("vulnerable")]
    vendors = {c.split(":")[3] for c in cpes if c.count(":") > 4}
    refs = [r for r in item.get("references") or [] if "Exploit" not in (r.get("tags") or [])]
    domains = {urlparse(r.get("url", "")).netloc.lower() for r in refs}
    desc = next((d["value"] for d in item.get("descriptions") or [] if d.get("lang") == "en"), "")
    src = item.get("sourceIdentifier", "")
    row = {
        "cve_id": item["id"],
        "published": item.get("published"),
        "cvss_vector": vector,
        "cvss_version": ver,
        "cwe_list": ";".join(cwes),
        "n_cwe": len(cwes),
        "n_cpe": len(cpes),
        "n_vendors": len(vendors),
        "n_refs": len(refs),
        "n_ref_domains": len(domains),
        "n_patch_refs": sum("Patch" in (r.get("tags") or []) for r in refs),
        "n_advisory_refs": sum(any("Advisory" in t for t in (r.get("tags") or [])) for r in refs),
        "has_github_ref": int(any(d.endswith("github.com") for d in domains)),
        "desc_len": len(desc),
        "cna_type": "mitre" if src == "cve@mitre.org" else ("github" if "github" in src else "other"),
    }
    for k in CVSS_KEYS:
        row[f"cvss_{k}"] = vec.get(k, "NA")
    low = desc.lower()
    for name, pat in KEYWORDS.items():
        row[name] = int(re.search(pat, low) is not None)
    return row


def load_nvd(nvd_dir: Path) -> pd.DataFrame:
    rows = [r for it in iter_nvd_items(nvd_dir) if (r := nvd_row(it))]
    df = pd.DataFrame(rows)
    df["published"] = pd.to_datetime(df["published"], errors="coerce").dt.tz_localize(None)
    return df.dropna(subset=["published"])


# ---------- OSV ----------
def load_osv_ecosystems(osv_dir: Path) -> pd.DataFrame:
    """cve_id → 생태계(여러 개면 첫 번째). OSV id/aliases 에 들어있는 CVE 를 모은다."""
    pairs = {}
    for z in sorted(osv_dir.glob("*.zip")):
        eco = z.stem
        with zipfile.ZipFile(z) as zf:
            for name in zf.namelist():
                rec = json.loads(zf.read(name))
                for alias in [rec.get("id", "")] + (rec.get("aliases") or []):
                    if alias.startswith("CVE-"):
                        pairs.setdefault(alias, eco)
    return pd.DataFrame(list(pairs.items()), columns=["cve_id", "ecosystem"])


# ---------- 최종 특성 행렬 ----------
def finalize(df: pd.DataFrame, osv: pd.DataFrame, cwe_vocab: list[str]) -> pd.DataFrame:
    out = df.merge(osv, on="cve_id", how="left")
    out["ecosystem"] = out["ecosystem"].fillna("none")
    out["is_library"] = (out["ecosystem"] != "none").astype(int)
    first_cwe = out["cwe_list"].fillna("").str.split(";").str[0]
    out["cwe_top"] = first_cwe.where(first_cwe.isin(cwe_vocab), "OTHER").replace("", "NONE")
    return out


def select_features(drop: list[str] | None = None) -> list[str]:
    drop = set(drop or [])
    return [c for c in FEATURE_COLS if c not in drop]


def to_model_matrix(df: pd.DataFrame, categories: dict[str, list[str]], cols: list[str]) -> pd.DataFrame:
    """학습 때 저장한 열 목록·범주 목록으로 인코딩 → 학습/추론이 같은 코드를 보장."""
    X = df[cols].copy()
    for c in cols:
        if c in CAT_COLS:
            X[c] = pd.Categorical(X[c].astype(str), categories=categories[c])
        else:
            X[c] = pd.to_numeric(X[c], errors="coerce").astype(float)
    return X
