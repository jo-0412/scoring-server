"""라벨: CVE별 '처음 공격 증거가 확인된 날짜'를 만든다.

y_any  = KEV ∪ Exploit-DB ∪ Metasploit 중 가장 이른 날짜가 공개일 + horizon 이내
y_wild = KEV 만 (실제 악용). 평가 보고용.
날짜 기준
- KEV: dateAdded
- Exploit-DB: date_published
- Metasploit: mod_time (모듈 최초 작성일이 메타데이터에 없어 마지막 수정일 사용 → 늦게 잡히는 쪽이라 양성을 덜 세는 보수적 근사)
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pandas as pd

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def kev_dates(path: Path) -> pd.DataFrame:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = [(v["cveID"], v["dateAdded"]) for v in data["vulnerabilities"]]
    return pd.DataFrame(rows, columns=["cve_id", "date"]).assign(source="kev")


def exploitdb_dates(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path, usecols=["codes", "date_published"], dtype=str)
    rows = []
    for codes, date in zip(df["codes"].fillna(""), df["date_published"]):
        for cve in CVE_RE.findall(codes):
            rows.append((cve, date))
    return pd.DataFrame(rows, columns=["cve_id", "date"]).assign(source="exploitdb")


def msf_dates(path: Path) -> pd.DataFrame:
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for mod in data.values():
        if mod.get("type") != "exploit":
            continue
        date = (mod.get("mod_time") or "")[:10]
        for ref in mod.get("references") or []:
            if CVE_RE.fullmatch(ref):
                rows.append((ref, date))
    return pd.DataFrame(rows, columns=["cve_id", "date"]).assign(source="metasploit")


def build_label_dates(raw: Path) -> pd.DataFrame:
    """cve_id, first_any, first_kev 한 줄씩."""
    lab = raw / "labels"
    ev = pd.concat([
        kev_dates(lab / "kev.json"),
        exploitdb_dates(lab / "files_exploits.csv"),
        msf_dates(lab / "msf_modules.json"),
    ])
    ev["date"] = pd.to_datetime(ev["date"], errors="coerce")
    ev = ev.dropna(subset=["date"])
    first_any = ev.groupby("cve_id")["date"].min().rename("first_any")
    first_kev = ev[ev.source == "kev"].groupby("cve_id")["date"].min().rename("first_kev")
    return pd.concat([first_any, first_kev], axis=1).reset_index()


def attach_labels(df: pd.DataFrame, label_dates: pd.DataFrame, horizon_days: int, cutoff: str) -> pd.DataFrame:
    """df(cve_id, published)에 y_any, y_wild, label_complete 를 붙인다."""
    out = df.merge(label_dates, on="cve_id", how="left")
    deadline = out["published"] + pd.Timedelta(days=horizon_days)
    out["y_any"] = (out["first_any"].notna() & (out["first_any"] <= deadline)).astype(int)
    out["y_wild"] = (out["first_kev"].notna() & (out["first_kev"] <= deadline)).astype(int)
    # 관찰 기간이 horizon 을 다 채우지 못한 CVE 는 음성인지 알 수 없다 → 학습·평가 제외
    out["label_complete"] = deadline <= pd.Timestamp(cutoff)
    return out
