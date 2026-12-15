"""원천 데이터 내려받기.  python -m vrisk.osv.download

- NVD: fkie-cad/nvd-json-data-feeds 연도별 피드(NVD API 미러, 매일 갱신)
- KEV: cisagov/kev-data
- Exploit-DB: files_exploits.csv (codes 열에 CVE)
- Metasploit: modules_metadata_base.json (references 에 CVE)
- OSV: 생태계별 all.zip (CVE ↔ 라이브러리 생태계 연결용)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
from pathlib import Path

import requests

from vrisk.common.config import load_config, paths

NVD_URL = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/latest/download/CVE-{year}.json.xz"
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"


def fetch(url: str, dest: Path, force: bool = False) -> None:
    if dest.exists() and not force:
        print(f"skip  {dest.name} (이미 있음)")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with requests.get(url, stream=True, timeout=120) as r:
        r.raise_for_status()
        with open(tmp, "wb") as f:
            for chunk in r.iter_content(1 << 20):
                f.write(chunk)
    tmp.rename(dest)
    print(f"saved {dest}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="configs/osv_exploit.yaml")
    ap.add_argument("--force", action="store_true", help="이미 받은 파일도 다시 받기")
    args = ap.parse_args()
    cfg = load_config(args.config)
    raw = paths(cfg).raw

    y0, y1 = cfg["nvd_years"]
    for y in range(y0, y1 + 1):
        fetch(NVD_URL.format(year=y), raw / "nvd" / f"CVE-{y}.json.xz", args.force)
    fetch(KEV_URL, raw / "labels" / "kev.json", args.force)
    fetch(EXPLOITDB_URL, raw / "labels" / "files_exploits.csv", args.force)
    fetch(MSF_URL, raw / "labels" / "msf_modules.json", args.force)
    for eco in cfg["osv_ecosystems"]:
        fetch(OSV_URL.format(eco=eco), raw / "osv" / f"{eco}.zip", args.force)

    # 언제 받은 데이터인지 남긴다(라벨 검열 기준일 확인용)
    (raw / "DOWNLOADED_AT.json").write_text(
        json.dumps({"downloaded_at": dt.date.today().isoformat()}), encoding="utf-8")


if __name__ == "__main__":
    main()
