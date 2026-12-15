"""모든 CVE 의 P(exploit) 를 미리 계산해 CSV 로 내보낸다.  python -m vrisk.osv.predict
출력: artifacts/models/osv-exploit/<version>/cve_exploit_predictions.csv
      → Spring Boot 가 시작할 때 H2 테이블 cve_exploit_prediction 으로 읽어 들인다.
"""
from __future__ import annotations

import argparse
import json

import pandas as pd

from vrisk.common.config import load_config, paths
from vrisk.common.cvss import impact_norm
from vrisk.osv.model import ExploitModel, latest_model_dir


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="configs/osv_exploit.yaml")
    ap.add_argument("--library-only", action="store_true", help="OSV 생태계가 있는 CVE 만 내보내기(파일 크기↓)")
    args = ap.parse_args()
    cfg = load_config(args.config)
    ps = paths(cfg)

    model_dir = ps.model_dir(cfg["version"])
    if not (model_dir / "model.txt").exists():
        model_dir = latest_model_dir(ps.artifacts)
    model = ExploitModel(model_dir)

    df = pd.read_parquet(ps.processed / "osv_dataset.parquet")
    if args.library_only:
        df = df[df.is_library == 1]
    parts = [model.predict(df.iloc[i:i + 50_000]) for i in range(0, len(df), 50_000)]
    out = pd.concat(parts)
    path = model_dir / "cve_exploit_predictions.csv"
    out.to_csv(path, index=False)                                   # 사람이 열어 보는 용
    out.to_json(model_dir / "cve_exploit_predictions.jsonl", orient="records", lines=True, force_ascii=False)  # Spring 적재용

    # 화면 등급 경계: 시험 구간 r 분포의 분위수(데이터에서 나온 값, 점수 자체에는 영향 없음)
    test = df[df.split == "test"][["cve_id", "cvss_vector"]].merge(out, on="cve_id")
    r = test["p_exploit"] * test["cvss_vector"].map(impact_norm).fillna(0)
    bands = {"critical_min": float(r.quantile(0.99)), "high_min": float(r.quantile(0.95)),
             "medium_min": float(r.quantile(0.80)), "basis": "test split r quantiles 0.99/0.95/0.80"}
    (model_dir / "level_bands.json").write_text(json.dumps(bands, indent=2), encoding="utf-8")
    print("등급 경계(r):", bands)
    print(out["p_exploit"].describe().to_string())
    print(f"saved {path}  ({len(out):,} CVE, model {model.version})")


if __name__ == "__main__":
    main()
