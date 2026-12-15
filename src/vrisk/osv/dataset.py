"""CVE 단위 학습 테이블 만들기.  python -m vrisk.osv.dataset
출력: data/processed/osv_dataset.parquet  (특성 + 라벨 + split)
"""
from __future__ import annotations

import argparse

import pandas as pd

from vrisk.common.config import load_config, paths
from vrisk.osv.features import finalize, load_nvd, load_osv_ecosystems
from vrisk.osv.labels import attach_labels, build_label_dates


def assign_split(published: pd.Series, split: dict) -> pd.Series:
    s = pd.Series("future", index=published.index)
    s[published <= split["test_end"]] = "test"
    s[published <= split["valid_end"]] = "valid"
    s[published <= split["train_end"]] = "train"
    return s


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="configs/osv_exploit.yaml")
    args = ap.parse_args()
    cfg = load_config(args.config)
    ps = paths(cfg)

    print("NVD 읽는 중…")
    nvd = load_nvd(ps.raw / "nvd")
    print("OSV 생태계 매핑…")
    osv = load_osv_ecosystems(ps.raw / "osv")
    print("라벨 날짜…")
    labels = build_label_dates(ps.raw)

    # CWE 범주 목록은 학습 구간에서만 정한다(미래 정보 차단)
    train_mask = nvd["published"] <= cfg["split"]["train_end"]
    first_cwe = nvd.loc[train_mask, "cwe_list"].fillna("").str.split(";").str[0]
    cwe_vocab = [c for c in first_cwe.value_counts().index if c][: cfg["features"]["top_cwe"]]

    df = finalize(nvd, osv, cwe_vocab)
    df = attach_labels(df, labels, cfg["label"]["horizon_days"], cfg["label"]["data_cutoff"])
    df["split"] = assign_split(df["published"], cfg["split"])

    # 누수 검사: 학습 행에 미래 날짜가 섞였는지
    assert df.loc[df.split == "train", "published"].max() <= pd.Timestamp(cfg["split"]["train_end"]) + pd.Timedelta(days=1)

    out = ps.processed / "osv_dataset.parquet"
    df.to_parquet(out, index=False)
    (ps.processed / "cwe_vocab.txt").write_text("\n".join(cwe_vocab), encoding="utf-8")

    summary = (df[df.label_complete].groupby("split")
               .agg(n=("cve_id", "size"), pos_any=("y_any", "sum"), pos_wild=("y_wild", "sum"),
                    lib=("is_library", "sum")))
    summary["rate_any"] = (summary.pos_any / summary.n).round(4)
    print(summary.to_string())
    print(f"saved {out}  (전체 {len(df):,}행)")


if __name__ == "__main__":
    main()
