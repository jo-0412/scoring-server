"""학습 → 보정 → 평가 → 저장.  python -m vrisk.osv.train

- train(~2022) 으로 LightGBM 학습, valid(2023) 로 조기 종료
- valid 예측으로 isotonic 보정기 학습
- test(2024~2025-11) 는 맨 마지막에 한 번만 평가 (튜닝에 쓰지 않음)
산출물: artifacts/models/osv-exploit/<version>/
"""
from __future__ import annotations

import argparse
import json
import subprocess
from datetime import datetime, timezone

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score

from vrisk.common.config import load_config, paths
from vrisk.osv.features import CAT_COLS, select_features, to_model_matrix


def ece(y: np.ndarray, p: np.ndarray, bins: int = 15) -> float:
    """기대 보정 오차: 예측 확률과 실제 비율의 차이(작을수록 '확률'로 믿을 수 있음)."""
    edges = np.quantile(p, np.linspace(0, 1, bins + 1))
    idx = np.clip(np.searchsorted(edges, p, side="right") - 1, 0, bins - 1)
    err = 0.0
    for b in range(bins):
        m = idx == b
        if m.any():
            err += m.mean() * abs(p[m].mean() - y[m].mean())
    return float(err)


def metrics(y: np.ndarray, p: np.ndarray) -> dict:
    if y.sum() == 0 or y.sum() == len(y):
        return {"n": int(len(y)), "pos": int(y.sum())}
    return {
        "n": int(len(y)), "pos": int(y.sum()), "base_rate": float(y.mean()),
        "pr_auc": float(average_precision_score(y, p)),
        "roc_auc": float(roc_auc_score(y, p)),
        "brier": float(brier_score_loss(y, p)),
        "ece": ece(y, p),
    }


def git_rev() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], text=True).strip()
    except Exception:
        return "unknown"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="configs/osv_exploit.yaml")
    ap.add_argument("--label", default="y_any", choices=["y_any", "y_wild"])
    args = ap.parse_args()
    cfg = load_config(args.config)
    ps = paths(cfg)

    df = pd.read_parquet(ps.processed / "osv_dataset.parquet")
    df = df[df.label_complete]
    tr, va, te = (df[df.split == s] for s in ("train", "valid", "test"))
    cols = select_features(cfg["features"].get("drop"))
    cat_cols = [c for c in CAT_COLS if c in cols]
    categories = {c: sorted(tr[c].astype(str).unique().tolist()) for c in cat_cols}
    Xtr, Xva, Xte = (to_model_matrix(d, categories, cols) for d in (tr, va, te))
    ytr, yva, yte = (d[args.label].to_numpy() for d in (tr, va, te))
    print(f"train {len(tr):,} (양성 {ytr.sum():,}) / valid {len(va):,} ({yva.sum():,}) / test {len(te):,} ({yte.sum():,})")

    # 1) LightGBM
    booster = lgb.train(
        cfg["lightgbm"],
        lgb.Dataset(Xtr, ytr, categorical_feature=cat_cols),
        num_boost_round=cfg["num_boost_round"],
        valid_sets=[lgb.Dataset(Xva, yva, categorical_feature=cat_cols)],
        callbacks=[lgb.early_stopping(cfg["early_stopping_rounds"]), lgb.log_evaluation(200)],
    )

    # 2) isotonic 보정 (valid 예측 → 실제 비율)
    raw_va = booster.predict(Xva, num_iteration=booster.best_iteration)
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0).fit(raw_va, yva)

    def prob(X: pd.DataFrame) -> np.ndarray:
        return iso.predict(booster.predict(X, num_iteration=booster.best_iteration))

    # 3) 평가: test 전체, 라이브러리(OSV) 부분집합, KEV 라벨 기준
    p_te = prob(Xte)
    lib = te["is_library"].to_numpy() == 1
    report = {
        "test_all": metrics(yte, p_te),
        "test_library": metrics(yte[lib], p_te[lib]),
        "test_all_vs_kev": metrics(te["y_wild"].to_numpy(), p_te),
        "valid_uncalibrated": metrics(yva, raw_va),
    }
    # 비교 기준: 같은 특성의 로지스틱 회귀 (모델이 복잡할 이유가 있는지 확인)
    dummies = pd.get_dummies(pd.concat([Xtr, Xte]), columns=cat_cols).fillna(0)
    lr = LogisticRegression(max_iter=5000).fit(dummies.iloc[: len(Xtr)], ytr)
    report["baseline_logreg_test"] = metrics(yte, lr.predict_proba(dummies.iloc[len(Xtr):])[:, 1])
    print(json.dumps(report, indent=2, ensure_ascii=False))

    # 4) 저장
    out = ps.model_dir(cfg["version"])
    out.mkdir(parents=True, exist_ok=True)
    booster.save_model(out / "model.txt", num_iteration=booster.best_iteration)
    joblib.dump(iso, out / "calibrator.joblib")
    spec = {
        "version": cfg["version"], "label": args.label, "feature_cols": cols,
        "categories": categories, "best_iteration": booster.best_iteration,
        "split": cfg["split"], "horizon_days": cfg["label"]["horizon_days"],
        "trained_at": datetime.now(timezone.utc).isoformat(), "git": git_rev(),
    }
    (out / "feature_spec.json").write_text(json.dumps(spec, indent=2, ensure_ascii=False), encoding="utf-8")
    (out / "metrics.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    imp = pd.Series(booster.feature_importance("gain"), index=cols).sort_values(ascending=False)
    imp.to_csv(out / "feature_importance.csv", header=["gain"])
    print(f"saved {out}")


if __name__ == "__main__":
    main()
