"""저장된 모델을 읽어 확률과 SHAP 상위 기여를 계산하는 공용 코드 (배치 예측·API 공용)."""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import lightgbm as lgb
import numpy as np
import pandas as pd

from vrisk.osv.features import to_model_matrix


class ExploitModel:
    def __init__(self, model_dir: Path):
        self.dir = Path(model_dir)
        self.spec = json.loads((self.dir / "feature_spec.json").read_text(encoding="utf-8"))
        self.booster = lgb.Booster(model_file=str(self.dir / "model.txt"))
        self.iso = joblib.load(self.dir / "calibrator.joblib")
        self.version = self.spec["version"]

    def matrix(self, df: pd.DataFrame) -> pd.DataFrame:
        return to_model_matrix(df, self.spec["categories"], self.spec["feature_cols"])

    def predict(self, df: pd.DataFrame, top_k: int = 3) -> pd.DataFrame:
        X = self.matrix(df)
        p = self.iso.predict(self.booster.predict(X))
        # LightGBM 내장 TreeSHAP: 열마다 log-odds 기여, 마지막 열은 기댓값
        contrib = self.booster.predict(X, pred_contrib=True)[:, :-1]
        tops = []
        for row_vals, row_c in zip(X.itertuples(index=False), contrib):
            order = np.argsort(-np.abs(row_c))[:top_k]
            tops.append(json.dumps([
                {"feature": self.spec["feature_cols"][i], "value": str(row_vals[i]), "contribution": round(float(row_c[i]), 4)}
                for i in order], ensure_ascii=False))
        return pd.DataFrame({"cve_id": df["cve_id"].to_numpy(), "p_exploit": np.round(p, 6),
                             "model_version": self.version, "shap_top": tops})


def latest_model_dir(artifact_dir: Path) -> Path:
    dirs = sorted(d for d in Path(artifact_dir).iterdir() if (d / "model.txt").exists())
    if not dirs:
        raise FileNotFoundError(f"모델이 없습니다: {artifact_dir}")
    return dirs[-1]
