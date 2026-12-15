"""추론 API (선택).  uvicorn vrisk.serve.app:app --port 8090

Spring 의 H2 표에 없는 CVE(모델 배포 뒤 새로 나온 CVE)만 여기에 묻는다.
- GET  /health
- GET  /v1/osv/score/{cve_id}      미리 계산한 표에서 찾기
- POST /v1/osv/score               NVD CVE JSON(한 건)을 받아 즉석 계산
"""
from __future__ import annotations

import os
from pathlib import Path

import pandas as pd
from fastapi import FastAPI, HTTPException

from vrisk.common.config import load_config, paths
from vrisk.osv.features import finalize, nvd_row
from vrisk.osv.model import ExploitModel, latest_model_dir

cfg = load_config(os.environ.get("VRISK_CONFIG", "configs/osv_exploit.yaml"))
ps = paths(cfg)
MODEL_DIR = Path(os.environ.get("VRISK_MODEL_DIR") or latest_model_dir(ps.artifacts))
model = ExploitModel(MODEL_DIR)
_pred_path = MODEL_DIR / "cve_exploit_predictions.csv"
table = pd.read_csv(_pred_path).set_index("cve_id") if _pred_path.exists() else pd.DataFrame()
cwe_vocab = (ps.processed / "cwe_vocab.txt").read_text(encoding="utf-8").split("\n") \
    if (ps.processed / "cwe_vocab.txt").exists() else []
osv_map = pd.read_parquet(ps.processed / "osv_dataset.parquet", columns=["cve_id", "ecosystem"]) \
    if (ps.processed / "osv_dataset.parquet").exists() else pd.DataFrame(columns=["cve_id", "ecosystem"])

app = FastAPI(title="vrisk", version=model.version)


@app.get("/health")
def health():
    return {"status": "ok", "model_version": model.version, "table_rows": len(table)}


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@app.get("/v1/osv/score/{cve_id}")
def score_cached(cve_id: str, fetch: bool = False):
    if cve_id not in table.index:
        if not fetch:
            raise HTTPException(404, "표에 없는 CVE 입니다. ?fetch=true 또는 POST 로 NVD JSON 을 보내세요.")
        import requests  # 새 CVE: NVD 에서 한 건 받아 즉석 계산
        r = requests.get(NVD_API, params={"cveId": cve_id}, timeout=15)
        r.raise_for_status()
        vulns = r.json().get("vulnerabilities") or []
        if not vulns:
            raise HTTPException(404, "NVD 에 없는 CVE 입니다.")
        return score_nvd(vulns[0])
    r = table.loc[cve_id]
    return {"cve_id": cve_id, "p_exploit": float(r.p_exploit), "model_version": r.model_version,
            "shap_top": r.shap_top, "source": "table"}


@app.post("/v1/osv/score")
def score_nvd(item: dict):
    row = nvd_row(item)
    if row is None:
        raise HTTPException(422, "Rejected 상태이거나 읽을 수 없는 CVE 입니다.")
    df = finalize(pd.DataFrame([row]), osv_map, cwe_vocab)
    out = model.predict(df).iloc[0]
    return {"cve_id": out.cve_id, "p_exploit": float(out.p_exploit), "model_version": out.model_version,
            "shap_top": out.shap_top, "source": "computed"}
