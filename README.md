# scoring-server — OSV 공격 확률 모델 (학습·추론)

    cd scoring-server
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    bash run.sh all        # 내려받기 → 학습 테이블 → 학습 → 예측 (약 10분)
    bash run.sh serve      # (선택) FastAPI, 포트 8090

결과: artifacts/models/osv-exploit/<version>/
  model.txt, calibrator.joblib, feature_spec.json, metrics.json, feature_importance.csv,
  level_bands.json, cve_exploit_predictions.{csv,jsonl}
backend 는 ../../scoring-server/.../cve_exploit_predictions.jsonl 을 시작할 때 H2 로 읽는다
(backend/src/main/resources/application.yml 의 risk.ml.predictions-path).
새 실험은 configs/osv_exploit.yaml 의 version 을 올리고 다시 train/predict.
