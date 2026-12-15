#!/usr/bin/env bash
# 사용법: bash run.sh all | download | dataset | train | predict | serve
set -e
cd "$(dirname "$0")"
export PYTHONPATH=src
case "${1:-all}" in
  download) python -m vrisk.osv.download ;;
  dataset)  python -m vrisk.osv.dataset ;;
  train)    python -m vrisk.osv.train ;;
  predict)  python -m vrisk.osv.predict ;;
  serve)    uvicorn vrisk.serve.app:app --port 8090 ;;
  all)      python -m vrisk.osv.download && python -m vrisk.osv.dataset \
            && python -m vrisk.osv.train && python -m vrisk.osv.predict ;;
  *) echo "사용법: $0 all|download|dataset|train|predict|serve"; exit 1 ;;
esac
