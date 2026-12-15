# Semgrep 코드 위험 모델 (2단계)

OSV 와 같은 패턴으로 붙인다.
- labels.py   : OWASP Benchmark expectedresults, OpenSSF CVE Benchmark 패치 전후 → 결과별 TP/FP 라벨
- features.py : 규칙 id, CWE, severity, 파일 경로·언어, 같은 파일 결과 수, 코드 토큰
- train.py    : 모델 A = P(실제 취약) LightGBM + isotonic (OSV train.py 와 같은 구조)
- cwe_prior.py: 모델 B = P(공격|CWE) 경험적 베이즈, NVD 라벨은 osv/labels.py 재사용
- predict.py  : cwe_exploit_prior.csv (Spring H2 표), 모델 A 는 FastAPI /v1/semgrep/score
r = P(실제 취약) × P(공격|CWE) × I(CWE)  → OSV 의 r 과 같은 단위
