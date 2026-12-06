# Live switch A3 -> E (2026-10-21T12:19:32Z)
Rule: PREREG_AMENDMENT_2 - E1 passed (0.0009 / macro 0.0026), E2 passed (KYPO 0.9398).
Model: models/model_E_v2.joblib  cfa7b15ef201ca20c49e0b2a4baf4f5a11fd7334b8af4f7d302ef37dcf414c22
live_classify.py: b4c6ebfe486af774ef5ed2fa82c337406809283374f8d436beb55a15c9fce37e
test_classify_vote.py: 20413090b09aae528777ba4eb816f6ed49700e2c1bd75013c62bd767554af632
config.yaml: 8baf45ae3e6295afd12097fbeb9ba648f4b0aaae01cc6b427602302ca3d40d35
Env: pyyaml 6.0.2 added to .venv (--no-deps), ML stack unchanged. Orchestrator runs from .venv.
Tests: run_tests.sh all 6 files passed; test_parity [E] 17/17, 0 mismatches.
Smoke test (Kali, root): typed -> Human p=1.0; pasted -> Bot p=0.0. action LOG_ONLY.
Rollback: cp ~/backups/config_A3_2026-10-21.yaml orchestrator/config.yaml
