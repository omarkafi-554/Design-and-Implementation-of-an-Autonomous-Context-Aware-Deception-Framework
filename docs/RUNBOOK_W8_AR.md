# الأسبوع 8 — تكامل النظام (الأوامر بالرسائل، هون الملخص)
0. snapshot باسم before-w8
1. التنصيب: orchestrator.py (watchdog، قفل تشغيل واحد، تنبيه runtime)، tests/test_integration.py، bin/acdf، deploy/acdf-orchestrator.service، docs/issues.md، وruntime.deploy.yaml (نسخة من runtime.yaml مع mode: deploy).
2. acdf check ← كل الأسطر [ok].
3. acdf start ← acdf status.
4. التعافي: kill -9 للخدمة وهي عم تخدم مهاجم ← systemd بيرجّعها، CLEANUP بينظّف، الـ MTD بيكمّل.
5. من Kali: nmap -sS -p- و -sV، hydra على 22 (root بس)، جلسة يدوية باسم test.
6. كل خطأ بينضاف على docs/issues.md.
7. snapshot باسم w8-done.
