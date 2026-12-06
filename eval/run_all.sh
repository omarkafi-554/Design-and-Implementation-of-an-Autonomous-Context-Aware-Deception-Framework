#!/bin/sh
cd "$(dirname "$0")"
python3 kali_runner.py --scenario S1 --start-rep 8 --reps 3 --first 37 --gap 60
python3 kali_runner.py --scenario S2 --start-rep 4 --reps 7 --first 43 --gap 60
python3 kali_runner.py --scenario S3 --reps 10 --first 50 --gap 15
echo "[+] run_all done $(date)"
