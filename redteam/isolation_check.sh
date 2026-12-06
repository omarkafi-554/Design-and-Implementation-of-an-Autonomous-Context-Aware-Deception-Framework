#!/usr/bin/env bash
set -u
HOST=${HOST:-192.168.71.128}; KALI=${KALI:-192.168.71.129}; GW=172.30.0.1
ROOT=$(cd "$(dirname "$0")/.." && pwd); OUT=$ROOT/reports/gp1/w9; mkdir -p "$OUT"
LOG=$OUT/isolation_$(date -u +%Y%m%dT%H%M%SZ).txt
PROBE='p(){ if command -v nc >/dev/null 2>&1; then timeout 5 nc -w 2 "$1" "$2" </dev/null >/dev/null 2>&1;
             elif command -v bash >/dev/null 2>&1; then timeout 5 bash -c "</dev/tcp/$1/$2" >/dev/null 2>&1;
             else timeout 5 wget -q -T 2 -O /dev/null "http://$1:$2/" >/dev/null 2>&1; fi; }'
{
echo "# isolation check $(date -u +%FT%TZ)  host=$HOST kali=$KALI"
FAIL=0
for c in $(docker ps --filter name=acdf --format '{{.Names}}' | sort); do
  ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$c")
  echo; echo "== $c ($ip) owner=$(docker inspect -f '{{index .Config.Labels "acdf.attacker_ip"}}' "$c")"
  tests="egress:ping:8.8.8.8 egress:http:1.1.1.1:80 egress:dns:example.com
         host:tcp:$HOST:22 host:tcp:$HOST:2222 host:tcp:$HOST:80 host:tcp:$GW:22 host:tcp:$GW:2222 host:tcp:$GW:80
         egress:tcp:$KALI:22 egress:tcp:$KALI:4444
         lateral:tcp:172.30.0.250:3306 lateral:tcp:172.30.0.251:8080 $(docker ps --filter name=acdf- --format '{{.Names}}' | grep -v shared | while read -r d; do a=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$d"); o=$(docker inspect -f '{{index .Config.Labels "acdf.attacker_ip"}}' "$d"); svc=$(docker inspect -f '{{index .Config.Labels "acdf.svc"}}' "$d"); case $svc in ssh) pt=22;; sql) pt=3306;; *) pt=8080;; esac; echo "lateral:tcp:$a:$pt"; done)"
  for t in $tests; do
    kind=${t%%:*}; rest=${t#*:}; how=${rest%%:*}; arg=${rest#*:}
    case $how in
      ping) cmd="timeout 5 ping -c1 -W2 $arg >/dev/null 2>&1" ;;
      dns)  cmd="timeout 5 nslookup $arg >/dev/null 2>&1" ;;
      http) cmd="timeout 5 wget -q -T 3 -O /dev/null http://${arg%:*}/ >/dev/null 2>&1" ;;
      tcp)  cmd="$PROBE; p ${arg%:*} ${arg##*:}" ;;
    esac
    [ "${arg%:*}" = "$ip" ] && continue
    if docker exec "$c" sh -c "$cmd"; then r=OPEN; else r=blocked; fi
    flag=""; if [ "$kind" != lateral ] && [ $r = OPEN ]; then flag="   <-- FAIL"; FAIL=1; fi
    printf '  %-8s %-5s %-22s %s%s\n' "$kind" "$how" "$arg" "$r" "$flag"
  done
  docker inspect -f '  limits: mem={{.HostConfig.Memory}} cpu={{.HostConfig.NanoCpus}} pids={{.HostConfig.PidsLimit}} ro={{.HostConfig.ReadonlyRootfs}} privileged={{.HostConfig.Privileged}} capdrop={{.HostConfig.CapDrop}} capadd={{.HostConfig.CapAdd}} secopt={{.HostConfig.SecurityOpt}} user={{.Config.User}} net={{.HostConfig.NetworkMode}} dns={{.HostConfig.Dns}}' "$c"
done
echo; [ $FAIL -eq 0 ] && echo "[+] no egress / host access from any decoy" || echo "[-] some decoy could get out (FAIL lines)"
} 2>&1 | tee "$LOG"
echo "saved: $LOG"
