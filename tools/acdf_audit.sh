#!/usr/bin/env bash
set -u
MODE=${1:-quick}
[ "$MODE" = quick ] || [ "$MODE" = full ] || { echo "usage: bash acdf_audit.sh quick|full"; exit 2; }
ROOT=$HOME/deception-framework
PY=$ROOT/.venv/bin/python
LOG=$HOME/audit_${MODE}_$(date +%Y%m%d_%H%M%S).log
exec > >(tee "$LOG") 2>&1
NOK=0; NFAIL=0; NWARN=0
ok()   { printf '  [ok]   %s\n' "$1"; NOK=$((NOK+1)); }
bad()  { printf '  [FAIL] %s\n' "$1"; NFAIL=$((NFAIL+1)); }
warn() { printf '  [WARN] %s\n' "$1"; NWARN=$((NWARN+1)); }
info() { printf '  [i]    %s\n' "$1"; }
run_test() {
    local name=$1; shift
    local out rc
    out=$(cd "$ROOT" && timeout 900 "$@" 2>&1); rc=$?
    local summary; summary=$(printf '%s\n' "$out" | grep -E '[0-9]+ passed|passed,|OK$|^Ran ' | tail -1)
    if [ $rc -eq 0 ] && ! printf '%s\n' "$out" | grep -qE '^FAIL|[1-9][0-9]* failed'; then
        ok "$name: ${summary:-exit 0}"
    else
        bad "$name (exit $rc)"; printf '%s\n' "$out" | tail -25 | sed 's/^/         | /'
    fi
}
cd "$ROOT" || { echo "no $ROOT"; exit 1; }
echo "=== ACDF audit ($MODE) $(date '+%F %T')  host $(hostname)  kernel $(uname -r)"
sudo -v || { echo "sudo needed"; exit 1; }

echo; echo "[1] services and pre-flight"
for s in docker cowrie acdf-orchestrator; do
    systemctl is-active --quiet $s && ok "$s active" || bad "$s not active"
done
for s in acdf-net acdf-shared; do
    systemctl list-unit-files "$s.service" >/dev/null 2>&1 && \
      { st=$(systemctl is-active $s 2>/dev/null); [ "$st" = active ] || [ "$st" = exited ] && ok "$s $st (one-shot ok)" || warn "$s $st"; }
done
systemctl is-enabled --quiet acdf-orchestrator && ok "orchestrator starts at boot" || bad "orchestrator not enabled at boot"
bin/acdf check | sed 's/^/    /'; [ ${PIPESTATUS[0]} -eq 0 ] && ok "acdf check" || bad "acdf check"
sudo crontab -l 2>/dev/null | grep -q 'zeekctl cron' && ok "zeekctl cron in root crontab" || bad "zeekctl cron missing"

echo; echo "[2] runtime settings"
v=$(grep -E '^\s*test_retire_after_s' orchestrator/runtime.deploy.yaml | head -1 | cut -d: -f2- | sed -E 's/#.*//; s/[[:space:]]//g')
[ "$v" = 0 ] && ok "test_retire_after_s = 0 (production)" || bad "test_retire_after_s = '$v' (must be 0 after the evaluation)"
st=$("$PY" decoys/identity/cowrie_patch.py --status 2>&1)
n_bad=$(printf '%s\n' "$st" | grep -cE 'original|partly|unknown|missing')
[ "$n_bad" -eq 0 ] && ok "Cowrie patch: every file patched" || { bad "Cowrie patch: $n_bad file(s) not fully patched"; printf '%s\n' "$st" | sed 's/^/         | /'; }
for t in sleep suspend hibernate hybrid-sleep; do
    s=$(systemctl is-enabled $t.target 2>/dev/null); [ "$s" = masked ] && warn "$t.target still masked (unmask after the evaluation)"
done
if [ -f /etc/NetworkManager/conf.d/99-acdf-docker-unmanaged.conf ]; then ok "NetworkManager leaves Docker bridges alone"; else bad "NM unmanaged config missing"; fi

echo; echo "[3] leftovers (nothing orphaned)"
ex=$(docker ps -a --filter name=acdf --filter status=exited --format '{{.Names}}' | wc -l)
[ "$ex" -eq 0 ] && ok "no stopped acdf containers" || warn "$ex stopped acdf container(s): $(docker ps -a --filter name=acdf --filter status=exited --format '{{.Names}}' | tr '\n' ' ')"
info "running decoys: $(docker ps --filter name=acdf --format '{{.Names}}' | tr '\n' ' ')"
sudo nft list table bridge acdf_iso >/dev/null 2>&1 && ok "nft bridge acdf_iso present" || bad "nft table bridge acdf_iso missing"
info "iptables rules without an acdf/Docker mark (check each is known):"
sudo iptables-save | grep -E '^-A' | grep -vE 'acdf|DOCKER|docker' | sed 's/^/         | /'
info "redirect rules: $(sudo -n /usr/local/sbin/acdf-redirect list 2>/dev/null | wc -l)  peer rules: $(sudo nft list table bridge acdf_iso 2>/dev/null | grep -c 'accept')"

echo; echo "[4] errors in the logs"
since=$(systemctl show -p ActiveEnterTimestamp --value acdf-orchestrator)
e=$(journalctl -u acdf-orchestrator --since "$since" -o cat 2>/dev/null | grep -cE 'Traceback|ERROR|CRITICAL')
[ "$e" -eq 0 ] && ok "orchestrator: no error since $since" || { warn "orchestrator: $e error line(s) since $since"; journalctl -u acdf-orchestrator --since "$since" -o cat | grep -E -A3 'Traceback|ERROR|CRITICAL' | tail -20 | sed 's/^/         | /'; }
since=$(systemctl show -p ActiveEnterTimestamp --value cowrie)
e=$(journalctl -u cowrie --since "$since" -o cat 2>/dev/null | grep -c 'Traceback')
CL=$HOME/cowrie/var/log/cowrie/cowrie.log
S=$(date -u -d "$since" +%Y-%m-%dT%H:%M:%S)
since_restart() { awk -v s="$S" '/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/ {ts=$1} ts>=s' "$CL"; }
[ -f "$CL" ] && e2=$(since_restart | grep -c Traceback) || e2=0
[ $((e+e2)) -eq 0 ] && ok "Cowrie: no Traceback since its restart ($since)" || { bad "Cowrie: Traceback since $since"; since_restart | grep -B2 -A8 Traceback | tail -30 | sed 's/^/         | /'; }

echo; echo "[5] data and evidence"
DB=$(find "$ROOT" -maxdepth 3 -name acdf.db -not -path '*/.venv/*' | head -1)
if [ -n "$DB" ]; then
    r=$("$PY" -c "import sqlite3,sys; c=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True); print(c.execute('pragma integrity_check').fetchone()[0], c.execute('select count(*) from decisions').fetchone()[0])" "$DB" 2>&1)
    [ "${r%% *}" = ok ] && ok "acdf.db integrity ok ($DB, ${r#* } decisions)" || bad "acdf.db: $r"
else bad "acdf.db not found"; fi
EV=$(find "$ROOT" -maxdepth 2 -type d -name evidence | head -1)
if [ -n "$EV" ]; then
    tot=0; badn=0
    while IFS= read -r f; do tot=$((tot+1)); (cd "$(dirname "$f")" && sudo sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1) || { badn=$((badn+1)); echo "         | changed: $(dirname "$f")"; }; done < <(sudo find "$EV" -name SHA256SUMS 2>/dev/null)
    [ $badn -eq 0 ] && ok "evidence: $tot folder(s), every SHA256SUMS matches" || bad "evidence: $badn of $tot folder(s) do not match"
else warn "no evidence folder found"; fi
if git -C "$ROOT" rev-parse >/dev/null 2>&1; then
    ch=$(git -C "$ROOT" status --porcelain -- scripts models reports/v2 data config.yaml 2>/dev/null)
    [ -z "$ch" ] && ok "frozen files unchanged (git)" || { bad "frozen files changed:"; printf '%s\n' "$ch" | sed 's/^/         | /'; }
else
    for d in scripts models reports/v2 data config.yaml; do
        [ -e "$d" ] && info "frozen $d: newest change $(find "$d" -type f -printf '%TY-%Tm-%Td %p\n' 2>/dev/null | sort | tail -1)"
    done
fi
"$PY" -m pip check >/dev/null 2>&1 && ok "venv: pip check clean" || warn "venv: $("$PY" -m pip check 2>&1 | head -3)"
fr=$(df -Pm "$ROOT" | awk 'NR==2{print $4}'); info "disk free: ${fr} MiB; memory: $(free -m | awk '/Mem/{print $7}') MiB available"

echo; echo "[6] unit tests (no Docker)"
for t in orchestrator/tests/test_actions.py orchestrator/tests/test_mtd.py orchestrator/tests/test_peer.py \
         orchestrator/tests/test_seed_home.py orchestrator/tests/test_integration.py orchestrator/tests/test_deploy_fail.py \
         decoys/identity/test_cowrie_patch.py decoys/identity/test_cowrie_identity.py; do
    [ -f "$t" ] && run_test "$(basename "$t")" "$PY" "$t" || warn "$t not found"
done
for t in $(find orchestrator -path '*/policy/*' -name 'test_*.py' 2>/dev/null); do run_test "$(basename "$t")" "$PY" "$t"; done

if [ "$MODE" = full ]; then
    echo; echo "[7] Docker tests (orchestrator stopped meanwhile)"
    bin/acdf stop
    run_test test_decoy_manager.py "$PY" orchestrator/tests/test_decoy_manager.py
    run_test test_ssh_decoy.py "$PY" decoys/ssh/test_ssh_decoy.py
    TMP=(INPUT -i lo -p tcp --dport 2222 -m comment --comment acdf:audit-tmp -j ACCEPT)
    drop_tmp() { while sudo iptables -C "${TMP[@]}" 2>/dev/null; do sudo iptables -D "${TMP[@]}"; done; }
    trap drop_tmp EXIT INT TERM
    sudo iptables -I "${TMP[0]}" 1 "${TMP[@]:1}"
    run_test test_identity.py "$PY" decoys/identity/test_identity.py
    drop_tmp; trap - EXIT INT TERM
    sudo iptables -C "${TMP[@]}" 2>/dev/null && bad "temporary lo rule still there" || ok "temporary lo rule removed"
    left=$(docker ps -a --format '{{.Names}}' | grep -E 'test|probe|tmp' | wc -l)
    [ "$left" -eq 0 ] && ok "tests left no container" || warn "containers left by tests: $(docker ps -a --format '{{.Names}}' | grep -E 'test|probe|tmp' | tr '\n' ' ')"
    bin/acdf start && ok "orchestrator started again" || bad "orchestrator did not start"
fi

echo; echo "[8] open items written in the docs (for the report, nothing to fix here)"
[ -f docs/issues.md ] && { n=$(grep -E '^\| *[0-9]+ ' docs/issues.md | grep -vci 'closed'); info "issues.md: $n row(s) not 'closed'"; grep -E '^\| *[0-9]+ ' docs/issues.md | grep -vi 'closed' | cut -c1-150 | sed 's/^/         | /'; }
[ -f docs/weaknesses.md ] && info "weaknesses.md: $(grep -cE '^\| [A-Z][0-9]+ .*\| limit' docs/weaknesses.md) documented limit(s)"

echo; echo "=== result: $NOK ok, $NWARN warn, $NFAIL FAIL   (log: $LOG)"
[ $NFAIL -eq 0 ]
