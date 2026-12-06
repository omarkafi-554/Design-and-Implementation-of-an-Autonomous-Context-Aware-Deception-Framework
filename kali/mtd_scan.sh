#!/bin/bash
H=${1:-192.168.71.128}; N=${2:-3}; GAP=${3:-150}
PORTS=22,3306,3307,3308,8080,8000,8081,8888
M="mysql -h $H -u app_rw -pSpring2024! --skip-ssl -N"
for i in $(seq 1 "$N"); do
    g=$(nmap -Pn -sV -p "$PORTS" "$H" -oG - 2>/dev/null | grep 'Ports:')
    ssh_v=$(echo "$g" | grep -o '22/open/tcp//ssh//[^/]*' | cut -d/ -f7)
    sql_v=$(echo "$g" | grep -o '3306/open/tcp//[^/]*//[^/]*' | cut -d/ -f7)
    alias=$(echo "$g" | grep -oE '(3307|3308|8000|8081|8888)/open' | cut -d/ -f1 | tr '\n' ' ')
    title=$(curl -s -m 5 "http://$H:8080/" | grep -o '<title>[^<]*' | cut -c8-)
    db=$(curl -s -m 5 "http://$H:8080/.env" | grep '^DB_DATABASE=' | cut -d= -f2)
    logn=$(curl -s -m 5 "http://$H:8080/logs/app.log" | wc -l)
    host=$($M -e "SELECT @@hostname" 2>/dev/null)
    rows=0
    for t in $($M -e "SHOW TABLES FROM $db" 2>/dev/null); do
        rows=$((rows + $($M -e "SELECT COUNT(*) FROM $db.$t" 2>/dev/null || echo 0)))
    done
    printf '%s | round %s | ssh: %s | sql: %s | host: %s | title: %s | db: %s rows=%s | app.log lines=%s | alias open: %s\n' \
        "$(date -u +%H:%M:%S)" "$i" "$ssh_v" "$sql_v" "$host" "$title" "$db" "$rows" "$logn" "${alias:-none}"
    [ "$i" -lt "$N" ] && sleep "$GAP"
done
