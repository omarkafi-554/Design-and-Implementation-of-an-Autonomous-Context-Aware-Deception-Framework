#!/bin/sh
set -eu
NET=decoynet
SUBNET=172.30.0.0/24
GW=172.30.0.1
BR=br-acdf
EXT_IF=${ACDF_EXT_IF:-ens33}
IPT=iptables
SHARED=${ACDF_SHARED:-3306=172.30.0.250:3306 8080=172.30.0.251:8080}

del_rules() {
    for ch in DOCKER-USER INPUT; do
        $IPT -S "$ch" 2>/dev/null | grep -- '--comment "\{0,1\}acdf:' | sed 's/^-A /-D /' |
        while read -r rule; do eval "$IPT $rule"; done
    done
    $IPT -t nat -S PREROUTING 2>/dev/null | grep -- '--comment "\{0,1\}acdf:dnat-' | sed 's/^-A /-D /' |
    while read -r rule; do eval "$IPT -t nat $rule"; done
}

case "${1:-status}" in
up)
    if ! docker network inspect "$NET" > /dev/null 2>&1; then
        docker network create --driver bridge --subnet "$SUBNET" --gateway "$GW" \
            -o com.docker.network.bridge.name="$BR" \
            -o com.docker.network.bridge.enable_ip_masquerade=false \
            --label acdf=1 "$NET" > /dev/null
    fi
    got=$(docker network inspect "$NET" --format '{{(index .IPAM.Config 0).Subnet}}')
    [ "$got" = "$SUBNET" ] || { echo "[-] $NET has subnet $got, expected $SUBNET" >&2; exit 1; }
    del_rules
    $IPT -N DOCKER-USER 2> /dev/null || true
    $IPT -I DOCKER-USER 1 -s "$SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment acdf:fwd-reply -j RETURN
    $IPT -I DOCKER-USER 2 -s "$SUBNET" -d "$SUBNET" -m comment --comment acdf:fwd-intra -j RETURN
    $IPT -I DOCKER-USER 3 -s "$SUBNET" -m limit --limit 6/min -m comment --comment acdf:fwd-log -j LOG --log-prefix "acdf-egress-drop "
    $IPT -I DOCKER-USER 4 -s "$SUBNET" -m comment --comment acdf:fwd-drop -j DROP
    $IPT -I DOCKER-USER 5 -i "$EXT_IF" -o "$BR" -d "$SUBNET" -m conntrack --ctstate DNAT -m comment --comment acdf:fwd-dnat-in -j ACCEPT
    $IPT -I INPUT 1 -s "$SUBNET" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment acdf:in-reply -j ACCEPT
    $IPT -I INPUT 2 -s "$SUBNET" -m pkttype --pkt-type unicast -m limit --limit 6/min -m comment --comment acdf:in-log -j LOG --log-prefix "acdf-host-drop "
    $IPT -I INPUT 3 -s "$SUBNET" -m comment --comment acdf:in-drop -j DROP
    $IPT -I INPUT 4 -i "$EXT_IF" -p tcp -m multiport --dports 2222,2223 -m conntrack ! --ctstate DNAT -m comment --comment acdf:cowrie-direct -j REJECT --reject-with tcp-reset
    for m in $SHARED; do
        hp=${m%%=*} dst=${m#*=}
        case "$dst" in 172.30.0.*:*) ;; *) echo "[-] ACDF_SHARED $m: target must be in $SUBNET" >&2; continue ;; esac
        if [ -n "$(ss -Hltn "sport = :$hp" 2>/dev/null)" ]; then
            echo "[!] port $hp: a real service listens on the host, not DNATed (never shadow it)" >&2
            continue
        fi
        $IPT -t nat -I PREROUTING 1 -i "$EXT_IF" -p tcp --dport "$hp" -m comment --comment "acdf:dnat-$hp" -j DNAT --to-destination "$dst"
    done
    echo "[+] $NET $SUBNET up, $( $IPT -S | grep -c -- 'acdf:') acdf rules, $( $IPT -t nat -S | grep -c -- 'acdf:dnat-') acdf DNAT rules"
    ;;
down)
    del_rules
    echo "[+] acdf rules removed ($( $IPT -S | grep -c -- 'acdf:') left, $( $IPT -t nat -S | grep -c -- 'acdf:dnat-') DNAT left)"
    ;;
status)
    docker network inspect "$NET" --format '{{.Name}} {{(index .IPAM.Config 0).Subnet}} bridge={{index .Options "com.docker.network.bridge.name"}} masquerade={{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}' 2> /dev/null || echo "$NET missing"
    $IPT -S DOCKER-USER 2> /dev/null | grep -- 'acdf:' || true
    $IPT -S INPUT | grep -- 'acdf:' || true
    $IPT -t nat -S PREROUTING | grep -- 'acdf:dnat-' || true
    ;;
*)
    echo "usage: $0 up|down|status" >&2; exit 2 ;;
esac
