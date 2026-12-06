if [ -n "${BASH_VERSION:-}" ] && [ -n "${PS1:-}" ]; then
    PS1='\u@\h:\w\$ '
    HISTCONTROL=
    [ -s /etc/motd ] && cat /etc/motd
    __audit_log() {
        local line n
        line=$(HISTTIMEFORMAT= builtin history 1)
        n=$(printf '%s' "$line" | awk '{print $1}')
        if [ -z "${__audit_init:-}" ]; then __audit_init=1; __audit_n=$n; return; fi
        if [ -n "$n" ] && [ "$n" != "${__audit_n:-}" ]; then
            logger -t audit-cmd -p authpriv.notice \
                "user=$USER pid=$$ cmd=$(printf '%s' "$line" | sed 's/^ *[0-9]* *//')"
            __audit_n=$n
        fi
    }
    readonly PROMPT_COMMAND=__audit_log
fi
