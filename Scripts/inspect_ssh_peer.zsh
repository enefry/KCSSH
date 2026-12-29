#!/bin/zsh
# Read-only macOS cross-check for an SSH PID shown in the approval window.
# Inspect only the current user's process group. Never print argv or environment.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if (( $# != 1 )) || [[ "$1" != <2-> ]]; then
    print -u2 'Usage: zsh Scripts/inspect_ssh_peer.zsh <ssh-pid>'
    exit 2
fi
peer=$1
group=$(ps -p "$peer" -o uid=,pgid=,comm= | awk -v uid="$UID" '
    $1 == uid && $2 > 1 && $3 ~ /^(\/usr\/bin\/)?ssh(-keygen)?$/ {print $2}')
if [[ -z "$group" ]]; then
    print -u2 'SSH process unavailable'
    exit 1
fi
members=$(ps -axo uid=,pid=,pgid= | awk -v uid="$UID" -v group="$group" '
    $1 == uid && $3 == group {print $2}' | paste -sd, -)
ps -p "$peer,$group" -o pid,ppid,pgid,comm
# Match both ends, ignoring shared unconnected sockets and unrelated descriptors.
lsof -nPR -a -p "$members" -u "$UID" | awk -v peer="$peer" '
    ($6 == "unix" || $6 == "PIPE") && $9 ~ /^->0x/ {
        other = substr($9, 3)
        if ($2 == peer && $5 ~ /^[012][urw]?$/) {
            stdio[$7,other] = $5
        } else if ($2 != peer) {
            owner[other,$7] = $1 " (PID " $2 ", FD " $5 ")"
        }
    }
    END {
        for (pair in stdio) if (pair in owner) {
            print "ssh FD " stdio[pair] " <-> " owner[pair]
            matched = 1
        }
        if (!matched) print "No matching pipe or socket in process group"
    }'
