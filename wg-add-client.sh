#!/bin/bash
# Manage IPv4 clients to Marcin Cuber's Ubuntu 26.04 wg-quick setup.
# https://marcincuber.medium.com/set-up-your-own-wireguard-vpn-server-on-ubuntu-26-04-c2234c3e2087
set +x
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
shopt -s extglob nullglob

readonly root=/etc/wireguard iface=wg0
readonly conf="$root/$iface.conf" dns=1.1.1.1 routes=0.0.0.0/0 keepalive=25

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'HELP'
Usage: sudo wg-add-client [add] NAME [--endpoint HOST[:PORT]|auto] [--qr | --dry-run]
       sudo wg-add-client list
       sudo wg-add-client remove NAME_OR_PUBLIC_KEY [--dry-run]
       sudo wg-add-client info

  add       Generate keys, write NAME.config and register a peer on wg0.
            The word "add" is optional. Use it for names like "list".
  list      Show saved and live peers, matching client files and public keys.
  remove    Revoke one peer and delete its NAME.key, NAME.pub and NAME.config.
            Takes effect immediately. Use --dry-run first to inspect the target.
  info      Show IPv4 outbound interface, source address and public address.
  --qr      Display the private client QR code only in a trusted terminal.

Endpoint order: explicit override, unique matching profile, then detection if
there are no known endpoints. Use --endpoint auto to force detection. Detection
uses ip route and may contact api.ipify.org over HTTPS for NAT. Verify inbound
UDP forwarding separately. No firewall rules or server hooks are changed.
HELP
}

# Require ownership by the effective user (root) and no group/other writes.
trusted() {
    local mode
    [[ -O $1 && ! -L $1 ]] || return 1
    mode=$(stat -c %a -- "$1") || return 1
    (( (8#$mode & 022) == 0 ))
}

# Read only the relevant fields. Never evaluate hooks or source a config file.
parse_config() {
    local line section='' field value
    local -a parts
    addresses=() ports=() private_keys=() public_keys=() endpoints=() allowed=()
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%%#*}
        line=${line##+([[:space:]])}
        line=${line%%+([[:space:]])}
        if [[ $line == \[*\] ]]; then
            section=${line,,}
            continue
        fi
        [[ $line == *=* ]] || continue
        field=${line%%=*}
        field=${field%%+([[:space:]])}
        value=${line#*=}
        value=${value##+([[:space:]])}
        case "$section.${field,,}" in
            '[interface].address'|'[peer].allowedips')
                read -ra parts <<< "${value//,/ }"
                if [[ $section == '[interface]' ]]; then
                    addresses+=("${parts[@]}")
                else
                    allowed+=("${parts[@]}")
                fi ;;
            '[interface].listenport') ports+=("$value") ;;
            '[interface].privatekey') private_keys+=("$value") ;;
            '[peer].publickey') public_keys+=("$value") ;;
            '[peer].endpoint') endpoints+=("$value") ;;
        esac
    done
}

# Validate before arithmetic. Return an unsigned IPv4 integer in 'ip'.
ipv4() {
    local octet
    [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local -a octets
    IFS=. read -ra octets <<< "$1"
    ip=0
    for octet in "${octets[@]}"; do
        [[ $octet == 0 || $octet != 0* ]] && (( 10#$octet <= 255 )) || return 1
        ip=$(( (ip << 8) | 10#$octet ))
    done
}

cidr() {
    local bits=32 mask
    [[ $1 != */* ]] || bits=${1#*/}
    ipv4 "${1%%/*}" && [[ $bits =~ ^[0-9]{1,2}$ ]] && (( 10#$bits <= 32 )) ||
        die "Invalid IPv4 address or prefix in WireGuard settings."
    mask=$(( (1 << (32 - 10#$bits)) - 1 ))
    first=$(( ip & ~mask ))
    last=$(( first | mask ))
}

reserve_routes() {
    local route
    for route in "$@"; do
        [[ $route == *:* || $route == '(none)' ]] && continue
        cidr "$route"
        ranges+=("$first $last")
    done
}

valid_port() {
    [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 ))
}

normalize_endpoint() {
    local host=${1%%:*} port=$listen label
    local -a labels
    [[ $1 != *:* ]] || port=${1#*:}
    valid_port "$port" || return 1
    if ! ipv4 "$host"; then
        host=${host%.}
        [[ ${#host} -le 253 && $host =~ ^[a-zA-Z0-9.-]+$ && $host == *.* &&
           $host != *. && ! ${host##*.} =~ ^[0-9]+$ ]] || return 1
        IFS=. read -ra labels <<< "$host"
        for label in "${labels[@]}"; do
            [[ $label =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]] || return 1
        done
    fi
    normalized="${host,,}:$((10#$port))"
}

# Exclude common non-public and special-use IPv4 ranges.
public_ipv4() {
    ipv4 "$1" || return 1
    local a=$((ip >> 24)) b=$((ip >> 16 & 255)) c=$((ip >> 8 & 255))
    (( a > 0 && a < 224 && a != 10 && a != 127 &&
       !(a == 100 && b >= 64 && b <= 127) &&
       !(a == 169 && b == 254) &&
       !(a == 172 && b >= 16 && b <= 31) &&
       !(a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)))) &&
       !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) &&
       !(a == 203 && b == 0 && c == 113) ))
}

detect_network() {
    local route answer
    uplink='' source_ip='' public_ip=''
    route=$(ip -4 route get 1.1.1.1 2>/dev/null) || return 1
    [[ $route =~ [[:space:]]dev[[:space:]]+([^[:space:]]+) ]] || return 1
    uplink=${BASH_REMATCH[1]}
    if [[ $route =~ [[:space:]]src[[:space:]]+([0-9.]+) ]]; then
        source_ip=${BASH_REMATCH[1]}
    fi
    [[ $uplink != "$iface" && $uplink != lo ]] || return 1
    if public_ipv4 "$source_ip"; then
        public_ip=$source_ip
    elif answer=$(curl -q -4fs --noproxy '*' --interface "if!$uplink" \
            --connect-timeout 3 --max-time 6 --max-filesize 64 https://api.ipify.org 2>/dev/null) &&
            public_ipv4 "$answer"; then
        public_ip=$answer
    else
        return 1
    fi
}

valid_name() {
    [[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$ && ${1,,} != server && ${1,,} != "$iface" ]]
}

valid_key() { [[ $1 =~ ^[A-Za-z0-9+/]{43}=$ ]]; }

action=add
case ${1:-} in
    add|list|remove|info) action=$1; shift ;;
esac
name='' endpoint='' qr=0 preview=0
while (( $# )); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --qr) qr=1 ;;
        --dry-run) preview=1 ;;
        --endpoint) [[ -n ${2:-} ]] || die 'Missing endpoint.'; endpoint=$2; shift ;;
        --endpoint=*) endpoint=${1#*=}; [[ -n $endpoint ]] || die 'Missing endpoint.' ;;
        -*) die "Unknown option: $1" ;;
        *) [[ -z $name && -n $1 ]] || die 'Specify exactly one client.'; name=$1 ;;
    esac
    shift
done
if [[ $action != add && ( -n $endpoint || $qr == 1 ) ]]; then
    die '--endpoint and --qr apply to add only.'
fi
case $action in
    list|info) [[ -z $name && $preview == 0 ]] || die "Unexpected arguments to $action." ;;
    add) valid_name "$name" || die 'Use a unique client name such as client1. See --help.' ;;
    remove) valid_name "$name" || valid_key "$name" || die 'Specify a client name or its full public key.' ;;
esac
if [[ $action == info ]]; then
    detect_network || :
    printf 'Primary interface: %s\nSource IPv4:       %s\nPublic IPv4:       %s\n' \
        "${uplink:-unknown}" "${source_ip:-unknown}" "${public_ip:-unknown}"
    [[ -n $public_ip ]] || die 'Detection failed. Check iproute2, curl and connectivity, or use --endpoint when adding.'
    exit 0
fi

(( EUID == 0 )) || die 'Run with sudo on the WireGuard server.'
command -v wg >/dev/null || die 'Install wireguard-tools.'
if (( qr )); then
    (( ! preview )) || die 'Use --qr or --dry-run separately.'
    [[ -t 1 ]] && command -v qrencode >/dev/null || die '--qr requires a terminal and qrencode.'
fi
[[ -d $root ]] && trusted "$root" || die "Check ownership and permissions on $root."
exec 9< "$root"
flock -x 9
for file in "$conf" "$root/server.pub"; do
    [[ -f $file ]] && trusted "$file" || die "Check the file and its permissions: $file"
done
# A trailing marker keeps all original newlines intact in the snapshot.
original=$(cat -- "$conf" && printf .)
original=${original%.}
parse_config <<< "$original"
(( ${#ports[@]} == 1 && ${#private_keys[@]} == 1 )) || die "Expected one ListenPort and PrivateKey in $conf."
valid_port "${ports[0]}" || die 'Invalid ListenPort.'
listen=$((10#${ports[0]}))
server_pub=$(< "$root/server.pub")
derived=$(wg pubkey <<< "${private_keys[0]}") || die 'Invalid server private key.'
[[ -n $derived && $server_pub == "$derived" ]] || die "server.pub does not match $conf."

read_live() {
    state=offline
    live_routes=''
    local interfaces
    interfaces=$(wg show interfaces) || die 'Cannot inspect WireGuard interfaces.'
    if [[ " $interfaces " == *" $iface "* ]]; then
        state=running
        [[ $(wg show "$iface" public-key) == "$server_pub" ]] || die "Running $iface key differs from $conf."
        if [[ $action == add ]]; then
            [[ $(wg show "$iface" listen-port) == "$listen" ]] || die "Running $iface port differs from $conf."
        fi
        live_routes=$(wg show "$iface" allowed-ips) || die 'Cannot inspect live peers.'
    fi
}

# Map exact public keys to saved blocks, live routes and trusted client identities.
declare -A saved=() live=() begin=() finish=() marker=() names=() keys=() conflicts=() peers=()
declare -a lines=()

bind_name() {
    local label=$1 key=$2
    if [[ -n ${keys[$label]:-} && ${keys[$label]} != "$key" ]]; then
        conflicts[$key]=1
        conflicts[${keys[$label]}]=1
    fi
    if [[ -n ${names[$key]:-} && ${names[$key]} != "$label" ]]; then
        conflicts[$key]=1
    fi
    keys[$label]=$key
    names[$key]=$label
}

index_server() {
    local i start=-1 key='' label='' text field value routes_text='' section
    local header='^\[([^]]+)\]$' tag='^[[:space:]]*#[[:space:]]*Client:[[:space:]]*([A-Za-z0-9_-]+)[[:space:]]*$'
    mapfile -t lines <<< "$original"
    # One sentinel header closes the last section without modifying the file.
    for ((i=0; i<=${#lines[@]}; i++)); do
        text=${lines[i]-[end]}
        text=${text%%#*}
        text=${text##+([[:space:]])}
        text=${text%%+([[:space:]])}
        if [[ $text =~ $header ]]; then
            section=${BASH_REMATCH[1],,}
            if (( start >= 0 )); then
                valid_key "$key" && [[ $key != "$server_pub" ]] || die "Invalid peer key in $conf."
                [[ ! -v saved[$key] ]] || die "Duplicate peer key in $conf."
                begin[$key]=$start
                finish[$key]=$i
                saved[$key]=${routes_text:-'(none)'}
                peers[$key]=1
                if (( start > 0 )) && [[ ${lines[start-1]} =~ $tag ]]; then
                    label=${BASH_REMATCH[1]}
                    if valid_name "$label"; then
                        marker[$key]=$((start-1))
                        bind_name "$label" "$key"
                    fi
                fi
            fi
            start=-1 key='' routes_text=''
            if [[ $section == peer ]]; then start=$i; fi
        elif (( start >= 0 )) && [[ $text == *=* ]]; then
            field=${text%%=*}
            field=${field%%+([[:space:]])}
            value=${text#*=}
            value=${value##+([[:space:]])}
            case ${field,,} in
                publickey) [[ -z $key ]] || die 'Multiple keys in one peer block.'; key=$value ;;
                allowedips) routes_text+="${routes_text:+, }$value" ;;
            esac
        fi
    done
    while read -r key value; do
        [[ -n $key ]] || continue
        valid_key "$key" || die 'Unexpected key in live peer list.'
        live[$key]=${value:-'(none)'}
        peers[$key]=1
    done <<< "$live_routes"
}

# Support the article's unlabelled peers, including clients missing their .pub.
index_files() {
    local path label key
    local -A seen=()
    for path in "$root"/*.{pub,config,key}; do
        label=${path##*/}
        label=${label%.*}
        valid_name "$label" || continue
        [[ ! -v seen[$label] ]] || continue
        seen[$label]=1
        key=''
        if [[ -f $root/$label.pub ]] && trusted "$root/$label.pub"; then
            key=$(< "$root/$label.pub")
        elif [[ -f $root/$label.key ]] && trusted "$root/$label.key"; then
            key=$(wg pubkey < "$root/$label.key" 2>/dev/null) || continue
        elif [[ -f $root/$label.config ]] && trusted "$root/$label.config"; then
            parse_config < "$root/$label.config"
            [[ ${#public_keys[@]} == 1 && ${public_keys[0]} == "$server_pub" && ${#private_keys[@]} == 1 ]] || continue
            key=$(wg pubkey <<< "${private_keys[0]}" 2>/dev/null) || continue
        fi
        valid_key "$key" && [[ $key != "$server_pub" ]] || continue
        if [[ ! -v peers[$key] ]]; then
            # Only treat an orphaned file set as ours with a matching profile.
            [[ -f $root/$label.config ]] && trusted "$root/$label.config" || continue
            parse_config < "$root/$label.config"
            [[ ${#public_keys[@]} == 1 && ${public_keys[0]} == "$server_pub" ]] || continue
            peers[$key]=1
        fi
        bind_name "$label" "$key"
    done
}

list_clients() {
    local key label disk runtime ips ext present
    printf '%s (%s)\n' "$iface" "$state"
    printf '%-18s %-6s %-6s %-22s %-15s %s\n' CLIENT SAVED LIVE ALLOWED_IPS FILES PUBLIC_KEY
    for key in "${!peers[@]}"; do
        label=${names[$key]:--}
        if [[ -v conflicts[$key] ]]; then label='(conflict)'; fi
        disk=no runtime=no
        if [[ -v saved[$key] ]]; then disk=yes; fi
        if [[ -v live[$key] ]]; then runtime=yes; fi
        ips=${saved[$key]:-${live[$key]:--}}
        present=''
        if valid_name "$label"; then
            for ext in key pub config; do
                if [[ -f $root/$label.$ext && ! -L $root/$label.$ext ]]; then
                    present+="${present:+,}$ext"
                fi
            done
        fi
        printf '%-18s %-6s %-6s %-22s %-15s %s\n' "$label" "$disk" "$runtime" "$ips" "${present:--}" "$key"
    done | sort
    if (( ! ${#peers[@]} )); then echo 'No clients found.'; fi
}

# A single transaction for both operations. For removals the files are moved to
# a private directory on the same filesystem until the live update succeeds.
start_transaction() {
    committed=0 replaced=0
    tmp=$(mktemp -d "$root/.wg-client.XXXXXXXX")
    trap cleanup EXIT
    printf '%s' "$original" > "$tmp/previous"
}

cleanup() {
    local status=$? ext dest recovery=0
    trap - EXIT
    set +e
    if (( ! committed )); then
        if (( replaced )); then
            if ! cmp -s "$tmp/updated" "$conf" || ! mv -fT "$tmp/previous" "$conf"; then
                recovery=1
            fi
        fi
        for ext in key pub config; do
            dest="$root/$name.$ext"
            if [[ $action == remove && -f $tmp/$ext ]]; then
                ln -T "$tmp/$ext" "$dest" || recovery=1
            elif [[ $action == add && "$tmp/$ext" -ef "$dest" ]]; then
                rm -f -- "$dest" || recovery=1
            fi
        done
    fi
    if (( recovery )) || ! rm -rf -- "$tmp"; then
        printf 'Manual recovery required. Inspect %s and %s.\n' "$conf" "$tmp" >&2
        exit 1
    fi
    exit "$status"
}

commit() {
    local ext
    if [[ -f $tmp/updated ]]; then cp "$tmp/updated" "$tmp/replacement"; fi
    cmp -s "$tmp/previous" "$conf" || die 'Server configuration changed. Retry.'
    trap '' INT TERM HUP
    if [[ $action == add ]]; then
        for ext in key pub config; do ln -T "$tmp/$ext" "$root/$name.$ext"; done
    else
        for ext in "${files[@]}"; do
            cmp -s "$tmp/check-$ext" "$root/$name.$ext" || die 'Client file changed. Retry.'
            mv -T "$root/$name.$ext" "$tmp/$ext"
        done
    fi
    if [[ -f $tmp/replacement ]]; then
        mv -fT "$tmp/replacement" "$conf"
        replaced=1
    fi
    if [[ $state == running && ( $action == add || -v live[$client_pub] ) ]]; then
        wg set "$iface" peer "$client_pub" "$@" || die 'Live update failed. Rolling back.'
    fi
    committed=1
    if (( replaced )); then
        mv -fT "$tmp/previous" "$conf.wg-add-client.bak" || echo 'Warning: backup failed.' >&2
    fi
    trap - INT TERM HUP
    flock -u 9
}

# Keep unrelated comments and every other stanza byte-for-byte. Comments such
# as the next client's marker can occur before the following [Peer] header.
write_without_peer() {
    local i line start=${begin[$1]} end=${finish[$1]} tag=${marker[$1]:--1}
    local -a keep=()
    for ((i=0; i<${#lines[@]}; i++)); do
        line=${lines[i]}
        if (( i == tag || i == start )); then continue; fi
        if (( i == tag-1 )) && [[ -z $line ]]; then continue; fi
        if (( i > start && i < end )) && [[ ! $line =~ ^[[:space:]]*(#|$) ]]; then continue; fi
        keep+=("$line")
    done
    local IFS=$'\n'
    printf '%s' "${keep[*]}" > "$tmp/updated"
}

remove_client() {
    local ext path actual label=$name
    local -a files=()
    if valid_key "$name"; then
        client_pub=$name
        name=${names[$client_pub]:-}
    else
        client_pub=${keys[$name]:-}
    fi
    [[ -n $client_pub && $client_pub != "$server_pub" && -v peers[$client_pub] ]] ||
        die "No matching client for $label."
    [[ ! -v conflicts[$client_pub] ]] || die 'Conflicting client names or keys. Resolve them before removal.'
    printf 'Remove %s from %s (%s)\nPublic key: %s\n' "${name:-(unnamed)}" "$iface" "$state" "$client_pub"
    if [[ -v saved[$client_pub] ]]; then printf 'Remove peer from %s\n' "$conf"; fi
    if [[ -v live[$client_pub] ]]; then printf 'Revoke live peer on %s\n' "$iface"; fi
    if (( ! preview )); then start_transaction; fi
    if [[ -n $name ]]; then
        for ext in key pub config; do
            path="$root/$name.$ext"
            [[ -e $path || -L $path ]] || continue
            [[ -f $path ]] && trusted "$path" || die "Unsafe client file: $path"
            if (( ! preview )); then
                cp -- "$path" "$tmp/check-$ext"
                path="$tmp/check-$ext"
            fi
            case $ext in
                pub) actual=$(< "$path") ;;
                key) actual=$(wg pubkey < "$path") || die 'Invalid client key.' ;;
                config)
                    parse_config < "$path"
                    [[ ${#private_keys[@]} == 1 && ${#public_keys[@]} == 1 && ${public_keys[0]} == "$server_pub" ]] ||
                        die 'Client profile does not match this server.'
                    actual=$(wg pubkey <<< "${private_keys[0]}") || die 'Invalid profile key.' ;;
            esac
            [[ $actual == "$client_pub" ]] || die "Key mismatch in $name.$ext. Refusing removal."
            files+=("$ext")
            printf 'Delete %s/%s.%s\n' "$root" "$name" "$ext"
        done
    fi
    if (( preview )); then echo 'Preview only. No changes made.'; return; fi
    if [[ -v saved[$client_pub] ]]; then write_without_peer "$client_pub"; fi
    commit remove
    echo "Removed $label."
}

if [[ $action != add ]]; then
    read_live
    index_server
    index_files
    if [[ $action == list ]]; then list_clients; else remove_client; fi
    exit 0
fi

for file in "$root/$name".{key,pub,config,conf}; do
    [[ ! -e $file && ! -L $file ]] || die "$name already exists. Choose another name."
done
if grep -Eiq "^[[:space:]]*#[[:space:]]*Client:[[:space:]]*$name[[:space:]]*$" <<< "$original"; then
    die "$name already exists in $conf."
fi
ranges=()
candidate=''
for addr in "${addresses[@]}"; do
    [[ $addr == *:* ]] && continue
    cidr "$addr"
    [[ -z $candidate ]] && (( last - first >= 3 )) || die 'Expected one IPv4 subnet with usable addresses.'
    candidate=$((first + 1))
    broadcast=$last
    ranges+=("$ip $ip")
done
[[ -n $candidate ]] || die "Missing IPv4 Address in $conf."
reserve_routes "${allowed[@]}"


# Include profiles awaiting activation. Trust only profiles for this server.
known='' ambiguous=0
for file in "$root"/*.config; do
    [[ -f $file ]] && trusted "$file" || continue
    parse_config < "$file"
    [[ ${#public_keys[@]} == 1 && ${public_keys[0]} == "$server_pub" ]] || continue
    for addr in "${addresses[@]}"; do
        [[ $addr == *:* ]] && continue
        cidr "$addr"
        ranges+=("$ip $ip")
    done
    for remote in "${endpoints[@]}"; do
        normalize_endpoint "$remote" || continue
        if [[ -n $known && $known != "$normalized" ]]; then ambiguous=1; fi
        known=$normalized
    done
done

if [[ $endpoint == auto || ( -z $endpoint && -z $known ) ]]; then
    if detect_network; then
        endpoint=$public_ip
        printf 'Detected %s on %s. Verify inbound UDP forwarding if behind NAT.\n' "$public_ip" "$uplink"
    elif [[ $endpoint == auto ]]; then
        die 'Detection failed. Supply --endpoint HOST[:PORT].'
    fi
fi
if [[ -z $endpoint ]]; then
    if [[ -n $known && $ambiguous == 0 ]]; then
        endpoint=$known
    elif [[ -t 0 ]]; then
        read -rp "Server public IPv4 or DNS name (default port $listen): " endpoint || die 'No endpoint supplied.'
    else
        die 'No unique endpoint. Supply --endpoint HOST[:PORT].'
    fi
fi
normalize_endpoint "$endpoint" || die 'Expected a public IPv4 or DNS name, optionally followed by :port.'
endpoint=$normalized

# Read the live state after any interactive prompt.
read_live
if [[ $state == running ]]; then
    while read -r -a fields; do
        reserve_routes "${fields[@]:1}"
    done <<< "${live_routes//,/ }"
fi

# Jump over occupied intervals, including peers with entire routed subnets.
ordered=$(printf '%s\n' "${ranges[@]}" | sort -n)
while read -r start end; do
    (( start <= candidate )) || break
    if (( end >= candidate )); then candidate=$((end + 1)); fi
done <<< "$ordered"
(( candidate < broadcast )) || die "No free IPv4 addresses on $iface."
printf -v address '%d.%d.%d.%d/32' "$((candidate >> 24))" "$((candidate >> 16 & 255))" \
    "$((candidate >> 8 & 255))" "$((candidate & 255))"

printf '%s  %s  via %s  (%s %s)\n' "$name" "$address" "$endpoint" "$iface" "$state"
if (( preview )); then echo 'Preview only. No changes made.'; exit 0; fi

start_transaction
wg genkey > "$tmp/key"
wg pubkey < "$tmp/key" > "$tmp/pub"
client_pub=$(< "$tmp/pub")
[[ -n $client_pub && $client_pub != "$server_pub" ]] || die 'Client key generation failed.'
cat > "$tmp/config" <<PROFILE
[Interface]
Address = $address
PrivateKey = $(< "$tmp/key")
DNS = $dns

[Peer]
PublicKey = $server_pub
Endpoint = $endpoint
AllowedIPs = $routes
PersistentKeepalive = $keepalive
PROFILE
printf '%s\n\n# Client: %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n' \
    "${original%$'\n'}" "$name" "$client_pub" "$address" > "$tmp/updated"
commit allowed-ips "$address"
printf 'Added peer to %s. Client profile: %s/%s.config\n' "$conf" "$root" "$name"
if [[ $state == offline ]]; then printf 'Activate with: sudo systemctl start wg-quick@%s\n' "$iface"; fi
if (( qr )); then
    qrencode -t ansiutf8 < "$root/$name.config" || echo 'QR display failed. Use the saved profile.' >&2
fi
