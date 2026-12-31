#!/usr/bin/env bash
# Install Hyperion SGW/PGW on one Linux machine, start it, and print what to
# enter in your MME, HSS and eNodeB:
#
#   curl -fsSL https://raw.githubusercontent.com/lodestarnetworks/hyperion-sgw-pgw/main/deploy/install.sh | sudo bash
#
# Run it again to upgrade. It keeps your settings. From a checkout of the
# repository, "sudo ./deploy/install.sh" installs that checkout.
set -euo pipefail
export LC_ALL=C LANGUAGE= # some tools translate the output that this script reads

usage() {
    cat <<'EOF'
Usage: install.sh [OPTION]...
With curl, put the options after "bash -s --":
  curl -fsSL .../deploy/install.sh | sudo bash -s -- --mme 192.168.1.20

  --mme ADDRESS         accept an MME on another machine
  --enodeb ADDRESS      accept an eNodeB outside this machine's network. This can
                        also be a network, such as 10.9.0.0/24
  --address ADDRESS     this machine's address for MMEs and eNodeBs, if it has several
  --s11-address ADDRESS another address of this machine for MMEs only, such as its
                        address in a VPN
  --apn NAME            data service name (default: internet)
  --dns SERVER,SERVER   DNS servers for phones (default: 1.1.1.1,8.8.8.8)
  --ue-pool NETWORK     addresses for phones (default: 10.78.0.0/16 or another free one)
  --internal NETWORK    addresses between the gateway roles (default: 10.77.0.0/24
                        or another free one)
  --no-nat              route the phones' addresses instead of using NAT
  --reset               start over with new settings and keep a copy of the old ones
  --ref REF             install another branch, tag or commit from GitHub

Separate several MMEs or eNodeBs with commas. The options from --address to
--no-nat apply to a new installation, or together with --reset.
EOF
}

repository=lodestarnetworks/hyperion-sgw-pgw
marker='# Managed by the Hyperion SGW/PGW installer.'
go_version=1.27.5
go_sha256_amd64=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
go_sha256_arm64=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb

account=hyperion-gateway
config=/etc/hyperion-gateway
secrets=/etc/hyperion-gateway-secrets
state=/var/lib/hyperion-gateway
programs=/usr/local/libexec/hyperion-gateway
cli=/usr/local/bin/hyperion-gateway
units=/etc/systemd/system
cache=/var/cache/hyperion-gateway
unfinished=$secrets/.unfinished # exists until the gateway has been healthy with new settings
services=(hyperion-gateway@{sgw-u,pgw-u,sgw-c,pgw-c} hyperion-gateway-ui)
script=${BASH_SOURCE[0]-} # empty when the script comes through a pipe

say() { printf '==> %s\n' "$*"; }
# Notes appear at the end, below the connection details.
note() { notes+="${notes:+$'\n'}Note: $*"; }
fail() {
    [[ -z $notes ]] || printf '\n%s\n' "$notes" >&2
    printf '\nInstallation stopped: %s\n' "$*" >&2
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

mmes='' enodebs='' ref='' notes='' reset=false worked=true setup_options=() forget=()
parse_options() {
    while (($#)); do
        case $1 in
            --mme | --enodeb | --address | --s11-address | --apn | --dns | --ue-pool | --internal | --ref)
                [[ -n ${2:-} ]] || fail "$1 needs a value. See --help."
                case $1 in
                    --mme) mmes+=" $2" ;;
                    --enodeb) enodebs+=" $2" ;;
                    --ref) ref=$2 ;;
                    *) setup_options+=("$1=$2") ;;
                esac
                shift 2
                ;;
            --no-nat) setup_options+=("$1") && shift ;;
            --reset) reset=true && shift ;;
            -h | --help) usage && exit 0 ;;
            *) fail "unknown option $1. See --help." ;;
        esac
    done
}

check_machine() {
    [[ $(id -u) == 0 ]] || fail "run it as root, with sudo."
    [[ $(uname -s) == Linux && -d /run/systemd/system ]] || fail "it needs Linux with systemd."
    case $(uname -m) in
        x86_64) arch=amd64 ;;
        aarch64) arch=arm64 ;;
        *) fail "it supports x86-64 and 64-bit ARM. This machine is $(uname -m)." ;;
    esac
    [[ -c /dev/net/tun ]] || modprobe tun 2>/dev/null || true
    [[ -c /dev/net/tun ]] || fail "/dev/net/tun is missing. On a container-based VPS, ask your provider to enable TUN."

    # Only this installer writes host.yaml. Without it, gateway files belong to
    # an installation made by hand.
    if [[ ! -e $config/host.yaml ]]; then
        local path
        for path in "$config"/{sgw-c,sgw-u,pgw-c,pgw-u}.yaml "$units/hyperion-gateway@.service" "$units/hyperion-gateway-ui.service"; do
            if [[ -e $path ]] && ! grep -Fxq -- "$marker" "$units/hyperion-gateway-network.service" 2>/dev/null; then
                fail "$path belongs to a gateway that was installed by hand. Nothing was changed. Keep managing it as described in docs/CONSOLE-INSTALL.md. To replace it, stop its services, then move away its settings in $config and its service files $units/hyperion-gateway*."
            fi
        done
    fi
}

# Succeeds if the installed programs are the ones that run, and they are healthy.
runs_well() {
    local role
    for role in sgw-u pgw-u sgw-c pgw-c; do
        [[ /proc/$(systemctl show -p MainPID --value "hyperion-gateway@$role" 2>/dev/null)/exe -ef $programs/$role ]] || return 1
    done
    "$cli" status >/dev/null 2>&1
}

# Finds out what earlier runs have left.
check_installation() {
    # A run may have been cut off just before it could tell that all was well.
    if [[ -e $unfinished || -d $programs/previous ]] && runs_well; then
        rm -rf -- "$unfinished" "${programs:?}/previous"
    fi
    [[ ! -e $unfinished ]] || worked=false
    if [[ -e $config/host.yaml && $reset == false ]] && ((${#setup_options[@]})); then
        # Settings that have never worked can go.
        [[ $worked == false ]] ||
            fail "the gateway is already set up. To upgrade it and keep its settings, leave out ${setup_options[*]%%=*}. With --reset it starts over with new settings, which disconnects phones."
        reset=true
    fi
    # Somebody who has switched only the web console off wants it to stay off.
    if systemctl is-enabled -q hyperion-gateway@sgw-c 2>/dev/null &&
        ! systemctl is-enabled -q hyperion-gateway-ui 2>/dev/null && ! systemctl is-active -q hyperion-gateway-ui; then
        services=("${services[@]:0:4}")
        note "the web console is switched off. To use it: sudo systemctl enable --now hyperion-gateway-ui"
    fi
}

install_tools() {
    local tool missing=() packages=()
    for tool in ip ss nft tar gzip sha256sum curl flock; do
        have "$tool" || missing+=("$tool")
    done
    ((${#missing[@]})) || return 0
    say "Installing missing tools: ${missing[*]}"
    for tool in "${missing[@]}"; do
        case $tool in
            ip | ss) have apt-get && packages+=(iproute2) || packages+=(iproute) ;;
            nft) packages+=(nftables) ;;
            sha256sum) packages+=(coreutils) ;;
            curl) packages+=(curl ca-certificates) ;;
            flock) packages+=(util-linux) ;;
            *) packages+=("$tool") ;;
        esac
    done
    if have apt-get; then
        # A new server may be busy with its first updates.
        apt-get update -qq || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=300 "${packages[@]}" >/dev/null
    elif have dnf; then
        dnf install -y -q "${packages[@]}"
    else
        fail "install these tools first: ${missing[*]}"
    fi
    for tool in "${missing[@]}"; do
        have "$tool" || fail "could not install $tool."
    done
}

# Writes through a pipe, because curl from the snap store cannot write to $cache.
download() {
    curl -fsSL --retry 3 "$1" | cat >"$2"
}

# Sets src to the source directory and version to its commit.
get_source() {
    local here=''
    [[ ! -f $script ]] || here=$(cd -- "$(dirname -- "$script")" && pwd -P)
    # Only a script inside a checkout may use the files around it. Next to one that
    # was downloaded alone, for example to /tmp, they can be anybody's.
    if [[ -z $ref && $here == */deploy ]] && grep -qx "module github.com/$repository" "${here%/deploy}/go.mod" 2>/dev/null; then
        src=${here%/deploy}
        version=$(git -c safe.directory="$src" -C "$src" describe --always --dirty --abbrev=12 2>/dev/null || echo local)
        return
    fi
    say "Downloading Hyperion SGW/PGW"
    src=$cache/source
    rm -rf -- "${cache:?}/source"
    mkdir "$src"
    download "https://codeload.github.com/$repository/tar.gz/${ref:-main}" "$cache/source.tar.gz" ||
        fail "could not download ${ref:-main} from github.com/$repository."
    tar -xzf "$cache/source.tar.gz" -C "$src" --strip-components=1 || fail "the download is damaged. Run the installer again."
    # GitHub records the commit in the archive's header.
    version=$(gzip -dc "$cache/source.tar.gz" 2>/dev/null | head -c 1024 | grep -ao 'comment=[0-9a-f]\{40\}' | cut -c9-20 || true)
    version=${version:-${ref:-main}}
}

# Uses a Go on this machine if it is recent enough, or a temporary download.
get_go() {
    local go found required
    required=$(sed -n 's/^go //p' "$src/go.mod")
    for go in go /usr/local/go/bin/go "$cache/go/bin/go"; do
        # Without GOTOOLCHAIN=local an older Go may answer for a newer one.
        found=$(GOTOOLCHAIN=local "$go" env GOVERSION 2>/dev/null) || continue
        if [[ $found =~ ^go[0-9.]+$ && $(printf '%s\n' "$required" "${found#go}" | sort -V | head -n 1) == "$required" ]]; then
            go_command=$go
            return
        fi
    done
    say "Downloading Go $go_version to build it (about 70 MB, removed afterwards)"
    local archive=$cache/go.tar.gz sum=go_sha256_$arch
    download "https://go.dev/dl/go$go_version.linux-$arch.tar.gz" "$archive" || fail "could not download Go from go.dev."
    echo "${!sum}  $archive" | sha256sum -c --quiet >/dev/null 2>&1 || fail "the Go download is damaged. Run the installer again."
    rm -rf -- "${cache:?}/go" "${cache:?}/unpack"
    mkdir "$cache/unpack"
    tar -xzf "$archive" -C "$cache/unpack"
    mv -- "$cache/unpack/go" "$cache/go" # in one step, in case this is interrupted
    rm -f -- "$archive"
    go_command=$cache/go/bin/go
}

free_space() { df -Pk "$1" | awk 'NR==2 {print int($4/1024)}'; } # in MB

build() {
    built=$cache/bin
    if [[ -x $built/hyperion-gateway && $("$built/hyperion-gateway" version) == "$version" && $version != *dirty && $version != local ]]; then
        return # from an earlier run that stopped after this step
    fi
    local free jobs=()
    # What an interrupted run has left there is needed again.
    free=$(($(free_space "$cache") + $(du -sm "$cache" | cut -f1)))
    ((free > 1200)) || fail "building needs about 1.2 GB in $cache, and $free MB is available."
    get_go
    # One step at a time takes longer but fits a server with 1 GB of memory.
    (($(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo) > 1000)) || jobs=(-p 1)
    say "Building version $version (a minute or two)"
    rm -rf -- "${cache:?}/bin" "${cache:?}/bin.new"
    mkdir "$built.new"
    (
        cd "$src"
        export HOME=$cache GOPATH=$cache/gopath GOCACHE=$cache/build GOTOOLCHAIN=local GOFLAGS=-modcacherw CGO_ENABLED=0
        "$go_command" build ${jobs[@]+"${jobs[@]}"} -mod=readonly -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$version" -o "$built.new/" \
            ./cmd/{sgw-c,sgw-u,pgw-c,pgw-u,hyperion-gateway-ui,hyperion-gateway}
    ) >"$cache/build.log" 2>&1 || {
        tail -n 20 "$cache/build.log" >&2
        fail "the build failed."
    }
    mv -- "$built.new" "$built" # in one step, so that $built is always complete
}

create_account() {
    getent group "$account" >/dev/null || groupadd --system "$account"
    getent passwd "$account" >/dev/null ||
        useradd --system --gid "$account" --no-create-home --home-dir /nonexistent --shell "$(command -v nologin || echo /usr/sbin/nologin)" "$account"
    install -d -o "$account" -g "$account" -m 0750 "$config"
    install -d -o root -g "$account" -m 0750 "$secrets"
}

# Replaces a file in one step, so that a running program keeps its old copy.
place() {
    local mode=$1 source=$2 target=$3
    install -D -o root -g root -m "$mode" -- "$source" "$target.new"
    mv -f -- "$target.new" "$target"
}

configure() {
    local options=(${setup_options[@]+"${setup_options[@]}"}) free output
    mkdir -p "$programs"
    free=$(free_space "$programs")
    ((free > 150)) || fail "the programs need about 150 MB in $programs, and $free MB is available. Nothing was changed."
    if [[ -e $config/host.yaml && $reset == false ]]; then
        "$built/hyperion-gateway" apply --check && return
        [[ ! -e $cli ]] || fail "see above. The installed version was not changed."
        # Without an installed gateway, no phone can still use the saved sessions.
        "$built/hyperion-gateway" apply --check --disconnect-phones || fail "see above."
        forget=(--disconnect-phones)
        return
    fi
    [[ $reset == false ]] || options+=(--replace)
    systemctl stop "${services[@]}" 2>/dev/null || true
    [[ ! -e $config/host.yaml ]] || "$built/hyperion-gateway" host-down || true
    say "Choosing settings for this machine"
    [[ -z $mmes ]] || options+=("--mme=$mmes")
    [[ -z $enodebs ]] || options+=("--enodeb=$enodebs")
    if ! output=$("$built/hyperion-gateway" setup ${options[@]+"${options[@]}"}); then
        [[ $reset == false ]] || systemctl start hyperion-gateway-network "${services[@]}" 2>/dev/null || true
        fail "see above."
    fi
    [[ -z $output ]] || notes+="${notes:+$'\n'}$output"
    touch -- "$unfinished"
    mmes='' enodebs=''
}

# The console's restart buttons need polkit to know which service is asking. D-Bus
# passes that on since version 1.15.8, which is newer than in Ubuntu 24.04 and
# Debian 12. Without it the buttons are left out, and "apply" does their job.
polkit_knows_services() {
    local polkit
    polkit=$(pkaction --version 2>/dev/null | awk '{print int($NF)}')
    [[ -d /etc/polkit-1/rules.d ]] && ((${polkit:-0} >= 124)) &&
        busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus GetConnectionCredentials s org.freedesktop.systemd1 2>/dev/null | grep -q ProcessFD
}

place_programs() {
    local name
    for name in sgw-u pgw-u sgw-c pgw-c hyperion-gateway-ui; do
        place 0755 "$1/$name" "$programs/$name"
    done
    place 0755 "$1/hyperion-gateway" "$cli"
}

install_files() {
    say "Installing programs and services"
    local directory file port installed=("$programs"/{sgw-u,pgw-u,sgw-c,pgw-c,hyperion-gateway-ui} "$cli")
    # The last healthy version stays in "previous" until the new one is healthy
    # too, even if a run is interrupted in between.
    if [[ $worked == true && ! -d $programs/previous && -e $units/hyperion-gateway-network.service ]] && ls -- "${installed[@]}" >/dev/null 2>&1; then
        rm -rf -- "${programs:?}/previous.new"
        mkdir -p "$programs/previous.new/units"
        cp -p -- "${installed[@]}" "$programs/previous.new/"
        cp -a -- "$units"/hyperion-gateway* "$programs/previous.new/units/"
        mv -- "$programs/previous.new" "$programs/previous"
    fi
    place_programs "$built"
    place 0755 "$src/deploy/uninstall.sh" "$programs/uninstall.sh"
    # On Red Hat Enterprise Linux and its relatives, sudo ignores /usr/local/bin.
    if grep -Eqs '^[[:space:]]*Defaults.*secure_path' /etc/sudoers && ! grep -Eqs '^[[:space:]]*Defaults.*secure_path.*/usr/local/bin' /etc/sudoers; then
        ln -sfn -- "$cli" /usr/bin/hyperion-gateway ||
            note "sudo does not search /usr/local/bin on this machine. Write \"sudo $cli\" in place of \"sudo hyperion-gateway\"."
    fi
    # An earlier version may have used other names for its own drop-ins.
    for file in "$units"/hyperion-gateway@*.service.d/*.conf; do
        ! grep -Fxq -- "$marker" "$file" 2>/dev/null || rm -f -- "$file"
    done
    for directory in "$src/deploy/systemd" "$src/deploy/one-command"; do
        for file in "$directory"/*.service "$directory"/*.service.d/*.conf; do
            place 0644 "$file" "$units/${file#"$directory/"}"
        done
    done
    port=$(awk '$1 == "console_port:" {print int($2)}' "$config/host.yaml")
    sed -i "s/ -listen 127.0.0.1:8090 / -listen 127.0.0.1:${port:-8090} /" "$units/hyperion-gateway-ui.service"
    if polkit_knows_services; then
        place 0644 "$src/deploy/systemd/60-hyperion-gateway-ui.rules" /etc/polkit-1/rules.d/60-hyperion-gateway-ui.rules
    else
        sed -i 's/ -service-manager systemd$/ -service-manager none/' "$units/hyperion-gateway-ui.service"
    fi
    printf '%s\nnet.ipv4.ip_forward = 1\n' "$marker" >/etc/sysctl.d/90-hyperion-gateway.conf
    systemctl daemon-reload
}

# Lets MMEs and eNodeBs in, and phones through to every other zone but not to this
# machine. Each call takes one zone, and "Already enabled" is not an error.
open_firewalld() {
    local change=(firewall-cmd --permanent)
    "${change[@]}" --add-port=2123/udp --add-port=2152/udp &&
        { "${change[@]}" --info-zone=hyperion >/dev/null 2>&1 || "${change[@]}" --new-zone=hyperion; } &&
        "${change[@]}" --zone=hyperion --add-interface=hyperion0 &&
        { "${change[@]}" --info-policy=hyperion-phones >/dev/null 2>&1 || "${change[@]}" --new-policy=hyperion-phones; } &&
        "${change[@]}" --policy=hyperion-phones --add-ingress-zone=hyperion &&
        "${change[@]}" --policy=hyperion-phones --add-egress-zone=ANY &&
        "${change[@]}" --policy=hyperion-phones --set-target=ACCEPT &&
        firewall-cmd --reload
}

open_ufw() {
    ufw allow 2123/udp comment 'Hyperion gateway S11' && ufw allow 2152/udp comment 'Hyperion gateway S1-U'
}

open_firewall() {
    local firewall answer
    if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
        firewall=firewalld
    elif have ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
        firewall=ufw
    else
        return 0
    fi
    say "Opening UDP ports 2123 and 2152 in $firewall"
    answer=$("open_$firewall" 2>&1) ||
        note "$firewall refused a change (${answer##*$'\n'}). Open UDP ports 2123 and 2152 in it yourself, and let traffic from the interface hyperion0 through."
}

# Starts the programs that are in place, and succeeds if they become healthy.
run_gateway() {
    if ! systemctl start hyperion-gateway-network; then
        journalctl -u hyperion-gateway-network -n 5 -o cat --no-pager
        return 1
    fi
    # Connected phones stay, unless settings were changed but not applied before.
    [[ ${#forget[@]} == 0 ]] || "$cli" apply "${forget[@]}" >/dev/null 2>&1 || true
    systemctl restart "${services[@]}" || true
    "$cli" status --wait 30s && rm -f -- "$unfinished"
}

start() {
    say "Starting the gateway"
    systemctl enable -q hyperion-gateway-network "${services[@]}"
    if ! run_gateway; then
        [[ -d $programs/previous && $reset == false ]] ||
            fail "the gateway is installed but not healthy. After solving the problem, run this installer again."
        say "Going back to the previous version"
        place_programs "$programs/previous"
        rm -rf -- "${units:?}"/hyperion-gateway*
        cp -a -- "$programs/previous/units/." "$units/"
        systemctl daemon-reload
        rm -rf -- "${programs:?}/previous"
        run_gateway ||
            fail "the gateway is not healthy with the previous version either. After solving the problem, run this installer again."
        fail "version $version did not become healthy here, so the previous version is in place again."
    fi
    rm -rf -- "${programs:?}/previous"
    # On an upgrade these can be refused, for example while phones are connected.
    [[ -z $enodebs ]] || "$cli" allow-enodeb "$enodebs" || note "--enodeb was not applied. The reason is above the connection details."
    [[ -z $mmes ]] || "$cli" allow-mme "$mmes" || note "--mme was not applied. The reason is above the connection details."
}

report() {
    local tested=true
    say "Trying the gateway with a simulated phone"
    "$cli" test || tested=false
    # First what a later run would trust, in case this is interrupted.
    rm -f -- "$cache/bin/hyperion-gateway" "$cache/go/bin/go"
    rm -rf -- "${cache:?}"
    echo
    echo "Hyperion SGW/PGW $version is running and starts with this machine."
    "$cli" info
    [[ $tested == true ]] ||
        note "the simulated phone found a problem, shown above the connection details. After solving it, run: sudo hyperion-gateway test"
    [[ -z $notes ]] || printf '\n%s\n' "$notes"
}

main() {
    parse_options "$@"
    check_machine
    install_tools
    exec 9>/run/hyperion-gateway-install.lock
    flock -w 10 9 || fail "another installation is running."
    umask 022
    mkdir -p "$cache"

    check_installation
    get_source
    build
    create_account
    configure
    install_files
    open_firewall
    start
    report
}

# Nothing runs before the whole script has arrived.
main "$@"
