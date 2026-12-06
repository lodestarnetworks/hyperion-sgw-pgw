#!/usr/bin/env bash
# Start the four sample gateways in a temporary Linux network namespace.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
for role in sgw-c sgw-u pgw-c pgw-u; do
    if [[ ! -x bin/$role ]]; then
        echo "Build the gateway first by running make config-check in $root." >&2
        exit 1
    fi
done

namespace=(--net)
if (( EUID != 0 )); then
    namespace+=(--user --map-root-user)
fi
exec unshare "${namespace[@]}" bash -eu -c '
    logs=$(mktemp -d)
    pids=()
    cleanup() {
        status=$?
        if (( status != 0 )); then
            for log in "$logs"/*.log; do
                [[ ! -f $log ]] || { echo "$log" >&2; tail -5 "$log" >&2; }
            done
        fi
        for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
        wait || true
        rm -rf -- "$logs"
    }
    trap cleanup EXIT
    trap "exit 130" INT
    trap "exit 143" TERM

    ip link set lo up
    for n in 2 3 30 31 32 33 40 41; do
        ip addr add "10.77.0.$n/32" dev lo
    done
    for role in pgw-u sgw-u pgw-c sgw-c; do
        bin/"$role" --config "configs/single-host/$role.yaml" >"$logs/$role.log" 2>&1 &
        pids+=("$!")
    done
    for endpoint in 30:8080 31:8081 40:8180 41:8181; do
        url="http://10.77.0.$endpoint/healthz"
        case "$endpoint" in
            30:8080|31:8081) expected=healthy ;;
            40:8180|41:8181) expected=associated ;;
        esac
        ok=false
        for attempt in {1..30}; do
            if curl --noproxy "*" --max-time 2 -fs "$url" >"$logs/health" &&
               grep -Fq "\"status\":\"$expected\"" "$logs/health"; then
                ok=true
                break
            fi
            for pid in "${pids[@]}"; do
                if ! kill -0 "$pid" 2>/dev/null; then
                    echo "A gateway process exited before $url was ready." >&2
                    exit 1
                fi
            done
            sleep 0.2
        done
        if [[ $ok != true ]]; then echo "Health check failed at $url" >&2; exit 1; fi
        echo "$url"
        cat "$logs/health"
    done
    ip addr add 10.78.0.1/24 dev hyperion0
    ip link set hyperion0 up
    if (( $# > 0 )); then
        export no_proxy="*" NO_PROXY="*"
        "$@"
    fi
' hyperion-demo "$@"
