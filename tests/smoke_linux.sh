#!/bin/sh
# Live Linux smoke test for bring: Secret Service CRUD and fd delivery.
# Usage: tests/smoke_linux.sh /path/to/bring
set -eu

if [ "${1-}" = "--inside" ]; then
    bin=$2
    eval "$(printf '%s' 'ci-keyring-password' | gnome-keyring-daemon --unlock --components=secrets --daemonize)"
    service="com.bloodring.ci.$$"
    account="ci-account"
    secret="ci-s3cr3t-123"
    out=$(mktemp)
    cleanup() {
        rm -f "$out"
        "$bin" delete "$service" "$account" >/dev/null 2>&1 || true
    }
    trap cleanup EXIT

    printf '%s' "$secret" | "$bin" set --stdin "$service" "$account"
    "$bin" has "$service" "$account"
    "$bin" get --fd 3 "$service" "$account" 3>"$out"
    [ "$(cat "$out")" = "$secret" ] || {
        echo "smoke_linux: fd 3 secret mismatch" >&2
        exit 1
    }
    "$bin" get --fd 3 --newline "$service" "$account" 3>"$out"
    [ "$(cat "$out")" = "$(printf '%s\n' "$secret")" ] || {
        echo "smoke_linux: fd 3 newline mismatch" >&2
        exit 1
    }
    "$bin" delete "$service" "$account"
    if "$bin" has "$service" "$account"; then
        echo "smoke_linux: credential still present after delete" >&2
        exit 1
    fi
    exit 0
fi

bin=${1:?usage: smoke_linux.sh /path/to/bring}
[ -x "$bin" ] || {
    echo "smoke_linux: not executable: $bin" >&2
    exit 1
}
case "$bin" in
    /*) ;;
    *) bin="$(cd "$(dirname "$bin")" && pwd)/$(basename "$bin")" ;;
esac

runtime=$(mktemp -d)
trap 'rm -rf "$runtime"' EXIT
chmod 700 "$runtime"
export XDG_RUNTIME_DIR="$runtime"
exec dbus-run-session -- "$0" --inside "$bin"
