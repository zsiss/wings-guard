#!/bin/sh
set -eu

repository=https://github.com/zsiss/wings-guard
version=${WINGS_GUARD_VERSION:-main}
target=/opt/wings-guard
settings=/etc/wings-guard
command=/usr/local/bin/wings-guard
unit=/etc/systemd/system/wings-guard.service
python=/usr/bin/python3
work=

fail() {
    echo "$1" >&2
    exit 1
}

finish() {
    [ -z "$work" ] || rm -rf "$work"
}

check_system() {
    [ "$(id -u)" = 0 ] || fail "Run it as root, with sudo."
    command -v systemctl >/dev/null || fail "This installer needs systemd."
    [ -x "$python" ] || fail "Python 3.10 or newer is needed."
    "$python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' || fail "Python 3.10 or newer is needed."
    [ -e /etc/pterodactyl/config.yml ] || echo "Note: Wings was not found in /etc/pterodactyl."
}

find_source() {
    here=$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)
    if [ -f "$0" ] && [ -f "$here/wings_guard/cli.py" ]; then
        return
    fi
    echo "Downloading Wings Guard ($version)"
    work=$(mktemp -d)
    trap finish EXIT
    address=${WINGS_GUARD_ARCHIVE:-$repository/archive/$version.tar.gz}
    curl -fsSL "$address" -o "$work/source.tar.gz" || fail "The download failed: $address"
    mkdir "$work/source"
    tar -xzf "$work/source.tar.gz" -C "$work/source" --strip-components=1 --no-same-owner
    here=$work/source
    [ -f "$here/wings_guard/cli.py" ] || fail "The download is not complete."
}

install_libraries() {
    if "$python" -I -c 'import yaml, yara' 2>/dev/null; then
        return
    fi
    if command -v apt-get >/dev/null; then
        apt-get update -q </dev/null
        apt-get install -y -q python3-yara python3-yaml </dev/null
    else
        "$python" -m venv "$target.venv" || fail "The Python venv module is needed."
        "$target.venv/bin/pip" install --quiet 'yara-python>=4.1' 'PyYAML>=5.4' </dev/null
        python=$target.venv/bin/python
    fi
    "$python" -I -c 'import yaml, yara' || fail "yara-python and PyYAML could not be loaded."
}

install_files() {
    rm -rf "$target.new"
    mkdir -p "$target.new"
    cp -R "$here/wings_guard" "$here/LICENSE" "$here/uninstall.sh" "$target.new/"
    find "$target.new" -name __pycache__ -type d -prune -exec rm -rf {} +
    chown -R root:root "$target.new"
    chmod -R u=rwX,go=rX "$target.new"
    rm -rf "$target"
    mv "$target.new" "$target"

    cat >"$command" <<END
#!/bin/sh
exec $python -I -c 'import sys; sys.path.insert(0, "$target"); from wings_guard.cli import main; sys.exit(main())' "\$@"
END
    chmod 755 "$command"
    install -d -m 700 "$settings" "$settings/rules" /var/lib/wings-guard
    install -m 644 "$here/packaging/wings-guard.service" "$unit"
    systemctl daemon-reload
}

main() {
    check_system
    find_source
    if [ -x "$target.venv/bin/python" ]; then
        python=$target.venv/bin/python
    fi
    install_libraries
    install_files

    if [ -e "$settings/config.json" ]; then
        if systemctl is-active --quiet wings-guard; then
            systemctl restart wings-guard
        fi
        echo "Updated. Your settings were kept."
        return
    fi
    echo "Installed."
    if (: </dev/tty) 2>/dev/null; then
        "$command" setup
    else
        echo "Next: wings-guard setup"
    fi
}

main
