#!/usr/bin/env bash
# Remove a gateway that deploy/install.sh installed. Settings and saved
# sessions stay, so that installing again continues with them. With --purge
# they are deleted too.
set -euo pipefail

purge=false
case ${1:-} in
    '') ;;
    --purge) purge=true ;;
    *) echo "Usage: sudo uninstall.sh [--purge]" >&2 && exit 2 ;;
esac
[[ $(id -u) == 0 ]] || { echo "Run it as root, with sudo." >&2 && exit 1; }

units=/etc/systemd/system
if ! grep -Fxq '# Managed by the Hyperion SGW/PGW installer.' "$units/hyperion-gateway-network.service" 2>/dev/null; then
    echo "The gateway on this machine was not installed by deploy/install.sh. Nothing was changed." >&2
    exit 1
fi

systemctl disable -q --now hyperion-gateway-ui hyperion-gateway@{sgw-c,pgw-c,sgw-u,pgw-u} hyperion-gateway-network 2>/dev/null || true
/usr/local/bin/hyperion-gateway host-down || true
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --permanent --remove-port=2123/udp --remove-port=2152/udp || true
    firewall-cmd -q --permanent --delete-policy=hyperion-phones || true
    firewall-cmd -q --permanent --delete-zone=hyperion || true
    firewall-cmd -q --reload || true
elif command -v ufw >/dev/null; then
    ufw delete allow 2123/udp >/dev/null 2>&1 || true
    ufw delete allow 2152/udp >/dev/null 2>&1 || true
fi

rm -f -- "$units"/hyperion-gateway{-network,-ui,@}.service "$units/hyperion-gateway@.service.d/network.conf" \
    "$units"/hyperion-gateway@{sgw-c,pgw-c}.service.d/user-plane.conf "$units"/hyperion-gateway@pgw-u.service.d/{tun,tunnel-address}.conf \
    /etc/polkit-1/rules.d/60-hyperion-gateway-ui.rules /etc/sysctl.d/90-hyperion-gateway.conf /usr/local/bin/hyperion-gateway
[[ ! -L /usr/bin/hyperion-gateway ]] || rm -f -- /usr/bin/hyperion-gateway
# A directory that still holds your own override files stays.
rmdir --ignore-fail-on-non-empty -- "$units"/hyperion-gateway@{,sgw-c,pgw-c,pgw-u}.service.d 2>/dev/null || true
rm -rf -- /usr/local/libexec/hyperion-gateway /var/cache/hyperion-gateway
systemctl daemon-reload
systemctl reset-failed 'hyperion-gateway*' 2>/dev/null || true

if [[ $purge == true ]]; then
    rm -rf -- /etc/hyperion-gateway /etc/hyperion-gateway-secrets /var/lib/hyperion-gateway /var/lib/hyperion-gateway-ui
    userdel hyperion-gateway 2>/dev/null || true
    groupdel hyperion-gateway 2>/dev/null || true # userdel leaves a group that others are in
    echo "Hyperion SGW/PGW is removed, with its settings and saved sessions."
else
    echo "Hyperion SGW/PGW is removed. Its settings are still in /etc/hyperion-gateway, and its saved"
    echo "sessions in /var/lib/hyperion-gateway. To delete them as well, install it again and use --purge."
fi
