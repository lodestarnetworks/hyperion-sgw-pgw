# Install the browser console and four gateway services

The [one-command installer](INSTALL.md) does all of this for four roles on one machine. Follow this guide to choose every setting yourself, or to spread the roles over several hosts.

This example installs the portable Linux gateway on a dedicated, systemd-managed host. It uses a local browser login and lets an operator validate, save and restart one role at a time. For a first look, use the temporary lab in [the configuration guide](CONFIGURATION.md).

## 1. Install the files

Run from the repository root with Go, Make and systemd available. Build with `make config-check`. Create a dedicated account and install the binaries and units. Root owns the programs, service definitions and optional authorization rule.

```sh
getent passwd hyperion-gateway >/dev/null || sudo useradd --system --user-group \
    --home-dir /nonexistent --shell /usr/sbin/nologin hyperion-gateway
sudo install -d -o root -g root -m 0755 /usr/local/libexec/hyperion-gateway
sudo install -o root -g root -m 0755 bin/sgw-c bin/sgw-u bin/pgw-c bin/pgw-u \
    bin/hyperion-gateway-ui /usr/local/libexec/hyperion-gateway/
sudo install -o root -g root -m 0644 deploy/systemd/*.service /etc/systemd/system/
for dropin in deploy/systemd/*.service.d; do
    sudo install -d -o root -g root -m 0755 "/etc/systemd/system/$(basename "$dropin")"
    sudo install -o root -g root -m 0644 "$dropin"/*.conf "/etc/systemd/system/$(basename "$dropin")/"
done
sudo install -d -o hyperion-gateway -g hyperion-gateway -m 0750 /etc/hyperion-gateway
sudo install -d -o root -g hyperion-gateway -m 0750 /etc/hyperion-gateway-secrets
```

For a **new network**, generate the subscriber salt once. For an existing installation, bring across its existing salt and matching configuration and state. The controllers include the salt in their journal identity.

```sh
sudo sh -eu -c '
    salt=/etc/hyperion-gateway-secrets/subscriber.salt
    if ! test -e "$salt"; then
        umask 077
        openssl rand -hex 32 > "$salt"
        chgrp hyperion-gateway "$salt"
        chmod 0640 "$salt"
    fi
'
```

## 2. Install the four YAML files

Prepare your four role files in a staging directory. For a new install, start from `configs/single-host/`. Use addresses assigned on the host. Configure the MME, eNodeB, subscriber pool, two real DNS servers and the routes for SGi. The sample uses `10.78.0.0/24` for UEs and `hyperion0` for SGi. [Peer settings](REFERENCE.md)

Make these substitutions in the staging copies.

| File | Persistent settings |
| --- | --- |
| `sgw-c.yaml` | Remove the inline `subscriber_salt`. Set `subscriber_salt_file: /etc/hyperion-gateway-secrets/subscriber.salt` and `state_file: /var/lib/hyperion-gateway/sgw-c/state.wal`. |
| `pgw-c.yaml` | Use the same `subscriber_salt_file` and set `state_file: /var/lib/hyperion-gateway/pgw-c/state.wal`. |
| `pgw-u.yaml` | Set `datapath_backend: tun-multiqueue`, `gtpu_workers: 2`, `production: true` and `state_file: /var/lib/hyperion-gateway/pgw-u/state.wal`. Use the pool and gateway configured in PGW-C. |
| `sgw-u.yaml` | Set the radio and core traffic addresses/peer lists. The controller replays its forwarding rules at association. |

Set up the host network manager to bring up the PGW-U-created TUN and assign the configured UE gateway address each time it appears. For example, on a host already using systemd-networkd, a matching `.network` file with `[Match]` / `Name=hyperion0` and `[Network]` / `Address=10.78.0.1/24` configures the example interface. The multiqueue PGW-U creates its own TUN. Configure IPv4 forwarding and a return route for the UE pool on the external packet network.

Set `stage` below to your prepared directory. On a new install, copy the four files and validate each as the service user. Each state directory is created by systemd on service startup.

```sh
stage=/path/to/prepared-configs
for role in sgw-c sgw-u pgw-c pgw-u; do
    sudo install -o hyperion-gateway -g hyperion-gateway -m 0640 \
        "$stage/$role.yaml" "/etc/hyperion-gateway/$role.yaml" || break
    sudo -u hyperion-gateway "/usr/local/libexec/hyperion-gateway/$role" \
        --config "/etc/hyperion-gateway/$role.yaml" --check-config || break
done
```

Use absolute paths for journals, subscriber salts and any additional credential files. Give the shared service account read access to the credential files. This lets the console validate the same files as the daemon even when they have different working directories.

The console needs write permission on the configuration directory and ownership of the role YAML to replace files atomically while preserving permissions. The units give the gateway daemons a read-only configuration directory and write access to their own state directories. The console gets write access to its own state and the configuration directory. Keeping the service identity consistent lets the controller preflight read its mode 0600 journals. The sample capability drop-in grants network administration to PGW-U for the portable TUN.

## 3. Start and sign in

Enable the four roles and the console after all four configuration checks pass and the addresses are ready. The controller units start their corresponding user-plane services first.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now hyperion-gateway@sgw-u.service hyperion-gateway@pgw-u.service
sudo systemctl enable --now hyperion-gateway@sgw-c.service hyperion-gateway@pgw-c.service
sudo systemctl enable --now hyperion-gateway-ui.service
sudo cat /var/lib/hyperion-gateway-ui/admin-password
```

Open `http://127.0.0.1:8090/` on the host and sign in with that password. From a workstation, run `ssh -N -L 127.0.0.1:8090:127.0.0.1:8090 user@gateway-host` and open the same URL there. The password file is created on first start in the console’s private state directory. To rotate it, stop the console, replace `admin-password` with a new random single-line password of at least 16 characters, restore owner `hyperion-gateway` and mode 0600, and start the console again.

For direct HTTPS, install a certificate trusted for the console address and a key readable by the service account. Use `sudo systemctl edit hyperion-gateway-ui.service` and adapt this override to your management address and certificate files.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/libexec/hyperion-gateway/hyperion-gateway-ui -listen 10.77.0.30:8090 -tls-cert /etc/hyperion-gateway-secrets/console.crt -tls-key /etc/hyperion-gateway-secrets/console.key -config-dir /etc/hyperion-gateway -state-dir /var/lib/hyperion-gateway-ui -bin-dir /usr/local/libexec/hyperion-gateway -service-manager systemd
```

Reload systemd and restart `hyperion-gateway-ui.service`, then open `https://<your-management-host>:8090/`. Restart the console after replacing its certificate or key.

## 4. Allow individual restarts from the console

Install the supplied PolicyKit rule if operators should restart roles from the browser.

```sh
sudo install -o root -g root -m 0644 deploy/systemd/60-hyperion-gateway-ui.rules \
    /etc/polkit-1/rules.d/60-hyperion-gateway-ui.rules
```

The rule matches the console’s system unit, Unix user, exact restart operation and four full gateway unit names. It requires polkit support for `subject.system_unit`. Without a grant, systemd can deny a requested restart. To hide restart controls entirely, change the console service’s `-service-manager` setting to `none`. [PolicyKit rule attributes](https://polkit.pages.freedesktop.org/polkit/polkit.8.html)

**Validate** checks an edit. **Save** stages the YAML on disk. **Restart** asks systemd to run the selected role with the saved file and interrupts that role’s service. Restart control requires `systemctl` and `busctl` from the systemd package. The console inspects the loaded unit and verifies that its start command invokes the installed gateway binary directly with the selected role YAML. Keep this invocation when adapting the template and run `systemctl daemon-reload` after editing a unit. Units with custom filesystem roots or explicit bind mounts need an operator-managed restart.

For SGW-C and PGW-C the console runs the installed binary with `--check-state` from the unit’s working directory before asking systemd to restart. A journal mismatch, unreadable journal or missing required credential stops the restart. Check `journalctl -u hyperion-gateway-ui -u hyperion-gateway@sgw-c` and run the same preflight as `hyperion-gateway` to see the cause. The preflight checks the primary journal header. Full replay takes place at gateway startup.

Each changed save places the previous file beside the active one as `<role>.yaml.bak`, mode 0600. Before wider rollouts, save your own copy of each current YAML, salts and a coherent stopped state directory including sidecars. To undo a staged edit, reinstall the appropriate previous YAML with owner/group `hyperion-gateway` and mode 0640, reload the browser form and validate. If a gateway already restarted, check its journal compatibility before restarting again. [State and migration guidance](../deploy/release/state-identity.txt)
