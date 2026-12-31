# Install Hyperion SGW/PGW with one command

This installs the gateway part of an LTE core, the SGW and PGW. A core also needs an MME and an HSS, on the same machine or another. For the whole path from an empty machine to a connected phone, follow the [setup guide](SETUP-GUIDE.md). This page explains the installer itself.

The installer sets up SGW-C, SGW-U, PGW-C, PGW-U and the web console on one Linux machine. You need systemd, an internet connection, `sudo`, 1 GB of memory, and 1.2 GB of free disk space during the installation. It was tested on Ubuntu 24.04 (x86-64) with a simulated eNodeB and phones. It also has the steps for Debian, Raspberry Pi OS and Red Hat Enterprise Linux relatives, on x86-64 and 64-bit ARM, which have not been tested yet.

```sh
curl -fsSL https://raw.githubusercontent.com/lodestarnetworks/hyperion-sgw-pgw/main/deploy/install.sh | sudo bash
```

To read the script before it runs, download it with `curl -fsSLO https://raw.githubusercontent.com/lodestarnetworks/hyperion-sgw-pgw/main/deploy/install.sh` and start it with `sudo bash install.sh`.

It takes a few minutes, most of them to build the programs. At the end it attaches a simulated phone, checks that the phone reaches the internet, and prints your connection details. To see them again later, run `sudo hyperion-gateway info`.

```text
YOUR MME
  SGW address (S11)      192.168.1.10, UDP port 2123
  PGW address            10.77.0.40, for APN "internet"
                         It is internal and does not answer a ping.
  The MME's S11 address  10.77.0.2, if the MME runs on this machine
...
YOUR eNodeB
  MME address            192.168.1.10, if the MME runs on this machine,
                         or else the MME's own address. SCTP port 36412
  PLMN and TAC           the same as in your MME
  S1-U gateway           192.168.1.10, UDP port 2152
                         The MME tells the eNodeB. You do not enter it.
  Allowed eNodeBs        192.168.1.0/24
```

Give the machine a fixed address before you connect anything to it. The MME, the eNodeB and the gateway all rely on it.

## Connect your MME, HSS and eNodeB

The [setup guide](SETUP-GUIDE.md) shows this step by step for Open5GS MME, Hyperion MME and VectorCore MME, and for the shared cores of the Community Networks Federation (CNF).

## Choose your own settings

Put options after `bash -s --`.

```sh
curl -fsSL https://raw.githubusercontent.com/lodestarnetworks/hyperion-sgw-pgw/main/deploy/install.sh | sudo bash -s -- --mme 192.168.1.20 --apn lte
```

| Option | Use it to |
| --- | --- |
| `--mme ADDRESS` | Accept an MME on another machine. |
| `--enodeb ADDRESS` | Accept an eNodeB outside this machine’s network, by address or network. |
| `--address ADDRESS` | Choose this machine’s address for MMEs and eNodeBs, if it has several. |
| `--s11-address ADDRESS` | Use another address of this machine for the MME, for example its address in a VPN. eNodeBs keep using the main one. |
| `--apn NAME` | Use another APN than `internet`. |
| `--dns SERVER,SERVER` | Give phones other DNS servers than `1.1.1.1` and `8.8.8.8`. |
| `--ue-pool NETWORK` | Choose the phones’ addresses, inside `10.0.0.0/8`. |
| `--internal NETWORK` | Choose the /24 for traffic between the four roles, inside `10.0.0.0/8`. |
| `--no-nat` | Route the phones’ addresses on your own network instead of using NAT. |
| `--reset` | Start over with new settings. Phones are disconnected. The old settings are kept in `/var/lib/hyperion-gateway`. |
| `--ref REF` | Install another branch, tag or commit. |

## Look after it

| Command | What it does |
| --- | --- |
| `sudo hyperion-gateway info` | Shows the connection details. |
| `sudo hyperion-gateway status` | Shows the health of the four roles, their last error, and any MME that was refused. |
| `sudo hyperion-gateway test` | Attaches a simulated phone and reaches the internet with it. |
| `sudo hyperion-gateway apply` | Starts using settings that you changed in `/etc/hyperion-gateway` or saved in the web console. |

The web console listens on this machine only, usually at `http://127.0.0.1:8090/`. `info` shows its address and password, and how to open it from another computer. After saving settings there, run `apply`. The console’s own restart button is only for changes that keep phones connected, and it needs D-Bus 1.15.8 and polkit 124 or newer, which Ubuntu 24.04 and Debian 12 do not have.

Phones stay connected when you upgrade, and when you allow another eNodeB. They have to reconnect after a change to the MME list, an address, the APN, the DNS servers, the MTU or the speed limit. `apply` and `allow-mme` tell you when phones are connected and change nothing until you add `--disconnect-phones`. Settings that you saved without `apply` take effect at the next restart. The sessions that end this way are kept in `/var/lib/hyperion-gateway/previous-*`, and you can delete them.

**Upgrade** by running the command at the top of this page again, without options. It keeps your settings. If the new version does not become healthy, the previous one takes over again.

**Remove** the gateway with `sudo /usr/local/libexec/hyperion-gateway/uninstall.sh`. This keeps your settings for the next installation. Add `--purge` to delete them too.

## If something does not work

| What you see | What to do |
| --- | --- |
| The MME gets no answer from the SGW | Run `sudo hyperion-gateway status`. If it names your MME, allow it with the command shown. |
| The eNodeB reports an unknown PLMN | Compare the PLMN and tracking area code with the MME. |
| The phone is rejected with an APN or “service option” error | Use the same APN in the phone, its HSS profile and the gateway, and in the MME if its settings list APNs. |
| The attach fails with a Hyperion or Open5GS HSS profile that has a fixed IP address | Remove the static address from the profile. |
| The phone has an address but no internet | Run `sudo hyperion-gateway test`. If it fails, it names the reason. If it passes, run `sudo hyperion-gateway status`. When it reports refused radio packets, allow the eNodeB. When it does not, the eNodeB’s packets do not arrive: it needs a route to the “S1-U gateway” address, without NAT. |
| The gateway is not healthy after a reboot | Run `sudo hyperion-gateway status`. It shows the reason, for example that the machine has another address now. |
| `status` reports a corrupt journal | Run `sudo hyperion-gateway apply --disconnect-phones`. It sets the saved sessions aside and starts without them. |

## What it changes on your machine

| Part | Where |
| --- | --- |
| Programs | `/usr/local/bin/hyperion-gateway` and `/usr/local/libexec/hyperion-gateway` |
| Settings | `/etc/hyperion-gateway` and `/etc/hyperion-gateway-secrets` |
| Saved sessions and the console password | `/var/lib/hyperion-gateway` and `/var/lib/hyperion-gateway-ui` |
| Services | `hyperion-gateway-network`, four `hyperion-gateway@` roles and `hyperion-gateway-ui`, under the account `hyperion-gateway` |
| Network | Internal addresses on the loopback interface, the tunnel `hyperion0`, IPv4 forwarding, and the nftables table `hyperion_gateway` for NAT |
| Firewall | UDP ports 2123 and 2152, if ufw or firewalld is active (in firewalld’s default zone). Forwarding for `hyperion0`, if iptables is installed. |

The gateway’s status ports have no login, so only software on this machine can reach them. Phones can reach the internet and your network, but not this machine itself. Ping and a DNS server on this machine still work. To let phones reach other services here, set `phones_reach_host: true` in `/etc/hyperion-gateway/host.yaml` and run `sudo systemctl start hyperion-gateway-network`.

S11 and S1-U carry no encryption of their own. Keep them on a private network or inside a VPN. On a server with only a public address, the installer keeps both on internal addresses until you add a VPN and choose its address with `--address`.
