# Hyperion SGW/PGW

Hyperion SGW/PGW is Lodestar Networks’ LTE Serving Gateway and Packet Data Network Gateway. Four Go programs handle signalling and traffic. The SGW-C receives S11 requests from the MME. The PGW-C assigns UE addresses and controls the PGW-U. The SGW-U carries the eNodeB’s GTP-U traffic to the PGW-U, which connects the subscriber to the packet network over SGi.

## Install it with one command

You need a Linux machine with systemd, on x86-64 or 64-bit ARM.

```sh
curl -fsSL https://raw.githubusercontent.com/lodestarnetworks/hyperion-sgw-pgw/main/deploy/install.sh | sudo bash
```

The installer picks the addresses, sets up phone access to the internet, starts all four programs and the web console, and tries them with a simulated phone. It then prints what to enter in your MME, HSS and eNodeB. It accepts any eNodeB on the same network from the start. A working core also needs an MME and an HSS.

- [Setup guide](docs/SETUP-GUIDE.md) for [Open5GS MME](docs/SETUP-GUIDE.md#open5gs-mme), [Hyperion MME](docs/SETUP-GUIDE.md#hyperion-mme) and [VectorCore MME](docs/SETUP-GUIDE.md#vectorcore-mme), and for the [CNF cores](docs/SETUP-GUIDE.md#connect-to-the-cnf-cores)
- [Installer options, upgrades, troubleshooting and removal](docs/INSTALL.md)

## What is included

The included web console shows both gateways in one place. Check live role health and counters, edit common settings, validate changes, save the YAML and restart a selected service. [Try the gateway console](docs/CONFIGURATION.md) or [install the parts by hand](docs/CONSOLE-INSTALL.md).

Each role also serves JSON status and Prometheus metrics. The [configuration guide](docs/CONFIGURATION.md) covers a single-host lab and peer addresses, and the [reference](docs/REFERENCE.md) lists the tested Open5GS combinations. The MME contacts the HSS over S6a.

The public source includes the gateway roles, Go packages, protocol tests, generated eBPF objects and their C sources, monitoring rules, and the PGW-U journal conversion tool. Existing metric names and persistent data formats retain their established identifiers.

The repository carries the [Apache License 2.0](LICENSE). The three eBPF C programs and their embedded ELF objects declare `Dual MIT/GPL` in their kernel license sections. The Go module manifest lists the external libraries used at build time.
