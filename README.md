# Hyperion SGW/PGW

Hyperion SGW/PGW is Lodestar Networks’ LTE Serving Gateway and Packet Data Network Gateway. Four Go programs handle signalling and traffic. The SGW-C receives S11 requests from the MME. The PGW-C assigns UE addresses and controls the PGW-U. The SGW-U carries the eNodeB’s GTP-U traffic to the PGW-U, which connects the subscriber to the packet network over SGi.

The included web console shows both gateways in one place. Check live role health and counters, edit common settings, validate changes, save the YAML and restart a selected service. [Try the gateway console](docs/CONFIGURATION.md) or [install it on a gateway host](docs/CONSOLE-INSTALL.md).

Each role also serves JSON status and Prometheus metrics. The setup guide covers a single-host lab, peer addresses and tested Open5GS combinations. The MME contacts the HSS over S6a.

The public source includes the gateway roles, Go packages, protocol tests, generated eBPF objects and their C sources, monitoring rules, and the PGW-U journal conversion tool. Existing metric names and persistent data formats retain their established identifiers.

The repository carries the [Apache License 2.0](LICENSE). The three eBPF C programs and their embedded ELF objects declare `Dual MIT/GPL` in their kernel license sections. The Go module manifest lists the external libraries used at build time.
