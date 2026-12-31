# Gateway deployment reference

Start with the [single-host setup](CONFIGURATION.md) to check the four programs. Use the settings below when adding peers or moving the gateway onto a routed network.

For the operator web console, follow the [persistent installation guide](CONSOLE-INSTALL.md).

## Addresses and interfaces

| Interface | Sender and receiver in this example | Fields that must match |
| --- | --- | --- |
| S11, UDP 2123 | MME `10.77.0.2` to SGW-C `10.77.0.30` | Point the MME’s SGW selection at `.30`. Put the MME’s actual source address in SGW-C `allowed_mme`. |
| S1-U, UDP 2152 | eNodeB `10.77.0.3` and SGW-U `10.77.0.31` | Put the eNodeB GTP-U source in `allowed_access_peers`, or an IPv4 network of /16 or smaller that contains it, such as `10.77.0.0/24`. SGW-C `sgwu_access_ip` must match SGW-U `access_gtpu_listen`. |
| S5-C, UDP 2123 | SGW-C `10.77.0.32` and PGW-C `10.77.0.40` | Set `pgw_control` and the MME’s PGW selection for APN `internet` to `.40`. PGW-C `allowed_sgw` contains `.32`. |
| S5-U, UDP 2152 | SGW-U `10.77.0.33` and PGW-U `10.77.0.41` | SGW-C `sgwu_core_ip`, PGW-C `pgwu_user_ip`, the two GTP-U listeners and their peer allowlists must agree. |
| Sxa and Sxb, UDP 8805 | SGW-C `.30` to SGW-U `.31` and PGW-C `.40` to PGW-U `.41` | Each controller’s `pfcp_remote` is the matching user plane’s `pfcp_listen`. Its `pfcp_advertise` is allowed at the user plane. |
| SGi | PGW-U `hyperion0`, gateway `10.78.0.1` | PGW-C and PGW-U agree on pool `10.78.0.0/24`. For a routed uplink, enable IPv4 forwarding on the gateway and provide a return route for this prefix through the PGW-U. |

The HSS subscriber profile, UE and PGW-C must use the same APN, here `internet` with IPv4. Provision the subscriber in your HSS. Configure S1AP between the eNodeB and MME and S6a between the MME and HSS. These processes are separate from the four gateways.

The two example DNS addresses, `10.77.0.53` and `10.77.0.54`, need DNS servers reachable on SGi. Set both `dns_ipv4` entries to your lab resolvers before testing DNS. The sample namespace has no external uplink.

For an Open5GS 2.8.0 MME, set the MME’s `gtpc.server[].address` to its S11 address. Under `mme.gtpc.client`, point `sgwc[].address` at Hyperion SGW-C and `smf[].address` at Hyperion PGW-C for this APN. Open5GS calls the EPC PGW-C function SMF in this setting. Bind the eNodeB’s S1-U socket to the address in the SGW-U allowlist. After a successful attach, confirm that the UE receives a pool address, exchanges traffic with the SGi network, and that detaching releases the session.

## Site addresses and persistent state

- Assign routable interface addresses to each host, then edit both ends of each row above. The default IPv4 profile uses `10.0.0.0/8` for management, PFCP, GTP-U and the UE pool. The pool must be between /8 and /30 and include its configured gateway. Two SGW options permit other private networks, such as `192.168.1.0/24`. Set `site_control_prefixes` for S11 and Sxa, and `site_access_prefixes` for S1-U. SGW-C and SGW-U both need the S1-U option. Each listener and its peers must use a compatible address family.
- Replace both inline `subscriber_salt` keys with `subscriber_salt_file` paths before keeping sessions across restarts. Generate a private value once per installation, for example with `(umask 077; openssl rand -hex 32 > subscriber.salt)`, then place the file where the corresponding service account can read it. Save it with the configuration. Changing the salt changes the control journal identity.
- For persistence, set `state_file` on each controller and PGW-U to an absolute path in its own service-owned state directory. For durable PGW-U operation with the portable datapath, use `datapath_backend: tun-multiqueue`, `gtpu_workers: 2` (or 4, 8, 16), `production: true`, and `state_file`. The PGW-U needs network administration privileges for its TUN. Match routes, DNS, MTU and return routing to the deployed packet network.
- Validate each new file with `bin/<role> --config <file> --check-config`. With control-plane journals, run `--check-state` on the SGW-C and PGW-C before restarting with edits. It checks the existing primary journal header. Session identity includes addresses, peers and the salt. Back up the stopped state directory and sidecars together. [Control journal identity](../deploy/release/state-identity.txt)
- The management endpoints expose gateway status on the addresses configured in `management_listen`. Keep them on the management network. Default debug listeners use loopback. If a socket is already in use, inspect the process’s log and compare all listener addresses and ports.

## Console checks in the release lab

In the gateway-only lab, all four processes identified themselves at their configured management addresses. Browser tests exercised sign-in, all four configuration forms, validation, saving, restart confirmation and sign-out. Changing the PGW-C management port moved its live health and metrics to the new port. Each of the four individual restart tests changed only the selected process ID.

In the full LTE lab, one simulated phone attached, exchanged an ICMP echo and detached. The console then reported one accepted PGW-C session, two forwarded packets on SGW-U, two on PGW-U and zero active PGW-C sessions.

## Tested Open5GS gateway combinations

A one-UE Linux lab test used the Open5GS 2.8.0 MME and HSS, a software eNodeB/UE and the IPv4 `internet` APN. Each row completed EPS attach, an ICMP echo over the assigned uplink and downlink tunnels, detach and S1 context release.

| Serving gateway pair | PDN gateway pair | UE address assigned in the test |
| --- | --- | --- |
| Hyperion SGW-C and SGW-U | Hyperion PGW-C and PGW-U | 10.78.0.2 |
| Hyperion SGW-C and SGW-U | Open5GS SMF and UPF | 10.45.0.2 |
| Open5GS SGW-C and SGW-U | Hyperion PGW-C and PGW-U | 10.78.0.2 |

The Hyperion gateway candidate was based on `99efee507a86`. With an Open5GS SGW and the Hyperion PGW example, use `allowed_sgw: [10.77.0.30]` on PGW-C and `allowed_sgwu: [10.77.0.31]` on PGW-U. Open5GS reuses its S11 and S1-U addresses on S5.

Each pair used its own PFCP controller and user plane. The last two rows exercised mixed S5-C and S5-U. The test endpoint was local to the lab network namespace. Radio, external Internet access, IPv6 and IMS require separate verification.

## Mixed PFCP peers

These results use the public-source gateway binaries and Open5GS 2.8.0 in a private namespace. The two native Hyperion control/user-plane pairs both reached healthy status. For the simplest mixed core, use the SGW pair together and the PGW pair together. Change one interface at a time and verify UE traffic in both directions.

| Controller | User plane | Observed during startup or attach |
| --- | --- | --- |
| Open5GS SGW-C | Hyperion SGW-U | Association and heartbeat succeeded. During an EPS attach, Hyperion rejected PFCP Session Establishment with cause 73 (rule creation/modification failure). The two Open5GS packet detection rules omitted Outer Header Removal, which this SGW-U requires. Open5GS returned S11 cause 74 to the MME. The UE received no default bearer. |
| Hyperion SGW-C | Open5GS SGW-U | Association and heartbeat succeeded. Open5GS reported unimplemented PFCP message type 7 (Association Update Request). Hyperion SGW-C timed out during state reconciliation and exited. |
| Open5GS SMF/PGW-C | Hyperion PGW-U | Association and heartbeat succeeded. During an EPS attach, the SGW established its session, then Hyperion rejected Sxb Session Establishment with cause 73. Its PGW-U requires one telemetry URR per PDR, optionally with a quota URR. The SMF returned S5 cause 74 and no bearer reached the UE. |
| Hyperion PGW-C | Open5GS UPF | Association and heartbeat succeeded. Open5GS reported unimplemented PFCP message type 7. Hyperion PGW-C timed out during state reconciliation and exited. |

In both cases with an Open5GS controller, Open5GS also logged that the peer did not advertise F-TEID allocation/release. The packet capture distinguishes the accepted Association Setup Response (PFCP type 6, cause 1) from the rejected Session Establishment Response (type 51, cause 73). Use a matching control/user-plane pair for subscriber traffic on this version.

## Optional interfaces

- **Subscriber policy and charging.** PGW-C supports Diameter Gx and Gy. SGW-C and PGW-C support offline records. PGW-C can send RADIUS accounting records. Configure these only when you have a corresponding peer or mediation system. [Gx watchdog](../deploy/release/gx-watchdog.txt), [Gy online charging](../deploy/release/gy-online-charging.txt), [offline records](../deploy/release/charging-records.txt), [RADIUS](../deploy/release/radius-accounting.txt)
- **Additional user planes and QoS.** Configure multiple SGW-Us on SGW-C, including their individual PFCP and user-plane addresses. The optional DSCP profile marks transport traffic by QCI. The eNodeB controls radio scheduling. [SGW-U selection](../deploy/release/sgwc-user-plane-selection.txt), [failover](../deploy/release/sgwc-user-plane-failover.txt), [QCI mapping](../deploy/release/qci-dscp-profile.txt)
- **WLAN access.** PGW-C and PGW-U support configured S2a/S2b peers, with optional Diameter S6b AAA on PGW-C. This requires separate interoperation testing with the intended access equipment. [WLAN configuration](../deploy/release/non3gpp-access.txt)
