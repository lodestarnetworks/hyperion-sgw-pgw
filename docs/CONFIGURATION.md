# Set up Hyperion SGW/PGW

The gateway carries an LTE phone’s data between the radio and the packet network. It runs four programs. **SGW-C and PGW-C** set up the connection and assign the phone an IP address. **SGW-U and PGW-U** carry its packets. Start by running all four together on one Linux machine.

## 1. Open the gateway console

On Linux, install Go 1.27 or newer, Make, Python 3, iproute2 and util-linux. The example needs a working `/dev/net/tun` and permission to create a private user and network namespace. Open a terminal in the `hyperion-sgw-pgw` directory and run these commands.

```sh
make build
python3 scripts/console-demo.py
```

Leave that terminal open. It prints the browser address and the path to a private password file. On the same machine open [the gateway console](http://127.0.0.1:8090/). Open a second terminal and copy the printed `cat` command into it. Paste the password into **Operator sign in**. If port 8090 is busy, run `python3 scripts/console-demo.py --port 0` and open the address it prints.

## 2. See what is running

**Overview** should show **4 of 4 roles healthy** once both gateway pairs are connected. Select **View details** on a role or open **Monitoring**. SGW-C shows sessions and bearers. SGW-U shows forwarded packets and bytes. The PGW roles show their own session and traffic counters. Zero sessions is expected in this gateway-only example. To connect a simulated phone and check data transfer through both gateways, follow the [full LTE quickstart](https://github.com/lodestarnetworks/hyperion-mme/blob/main/docs/LTE-QUICKSTART.md).

![Overview showing all four healthy roles in the gateway demo](console-overview.png)

## 3. Make your first change

Try changing the PGW controller’s monitoring port in the private demo. This gives you a change you can see immediately.

1. Open **Configuration** and choose **PGW-C**. Change **Management listener** from `10.77.0.40:8180` to `10.77.0.40:8280`.
2. Choose **Validate**. This checks the proposed settings using the gateway’s configuration loader. **Save configuration** writes them to the demo’s `pgw-c.yaml` and keeps the previous file as `pgw-c.yaml.bak`.
3. Choose **Restart PGW-C** and confirm. Only that process restarts. On a serving network a restart can interrupt subscriber sessions. After a listener change the console starts checking the new address as soon as you save, so PGW-C may appear offline until it restarts.
4. Open **Monitoring**, select **PGW-C** and check its new address and health. To undo the exercise, change the port back to `8180`, save and restart PGW-C again.

**Ctrl+C** in the first terminal stops this demo. Each launch uses a fresh copy of the sample YAML. The private directory printed at startup keeps that run’s files and logs.

## Use the console on your gateway

The [one-command installer](INSTALL.md) sets up the gateway and this console together on one machine. To do it by hand, install the supplied service on the machine that holds the four role files. The guide covers the service account, password, SSH access, backups and how to enable restart buttons for those four local services. [Install the gateway console](CONSOLE-INSTALL.md)

On a split-host installation, the console can monitor reachable management addresses. Saving writes to its local configuration directory. Distribute changes and restart remote daemons through your deployment system.

The editor shows common settings already present in each file. For example, select **SGW-C** for allowed MMEs, **SGW-U** for radio peers, **PGW-C** for subscriber DNS and **PGW-U** for the packet network interface. Edit advanced settings and secrets on the host. When changing the APN, address pool or subscriber gateway, update **both PGW roles** and check that the HSS subscription and phone use the same APN. Each **Validate** checks the selected file.

## Use the status API from a terminal

For an automated health check, run `./scripts/demo.sh` after building. It starts all four processes in a private network, prints their health and stops. To read a role’s JSON dashboard, run this command.

```sh
./scripts/demo.sh curl -fsS http://10.77.0.30:8080/api/v1/dashboard
```

The example management listeners are SGW-C `10.77.0.30:8080`, SGW-U `10.77.0.31:8081`, PGW-C `10.77.0.40:8180` and PGW-U `10.77.0.41:8181`. Each serves `/healthz`, `/api/v1/dashboard` and `/metrics` on the management network. The browser console reads these endpoints on the operator’s behalf.

## Connect it to your LTE lab

Start with one APN (the name of the packet network), `internet`, and one IPv4 pool, `10.78.0.0/24`. Use the example addresses below in an isolated lab, or substitute addresses reachable between your own machines. Each role needs a management address even if you run the four roles on separate hosts. The demo itself supplies the four gateways. A subscriber connection also needs an MME, HSS, eNodeB and test UE.

| Where to look | What to set first |
| --- | --- |
| [SGW-C file](../configs/single-host/sgw-c.yaml) | `allowed_mme` contains the MME’s S11 source, here `10.77.0.2`. Point the MME’s SGW selection to `10.77.0.30`. |
| [SGW-U file](../configs/single-host/sgw-u.yaml) | `allowed_access_peers` contains the eNodeB’s GTP-U source, here `10.77.0.3`, or a network that includes it. The eNodeB sends user traffic to `10.77.0.31`. |
| [PGW-C file](../configs/single-host/pgw-c.yaml) | Set the APN, pool, gateway and two reachable DNS servers. Point the MME’s PGW selection for `internet` to `10.77.0.40`. The sample DNS addresses are placeholders. |
| [PGW-U file](../configs/single-host/pgw-u.yaml) | Match `apn`, `ue_pool_prefix` and `ue_gateway` to PGW-C. Route return traffic for the UE pool to this host. The sample tunnel is `hyperion0`. |
| HSS and test phone | Give the test subscriber the IPv4 `internet` APN in the HSS and select that APN on the phone. |

With Open5GS 2.8.0, keep each gateway’s controller and user plane together. The Open5GS MME and HSS worked with both Hyperion gateway pairs, or with just the Hyperion SGW pair or PGW pair. Each combination completed an emulated attach, exchanged an IPv4 echo through the assigned tunnels, and detached. Splitting either pair between implementations failed during startup or bearer creation in these tests.

For a persistent installation, use private salts, durable state and a routed packet-network interface. The reference covers the YAML settings, Open5GS MME peer entries, the exact failure in each split pairing and the optional interfaces. [Gateway deployment reference](REFERENCE.md)
