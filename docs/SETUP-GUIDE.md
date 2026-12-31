# Set up your LTE core with Hyperion SGW/PGW

This guide takes you from an empty Linux machine to a phone that reaches the internet through your own gateway. It covers three MMEs. Pick the one you use.

- [Open5GS MME](#open5gs-mme)
- [Hyperion MME](#hyperion-mme)
- [VectorCore MME](#vectorcore-mme)

If your network is a member of the Community Networks Federation, you can use its shared MME and HSS instead of your own. [Connect to the CNF cores](#connect-to-the-cnf-cores)

```mermaid
flowchart TB
  enb[eNodeB] -- "S1-MME, SCTP 36412" --> mme[MME]
  enb -- "S1-U, UDP 2152" --> gw[Hyperion SGW/PGW]
  mme -- "S6a" --> hss[HSS]
  mme -- "S11, UDP 2123" --> gw
  gw --> net((Internet))
```

## 1. Install the gateway

Give the Linux machine a fixed address first. The MME and the eNodeB both rely on it.

**Does this machine already run Open5GS?** Hyperion SGW/PGW takes the place of its SGW-C, SGW-U, SMF and UPF. If you do not use them for 5G, stop them before you go on.

```sh
sudo systemctl disable --now open5gs-sgwcd open5gs-sgwud open5gs-smfd open5gs-upfd
```

Now install the gateway.

```sh
curl -fsSL https://raw.githubusercontent.com/lodestarnetworks/hyperion-sgw-pgw/main/deploy/install.sh | sudo bash
```

At the end it prints your connection details. `sudo hyperion-gateway info` shows them again. The examples in this guide use these values. **Use the ones that your own machine printed.**

| Value | Example |
| --- | --- |
| SGW address (S11) | `192.168.1.10` |
| PGW address | `10.77.0.40` |
| S11 address for an MME on the same machine | `10.77.0.2` |
| APN | `internet` |

[Requirements, options, upgrades and removal](INSTALL.md)

## 2. Connect your MME

**An MME on the same machine** uses `10.77.0.2` as its own S11 address. The installer has created this address and allows it. The MME cannot use the machine’s network address for S11, because the gateway has UDP port 2123 there.

**An MME on another machine** keeps its own address. Allow it on the gateway.

```sh
sudo hyperion-gateway allow-mme 192.168.1.20
```

The PGW address is internal to the gateway. The MME only passes it on to the SGW, so it does not matter that the MME cannot ping it.

If a firewall is active on the MME machine, let SCTP port 36412 in from your eNodeBs. The gateway installer opens only its own UDP ports, 2123 and 2152.

### Open5GS MME

1. [Install Open5GS](https://open5gs.org/open5gs/docs/guide/01-quickstart/) with its WebUI, if you have not yet.
2. On the gateway, print the settings with your addresses filled in.

   ```sh
   sudo hyperion-gateway info open5gs
   ```

3. In `/etc/open5gs/mme.yaml`, change these addresses and keep the rest of the file. Open5GS calls the PGW `smf`.

   ```yaml
   mme:
     s1ap:
       server:
         - address: 192.168.1.10   # the MME machine's address, for your eNodeB
     gtpc:
       server:
         - address: 10.77.0.2      # on another machine: the MME's own address
       client:
         sgwc:
           - address: 192.168.1.10
         smf:
           - address: 10.77.0.40
   ```

4. In the same file, set `mcc`, `mnc` and `tac` under `gummei` and `tai` to the values of your eNodeB.
5. In the Open5GS WebUI, give the subscriber the APN `internet` with type IPv4 and QCI 9. Leave the UE and SMF addresses empty.
6. Restart the MME. Do this again whenever you change an existing subscriber, because the MME keeps the old profile otherwise.

   ```sh
   sudo systemctl restart open5gs-mmed
   ```

### Hyperion MME

1. [Install Hyperion MME](https://github.com/lodestarnetworks/hyperion-mme#install-on-a-server). On the gateway machine, use `sudo ./install.sh --no-start`, because it can only start with the settings of step 3.
2. On the gateway, print the settings with your addresses filled in.

   ```sh
   sudo hyperion-gateway info hyperion-mme
   ```

3. In `/etc/hyperion-mme/config.json`, change these values and keep the rest. For an MME on another machine, leave out `network`.

   ```json
   {
     "network": {
       "s1_addresses": ["192.168.1.10"],
       "s11_address": "10.77.0.2"
     },
     "gateways": {
       "sgw": [{"name": "hyperion-sgw", "address": "192.168.1.10"}],
       "pgw": [{"name": "hyperion-pgw", "address": "10.77.0.40"}]
     }
   }
   ```

4. In the same file, set `mcc`, `mnc` and `tacs` under `operators` to the values of your eNodeB. Enter the address of your HSS in `peers` under `diameter`. Enter the HSS’s name and realm in **two** places, as `host` and `realm` there, and as `hss_host` and `hss_realm` under `operators`. With only the first, every phone is rejected. A new Hyperion HSS calls itself `hss.localdomain` in realm `localdomain` and listens on `127.0.0.8:3868`. [Hyperion MME settings](https://github.com/lodestarnetworks/hyperion-mme/blob/main/docs/CONFIGURATION.md)
5. Allow the MME in your HSS. This command prints the MME’s name as `origin_host`.

   ```sh
   sudo hyperion-mme check-config -config /etc/hyperion-mme/config.json
   ```

   In Hyperion HSS, add that name to `peers` under `diameter` in `/etc/hyperion-hss/hss.yaml`, then run `sudo systemctl restart hyperion-hss`. [Connect an MME to Hyperion HSS](https://github.com/lodestarnetworks/hyperion-hss/blob/main/docs/CONFIGURATION.md#4-connect-your-own-mme)
6. In the HSS, give the subscriber an IPv4 profile with the APN `internet` and QCI 9. Leave its static IP address and PGW address empty.
7. Start the MME.

   ```sh
   sudo systemctl restart hyperion-mme
   ```

### VectorCore MME

1. [Install VectorCore MME](https://github.com/vectorcore-mobile/vectorcore-mme), if you have not yet. Run `cp config/mme.yaml.example config/mme.yaml` in its directory before `sudo make install`.
2. On the gateway, print the settings with your addresses filled in.

   ```sh
   sudo hyperion-gateway info vectorcore
   ```

3. In `/opt/vectorcore/etc/mme.yaml`, change these values and keep the rest. DNS selection has to be off, or the MME looks for its gateways in DNS first.

   ```yaml
   s11:
     bind_address: "10.77.0.2"      # on another machine: the MME's own address
   gateway_selection:
     dns:
       enabled: false
     sgw:
       sgw_address: "192.168.1.10:2123"
     pgw:
       pgw_address: "10.77.0.40:2123"
   ```

   The file that comes with VectorCore has `127.0.0.1` as the S11 address. The gateway cannot answer an MME there.

4. In the same file, set `mcc`, `mnc` and `tai_list` under `nf` to the values of your eNodeB, and your HSS in `peers` under `diameter`.
5. Allow the MME in your HSS by its `origin_host`. Give the subscriber an IPv4 profile with the APN `internet` and QCI 9, and leave its fixed IP address and PGW address empty.
6. Restart the MME.

   ```sh
   sudo systemctl restart vectorcore-mme
   ```

## 3. Connect your eNodeB

| Setting in the eNodeB | Value |
| --- | --- |
| MME address | The address of your **MME**, SCTP port 36412. If the MME runs on the gateway machine, this is `192.168.1.10`. |
| PLMN and tracking area code | The same as in the MME. |
| Address for user traffic (S1-U) | You do not enter it. The MME tells the eNodeB to use the gateway. |

Every eNodeB on the gateway’s own network is accepted. Allow one elsewhere by its address or network.

```sh
sudo hyperion-gateway allow-enodeb 10.9.0.0/24
```

The MME and the eNodeB must each reach the gateway without NAT in between. Across the internet, use a VPN with private addresses, such as WireGuard, and route the address that `info` shows as “S1-U gateway” through it. If all of them connect through the VPN, or the machine has only a public address otherwise, run the installer again with `--reset --address` and this machine’s address in the VPN.

**eNodeB software on the gateway machine** uses `10.77.0.4` as its own S1-U (GTP) address and the machine’s network address for signalling. In srsRAN 4G these are `gtp_bind_addr` and `s1c_bind_addr`.

## 4. Connect a phone

Set the same APN on the phone, `internet`, and switch mobile data on. If it does not work, ask the gateway first.

```sh
sudo hyperion-gateway status
```

It shows the four parts of the gateway as `healthy`. If it refused your MME or your eNodeB, it says so and prints the command or setting that solves it. It can only tell this after a phone has tried to connect.

| What you see | What to check |
| --- | --- |
| The phone is not accepted at all | The connection between the MME and the HSS, which the MME’s log reports. Then the SIM’s keys in the HSS, and the PLMN and tracking area code in the eNodeB and the MME. |
| It is rejected with an APN or “service option” error | The APN has to be the same in the phone, the HSS and the gateway. |
| It is connected but has no internet | Run `sudo hyperion-gateway test`, which tries it with a simulated phone. |

[More help when something does not work](INSTALL.md#if-something-does-not-work)

## Connect to the CNF cores

The [Community Networks Federation](https://lodestarnetworks.co.uk/cnf/) (CNF) runs a shared Hyperion MME and Hyperion HSS. Members keep their own radio sites and gateways. A phone then signs in at the shared core, and its internet traffic leaves through your own connection.

```mermaid
flowchart TB
  subgraph core [CNF core]
    direction LR
    mme[Shared MME] -- "S6a" --> hss[Shared HSS]
  end
  subgraph site [Your site]
    direction LR
    enb[eNodeB] -- "S1-U" --> gw[Hyperion SGW/PGW]
    gw --> net((Internet))
  end
  core -- "MME to gateway<br>S11, UDP 2123" --> site
  site -- "eNodeB to MME<br>S1-MME, SCTP 36412" --> core
```

You do not need an MME or HSS of your own for this.

### 1. Agree the details with Lodestar

[Contact Lodestar about joining](https://lodestarnetworks.co.uk/cnf/). The connection details of the cores are given to members directly and are not published here. You need these.

| Agree with Lodestar | Example | You use it for |
| --- | --- | --- |
| Network code (PLMN) and tracking area codes | `001-02`, `200` | your eNodeB |
| A protected link to the core, and your address on it | `10.8.0.2` | `--s11-address` |
| The shared MME’s address on that link | `10.8.0.1` | `--mme`, and the MME address in your eNodeB |
| An internal network and a phone range that no other member uses | `10.99.0.0/24`, `10.100.0.0/16` | `--internal`, `--ue-pool` |
| An address for your eNodeB that no other member uses | `192.168.1.30` | the core’s route back to your eNodeB |
| APN and SIM profiles | `internet` | your phones |

### 2. Bring up the link

The link has to carry two kinds of traffic: S1-MME from your eNodeB to the shared MME, and S11 between that MME and your gateway. Neither has encryption of its own, so keep both inside the protected link.

If the link ends on the gateway machine, three things let the eNodeB through.

- The eNodeB, or your router, sends traffic for the shared MME’s address to the gateway machine.
- Lodestar routes your eNodeB’s address back through the link.
- The firewall on the gateway machine lets this traffic pass. The installer opens only the gateway’s own ports. If ufw is active, run `sudo ufw route allow to 10.8.0.1` with the shared MME’s address.

### 3. Install the gateway

Use your own values. The eNodeB reaches the gateway on your local network, and the shared MME reaches it through the link.

```sh
curl -fsSL https://raw.githubusercontent.com/lodestarnetworks/hyperion-sgw-pgw/main/deploy/install.sh | sudo bash -s -- \
  --s11-address 10.8.0.2 --mme 10.8.0.1 \
  --internal 10.99.0.0/24 --ue-pool 10.100.0.0/16
```

If the gateway is already installed, add `--reset`. This starts over with new settings and disconnects phones.

### 4. Send Lodestar your gateway’s addresses

They are in the output of `sudo hyperion-gateway info`, as the SGW and PGW addresses. The shared MME selects your gateway by your network code and tracking areas, with entries such as these.

```json
"gateways": {
  "sgw": [{"name": "your-network-sgw", "address": "10.8.0.2", "operators": ["001-02"], "tacs": ["200-299"]}],
  "pgw": [{"name": "your-network-pgw", "address": "10.99.0.40", "operators": ["001-02"], "tacs": ["200-299"]}]
}
```

### 5. Try a test SIM

Enter the shared MME’s address, your PLMN and your tracking area code in the eNodeB. The first goal is a phone that registers on your radio and reaches the internet through your gateway. If it does not, run `sudo hyperion-gateway status`. When the gateway has refused the shared MME, it names the address. When it reports nothing, the eNodeB probably does not reach the shared MME, so check the link and the routes of step 2.
