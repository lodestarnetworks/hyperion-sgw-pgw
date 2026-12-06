#!/usr/bin/env python3
"""Run under unshare -Urnmpf --mount-proc with /run on a private tmpfs."""
import argparse
import collections
import json
import os
from pathlib import Path
import secrets
import select
import socket
import ssl
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
import urllib.request
APNS = ('internet', 'ims')
SITES = ('a', 'b')
SERV = '10.213.8.1'
BASE_PORT, DATA_PORT, VOICE_PORT = (41000, 41001, 41002)

def run(argv, **options):
    return sp.run(argv, check=True, **options)

def prefix(ns):
    return ['ip', 'netns', 'exec', ns]

def siteip(n, sub, host):
    return f'10.{210 + n}.{sub}.{host}'

def addrport(ip, port):
    return f'{ip}:{port}'

def network():
    single_user = Path('/proc/self/uid_map').read_text().split()[::2] == ['0', '1']
    guest = 'lodestar.routed_s5=1' in Path('/proc/cmdline').read_text().split()
    if sorted((n for _, n in socket.if_nameindex())) != ['lo'] or not (single_user or guest):
        raise RuntimeError('requires a new private network namespace')
    if sp.check_output(['findmnt', '-no', 'FSTYPE', '--target', '/run'], text=True).split()[-1] != 'tmpfs':
        raise RuntimeError('requires private tmpfs /run')
    if sp.check_output(['ip', 'route', 'show', 'default']).strip():
        raise RuntimeError('unexpected default route')
    run(['ip', 'link', 'set', 'lo', 'up'])
    run(['sysctl', '-qw', 'net.ipv4.ip_forward=1'])
    for n, ns in enumerate((*SITES, 'hub'), 1):
        run(['ip', 'netns', 'add', ns])
        run(['ip', 'link', 'add', 'r' + ns, 'type', 'veth', 'peer', 'name', 'wan'])
        run(['ip', 'link', 'set', 'wan', 'netns', ns])
        run(['ip', 'addr', 'add', f'10.232.{n}.1/30', 'dev', 'r' + ns])
        run(['ip', 'link', 'set', 'r' + ns, 'up'])
        p = prefix(ns) + ['ip']
        run(p + ['link', 'set', 'lo', 'up'])
        run(p + ['addr', 'add', f'10.232.{n}.2/30', 'dev', 'wan'])
        run(p + ['link', 'set', 'wan', 'up'])
        # Every service owns its explicit /32. Only the inter-site GTP-C and
        # GTP-U addresses have routes across the transit namespace.
        used = ((1, 1), (1, 2), (2, 1), (3, 1), (3, 2), (4, 1), (4, 2), (5, 1), (6, 1), (6, 2)) if n < 3 else ((2, 2), (2, 3), (5, 2), (5, 3), (5, 4), (7, 1), (7, 2), (7, 3), (7, 4), (6, 1), (6, 2), (6, 3), (6, 4), (8, 1), (8, 2))
        for sub, host in used:
            run(p + ['addr', 'add', siteip(n, sub, host) + '/32', 'dev', 'lo'])
        for sub in (2, 5):
            run(['ip', 'route', 'add', siteip(n, sub, 0) + '/24', 'via', f'10.232.{n}.2'])
            for remote in [3] if n < 3 else [1, 2]:
                run(p + ['route', 'add', siteip(remote, sub, 0) + '/24', 'via', f'10.232.{n}.1', 'dev', 'wan'])
        if sp.check_output(p + ['route', 'show', 'default']).strip():
            raise RuntimeError('site acquired a default route')

def mint(d):
    quiet = dict(cwd=d, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '1', '-subj', '/CN=Routed fixture CA'], **quiet)
    for name, use in [('server', 'serverAuth'), ('client', 'clientAuth')]:
        run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', name + '.key', '-out', name + '.csr', '-subj', '/CN=Routed fixture ' + name], **quiet)
        (d / (name + '.ext')).write_text('extendedKeyUsage=' + use + '\nsubjectAltName=IP:127.0.0.1\n')
        run(['openssl', 'x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', name + '.pem', '-days', '1', '-extfile', name + '.ext'], **quiet)
    (d / 'token').write_text(secrets.token_hex(32))

def configs(d, kernel):
    specs = []
    transport = dict(retransmit_timeout='500ms', max_retransmits=2)
    cp = dict(**transport, subscriber_salt='multisite-synthetic-only', procedure_timeout='4s', echo_interval='0s')
    ctrl = [addrport(siteip(3, 2, 2 + (0 if kernel else i)), 2123) for i in range(2)]
    user = [siteip(3, 5, 2), siteip(3, 5, 3)]
    for n, site in enumerate(SITES, 1):

        def ip(sub, host):
            return siteip(n, sub, host)
        specs.append((site, 'sgw-u', dict(
            **transport,
            management_listen=ip(6, 2) + ':8081',
            debug_listen='127.0.0.1:19602',
            pfcp_listen=ip(3, 2) + ':8805',
            pfcp_advertise=ip(3, 2),
            allowed_sgwc=[ip(3, 1)],
            access_gtpu_listen=ip(4, 1) + ':2152',
            allowed_access_peers=[ip(4, 2)],
            core_gtpu_listen=ip(5, 1) + ':2152',
            allowed_core_peers=user,
            enforce_core_peer_destinations=True,
        )))
        specs.append((site, 'sgw-c', dict(
            **cp,
            management_listen=ip(6, 1) + ':8080',
            sgwu_metrics_url='http://' + ip(6, 2) + ':8081',
            s11_listen=ip(1, 1) + ':2123',
            s11_advertise=ip(1, 1),
            allowed_mme=[ip(1, 2)],
            s5_listen=ip(2, 1) + ':2123',
            s5_advertise=ip(2, 1),
            pgw_control=ctrl[0],
            pgw_routes=[dict(apn=a, address=p) for a, p in zip(APNS, ctrl)],
            require_explicit_pgw_route=True,
            allowed_pgw_control_peers=sorted(set(ctrl)),
            pfcp_listen=ip(3, 1) + ':8805',
            pfcp_advertise=ip(3, 1),
            pfcp_remote=ip(3, 2) + ':8805',
            sgwu_access_ip=ip(4, 1),
            sgwu_core_ip=ip(5, 1),
            state_file=str(d / (site + '.wal')),
        )))
    pools = []
    for index, apn in enumerate(APNS):
        pools.append(dict(apn=apn, ue_pool_prefix=f'10.90.{index}.0/24', ue_gateway=f'10.90.{index}.1'))

    def profile(pool):
        return dict(
            **pool,
            dns_ipv4=[SERV, '10.213.8.2'],
            ipv4_link_mtu=1400,
            apn_ambr_uplink_bps=100000000,
            apn_ambr_downlink_bps=100000000,
        )
    for i, apn in enumerate(APNS[:1] if kernel else APNS):
        pfc = siteip(3, 7, 1 + i * 2)
        pfu = siteip(3, 7, 2 + i * 2)
        plc = dict(
            **cp,
            management_listen=addrport(siteip(3, 6, 1 + i * 2), 8180),
            s5_listen=ctrl[i],
            s5_advertise=ctrl[i].split(':')[0],
            allowed_sgw=[siteip(n, 2, 1) for n in (1, 2)],
            pfcp_listen=pfc + ':8805',
            pfcp_advertise=pfc,
            pfcp_remote=pfu + ':8805',
            pgwu_user_ip=user[i],
            state_file=str(d / f'pgwc-{i}.wal'),
            policy_listen=f'127.0.0.1:{19092 + i}',
            policy_auth_token_file=str(d / 'token'),
            policy_tls_cert_file=str(d / 'server.pem'),
            policy_tls_key_file=str(d / 'server.key'),
            policy_tls_client_ca_file=str(d / 'ca.pem'),
        )
        plu = dict(
            **transport,
            management_listen=addrport(siteip(3, 6, 2 + 2 * i), 8181),
            debug_listen=f'127.0.0.1:{19604 + i}',
            pfcp_listen=pfu + ':8805',
            pfcp_advertise=pfu,
            allowed_pgwc=[pfc],
            s5_gtpu_listen=user[i] + ':2152',
            allowed_sgwu=[siteip(n, 5, 1) for n in (1, 2)],
            tunnel_name=f'sgi{i}',
            production=True,
            kernel_gtp_mtu=1400,
            state_file=str(d / f'pgwu-{i}.wal'),
        )
        if kernel:
            plc.update(apn_profiles=[profile(p) for p in pools], pgwu_qci1_user_ip=user[1])
            plu.update(
                datapath_backend='kernel-gtp',
                ue_pools=pools,
                kernel_gtp_ownership_file=str(d / 'kernel.owner'),
                qci1_s5_gtpu_listen=user[1] + ':2152',
                qci1_tunnel_name='voicegtp',
                qci1_kernel_gtp_ownership_file=str(d / 'voice.owner'),
            )
        else:
            plc.update(profile(pools[i]))
            plu.update(**pools[i], datapath_backend='tun-multiqueue', gtpu_workers=2)
        specs += [('hub', 'pgw-u', plu), ('hub', 'pgw-c', plc)]
    return specs

class Namespace:

    def __init__(self, name):
        self.name = name

    def __enter__(self):
        self.previous = os.open('/proc/self/ns/net', os.O_RDONLY)
        with open('/run/netns/' + self.name, 'rb') as f:
            os.setns(f.fileno(), 0)

    def __exit__(self, *args):
        os.setns(self.previous, 0)
        os.close(self.previous)

def create_indications(data):
    # The captured GTPv2 Create Session has a TEID and a 12-octet header.
    offset = 12
    apn = None
    indications = []
    while offset < len(data):
        typ, length, instance = struct.unpack_from('!BHB', data, offset)
        offset += 4
        value = data[offset:offset + length]
        offset += length
        if (typ, instance) == (71, 0):
            apn = value
        if (typ, instance) == (77, 0):
            indications.append(value)
    if offset != len(data) or apn not in (b'\x08internet', b'\x03ims'):
        raise RuntimeError('could not identify the test APN in Create Session')
    return apn[1:].decode(), tuple(v.hex() for v in indications)

class Capture:

    def __init__(self):
        self.socks = {}
        self.events = []
        self.access_events = []
        self.create_indications = collections.Counter()
        self.payloads = collections.Counter()
        self.stop = threading.Event()
        self.error = None
        for site in SITES:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            s.bind(('r' + site, 0))
            self.socks[s] = (site, 'S5')
            with Namespace(site):
                s11 = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
                s11.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
                s11.bind(('lo', 0))
                self.socks[s11] = (site, 'S11')
        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self):
        try:
            while not self.stop.is_set():
                for sock in select.select(list(self.socks), [], [], 0.05)[0]:
                    frame, link = sock.recvfrom(65536)
                    site, leg = self.socks[sock]
                    if leg == 'S11' and link[2] == socket.PACKET_OUTGOING:
                        continue  # loopback has transmit and receive copies
                    if len(frame) < 42 or frame[12:14] != b'\x08\x00' or frame[23] != 17:
                        continue
                    offset = 14 + (frame[14] & 15) * 4
                    src, dst = (socket.inet_ntoa(frame[26:30]), socket.inet_ntoa(frame[30:34]))
                    sport, dport = struct.unpack_from('!HH', frame, offset)
                    data = frame[offset + 8:]
                    if len(data) < 12:
                        continue
                    n = SITES.index(site) + 1
                    if sport == dport == 2123 and data[1] in (32, 33, 34, 35, 36, 37, 95, 96, 99, 100):
                        # Ethernet can pad short UDP frames. Score only the declared UDP payload.
                        length = struct.unpack_from('!H', frame, offset + 4)[0] - 8
                        data = data[:length]
                        if data[0] & 0x10 or len(data) != 4 + int.from_bytes(data[2:4], 'big'):
                            raise RuntimeError('expected a standalone routed GTPv2 transaction')
                        if leg == 'S11':
                            if {src, dst} != {siteip(n, 1, 2), siteip(n, 1, 1)}:
                                continue
                            events = self.access_events
                        else:
                            pgw = {siteip(3, 2, 2), siteip(3, 2, 3)}
                            if not (src == siteip(n, 2, 1) and dst in pgw or (dst == siteip(n, 2, 1) and src in pgw)):
                                raise RuntimeError('unexpected routed control endpoint')
                            events = self.events
                        if data[1] == 32:
                            name, flags = create_indications(data)
                            self.create_indications[leg, site, name, flags] += 1
                        events.append((site, data[1], src, dst, int.from_bytes(data[8:11], 'big')))
                    if leg == 'S5' and sport == dport == 2152 and data[1] == 255:
                        pgw = {siteip(3, 5, 2), siteip(3, 5, 3)}
                        if src == siteip(n, 5, 1) and dst in pgw:
                            direction = 'up'
                        elif dst == siteip(n, 5, 1) and src in pgw:
                            direction = 'down'
                        else:
                            raise RuntimeError('unexpected routed user endpoint')
                        inner = data[8:]
                        if len(inner) < 28 or inner[0] >> 4 != 4:
                            continue
                        tag = inner[(inner[0] & 15) * 4 + 8:]
                        if tag.startswith(b'site'):
                            if not tag.startswith(f'site{n}-'.encode()):
                                raise RuntimeError("tag crossed the wrong site's interface")
                            self.payloads[site, direction, tag.decode()] += 1
        except Exception as e:
            self.error = e

    def close(self):
        time.sleep(0.1)
        self.stop.set()
        self.thread.join()
        drops = sum((struct.unpack('II', s.getsockopt(263, 6, 8))[1] for s in self.socks))
        for s in self.socks:
            s.close()
        if drops or self.error:
            raise RuntimeError(f'capture dropped {drops} packets or failed: {self.error}')
        return drops

    def check_exchange(self, mark, site, pgw, op):
        types = (95, 96) if op == 'PUT' else (99, 100)
        cutoff = time.monotonic() + 2
        while len(self.events) < mark + 2 and time.monotonic() < cutoff:
            time.sleep(0.01)
        seq = [e for e in self.events[mark:] if e[1] in (95, 96, 99, 100)]
        sgw = siteip(SITES.index(site) + 1, 2, 1)
        if len(seq) != 2 or seq[0][:-1] != (site, types[0], pgw, sgw) or seq[1][:-1] != (site, types[1], sgw, pgw) or (seq[0][-1] != seq[1][-1]):
            raise RuntimeError('bearer procedure failed exact owning-site/PGW/sequence check: ' + str(seq))

def policy(d, port, apn, ue, method, iface):
    ctx = ssl.create_default_context(cafile=d / 'ca.pem')
    ctx.load_cert_chain(d / 'client.pem', d / 'client.key')
    base = f'https://127.0.0.1:{port}/v1'
    hdr = {'Authorization': 'Bearer ' + (d / 'token').read_text(), 'Content-Type': 'application/json'}
    with urllib.request.urlopen(urllib.request.Request(base + '/sessions', headers=hdr), context=ctx, timeout=3) as r:
        rows = json.load(r)['sessions']
    chosen = [r for r in rows if r['ueIPv4'] == ue]
    if len(chosen) != 1:
        raise RuntimeError('APN session inventory ambiguous')
    path = base + f'/sessions/{chosen[0]['sessionId']}/policies/sitetest'
    qci = 1 if apn == 'ims' or iface == 'kernel' else 8
    p = VOICE_PORT if apn == 'ims' else DATA_PORT
    body = dict(qci=qci, arp=2, uplinkMbrBps=128000, downlinkMbrBps=128000, tft=dict(filters=[dict(
        id=1,
        direction='bidirectional',
        precedence=10,
        localIPv4=ue + '/32',
        remoteIPv4=SERV + '/32',
        protocol=17,
        remotePort=dict(**{'from': p, 'to': p}),
    )]))
    if qci == 1:
        body.update(uplinkGbrBps=64000, downlinkGbrBps=64000)
    req = urllib.request.Request(
        path,
        method=method,
        headers=hdr,
        data=json.dumps(body).encode() if method == 'PUT' else None,
    )
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=6) as r:
            if r.status != (201 if method == 'PUT' else 204):
                raise RuntimeError(f'policy response {r.status}')
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'policy HTTP {e.code}: ' + e.read(250).decode()) from e

def serve_echo():
    socks = []
    for p in (BASE_PORT, DATA_PORT, VOICE_PORT):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((SERV, p))
        socks.append(s)
    print('ECHO_READY', flush=True)
    while True:
        for s in select.select(socks, [], [])[0]:
            raw, remote = s.recvfrom(2048)
            s.sendto(raw, remote)

def wait_line(proc, tag):
    limit = time.monotonic() + 12
    # Driver stdout is unbuffered at this boundary so that test-go preambles
    # cannot hide a second READY line in the local Python buffer.
    line = bytearray()
    while time.monotonic() < limit:
        ready, _, _ = select.select([proc.stdout], [], [], max(0, limit - time.monotonic()))
        if not ready:
            break
        ch = os.read(proc.stdout.fileno(), 1)
        if not ch:
            raise RuntimeError('driver exited waiting for ' + tag + ': ' + line.decode(errors='replace'))
        if ch == b'\n':
            msg = line.decode(errors='replace')
            line.clear()
            if msg.startswith(tag):
                return msg[len(tag):].strip()
            if 'FAIL' in msg or '.go:' in msg:
                raise RuntimeError(msg)
        else:
            line.extend(ch)
    raise RuntimeError('timed out waiting for ' + tag)

def trial(bins, driver, d, kind):
    kernel = kind == 'kernel'
    if kernel:
        for dev in ('all', 'default', 'wan', 'lo'):
            run(prefix('hub') + ['sysctl', '-qw', f'net.ipv4.conf.{dev}.rp_filter=0'])
    mint(d)
    roles = configs(d, kernel)
    children = []
    logs = []
    obs = None

    def spawn(ns, argv, **kwargs):
        p = sp.Popen(prefix(ns) + list(map(str, argv)), **kwargs)
        children.append(p)
        return p

    def metrics(uri):
        with urllib.request.urlopen('http://' + uri + '/metrics', timeout=0.4) as r:
            return r.read().decode()

    def gauge(text, role):
        metric = {'sgw-c': 'sgw_next_sgwc_active_sessions', 'sgw-u': 'sgw_next_sgwu_pfcp_sessions'}.get(role, 'pfcp_sessions_active')
        lines = [line for line in text.splitlines() if line.split('{', 1)[0] == metric or line.startswith(metric + ' ')]
        if not lines:
            raise RuntimeError('missing session gauge')
        return sum((int(float(l.rsplit(None, 1)[1])) for l in lines))

    def alive():
        for name, proc, path in logs:
            if proc.poll() is not None:
                raise RuntimeError(name + ' failed: ' + path.read_text()[-700:])

    def check_counts(expect):
        cutoff = time.monotonic() + 3
        while True:
            values = []
            for ns, role, cfg in roles:
                with Namespace(ns):
                    values.append(gauge(metrics(cfg['management_listen']), role))
            if values == expect:
                return
            if time.monotonic() > cutoff:
                raise RuntimeError(f'session gauges {values}, expected {expect}')
            time.sleep(0.05)
    try:
        for ns, role, cfg in roles:
            lin = f'{ns}-{role}-{len(logs)}'
            path = d / (lin + '.yaml')
            path.write_text(json.dumps(cfg))
            run([bins / role, '--config', path, '--check-config'], stdout=sp.DEVNULL)
            log = d / (lin + '.log')
            with log.open('wb') as out:
                proc = spawn(ns, [bins / role, '--config', path], stdout=out, stderr=out)
            logs.append((lin, proc, log))
            if role.endswith('-u'):
                deadline = time.monotonic() + 15
                while True:
                    alive()
                    try:
                        with Namespace(ns):
                            metrics(cfg['management_listen'])
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise RuntimeError(lin + ' did not start its user plane')
                        time.sleep(0.1)
        cutoff = time.monotonic() + 10
        while True:
            alive()
            try:
                for ns, role, cfg in roles:
                    with Namespace(ns):
                        metrics(cfg['management_listen'])
                break
            except OSError:
                if time.monotonic() > cutoff:
                    raise
                time.sleep(0.06)
        if not kernel:
            for i in range(2):
                run(prefix('hub') + ['ip', 'link', 'set', f'sgi{i}', 'up'])
                run(prefix('hub') + ['ip', 'route', 'replace', f'10.90.{i}.0/24', 'dev', f'sgi{i}'])
        echo = spawn('hub', [sys.executable, __file__, 'echo'], stdout=sp.PIPE)
        wait_line(echo, 'ECHO_READY')
        obs = Capture()
        radios = {}
        leases = {}
        probes = []
        for n, site in enumerate(SITES, 1):
            radios[site] = spawn(
                site,
                [driver, '-test.run', '^TestRoutedSiteRadio$', '-test.v', '-test.timeout', '80s'],
                env={**os.environ, 'LSN_ROUTED_S5_RADIO': str(n), 'LSN_ROUTED_KERNEL': str(int(kernel))},
                stdin=sp.PIPE,
                stdout=sp.PIPE,
                stderr=sp.STDOUT,
            )
        for site, radio in radios.items():
            leases[site] = json.loads(wait_line(radio, 'RADIO_READY '))
        if len({ue for apns in leases.values() for ue in apns.values()}) != 4:
            raise RuntimeError('PAA ownership overlaps')
        if kernel:
            check_counts([2, 2, 2, 2, 4, 4])
        else:
            check_counts([2] * 8)

        def cmd(site, line, tag='RADIO_OK'):
            radio = radios[site]
            radio.stdin.write((line + '\n').encode())
            radio.stdin.flush()
            return wait_line(radio, tag)

        def probe(site, ebi, port, label):
            tag = f'{label}-{len(probes)}'
            cmd(site, f'PROBE {ebi} {port} {tag}')
            probes.append((site, f'site{SITES.index(site) + 1}-{tag}'))

        def policy_at(site, i, method):
            marked = len(obs.events)
            with Namespace('hub'):
                policy(d, 19092 + (0 if kernel else i), APNS[i], leases[site][APNS[i]], method, kind)
            obs.check_exchange(marked, site, siteip(3, 2, 2 + (0 if kernel else i)), method)
        for site in SITES:
            probe(site, 5, BASE_PORT, 'internet-default')
            probe(site, 6, BASE_PORT, 'ims-default')
        for site in SITES:
            for i, p in enumerate((DATA_PORT, VOICE_PORT)):
                policy_at(site, i, 'PUT')
                probe(site, 7 + i, p, 'active-' + APNS[i])
        # Retire each A bearer with B still using the exact same EBIs and eNB TEIDs.
        for i, p in enumerate((DATA_PORT, VOICE_PORT)):
            policy_at('a', i, 'DELETE')
            probe('a', 5 + i, p, 'retained-default-' + APNS[i])
            probe('b', 7 + i, p, 'untouched-dedicated-' + APNS[i])
        for i, p in enumerate((DATA_PORT, VOICE_PORT)):
            policy_at('b', i, 'DELETE')
            probe('b', 5 + i, p, 'retained-default-' + APNS[i])
        for i in range(2):
            cmd('a', f'RELEASE {5 + i}')
            probe('b', 5 + i, BASE_PORT, 'b-survives-other-site-pdn-release')
        for i in range(2):
            cmd('b', f'RELEASE {5 + i}')
        for site, p in radios.items():
            cmd(site, 'DONE', 'RADIO_DONE')
            p.wait(timeout=3)
            if p.returncode:
                raise RuntimeError('radio result failed')
        check_counts([0] * len(roles))
        drops = obs.close()
        if obs.payloads != collections.Counter(((s, side, tag) for s, tag in probes for side in ('up', 'down'))):
            raise RuntimeError('transit payload ownership failed')
        for leg, events, types in [('S5', obs.events, (32, 36, 95, 99)), ('S11', obs.access_events, (32, 34, 36, 95, 99))]:
            for site in SITES:
                seq = [(t, src, dst, s) for k, t, src, dst, s in events if k == site]
                for t in types:
                    req = [(src, dst, s) for typ, src, dst, s in seq if typ == t]
                    ans = [(dst, src, s) for typ, src, dst, s in seq if typ == t + 1]
                    if len(req) != 2 or sorted(req) != sorted(ans):
                        raise RuntimeError(f'{leg} exchange {t}/{t + 1} failed owning-site and sequence check')
        expected = collections.Counter()
        for leg in ('S11', 'S5'):
            for site in SITES:
                for apn in APNS:
                    flags = 0x08 if site == 'a' and leg == 'S11' else 0
                    if apn == 'ims':
                        flags |= 0x10
                    ie = ((bytes((0, flags)) + bytes(8)).hex(),) if flags else ()
                    expected[leg, site, apn, ie] = 1
        if obs.create_indications != expected:
            raise RuntimeError(f'Create Session capability mismatch: extra={dict(obs.create_indications - expected)} missing={dict(expected - obs.create_indications)} capture-drops={drops}')
        print(f'PASS backend={kind} sites=2 APNs=2 PDNs=4 dedicated-created=4 dedicated-deleted=4 s11-PS-offers=2 s5-PS-withheld=2 legacy-S5-unchanged=2 routed-tagged-roundtrips={len(probes)} transit-drops={drops} zero-role-gauges={len(roles)} independent-PDN-release=4', flush=True)
    finally:
        if obs and (not obs.stop.is_set()):
            obs.close()
        for p in reversed(children):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(3)
                except sp.TimeoutExpired:
                    p.kill()
                    p.wait()
        for ns in (*SITES, 'hub'):
            sp.run(['ip', 'netns', 'del', ns], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
if __name__ == '__main__':
    if sys.argv[1:] == ['echo']:
        serve_echo()
    else:
        parser = argparse.ArgumentParser()
        parser.add_argument('bin', type=Path)
        parser.add_argument('driver', type=Path)
        parser.add_argument('--backend', choices=['portable', 'kernel'], default='portable')
        args = parser.parse_args()
        for key in ('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'):
            os.environ.pop(key, None)
        os.umask(63)
        network()
        with tempfile.TemporaryDirectory(dir='/run', prefix='routed-sites-') as tmp:
            trial(args.bin.resolve(), args.driver.resolve(), Path(tmp), args.backend)
