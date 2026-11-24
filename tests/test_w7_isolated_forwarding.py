#!/usr/bin/env python3
"""
W7 Window 1 (IPv4-only) RED->GREEN test suite for Irongate.

Tests the 5 atomic IPv4 isolation & coexistence fixes:
1. Full IPv4 forwarding and bidirectional LAN isolation matrix + send_redirects=0 + 60s dynamic leases.
2. Lateral isolation when DOCKER-USER accepts end0 -> end0 (while preserving custom-guard :9080).
3. DOCKER-USER rule lifecycle: inserted after nft+L2 active, self-healed on 60s refresh (DOCKER_USER_RULE_RESTORED),
   removed cleanly on stop() and irongate-guarded-apply.sh --rollback.
4. _restore_arp_tables() / stop() restores real MACs for ALL interposed peers without requiring Scapy.
"""

import logging
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(HERE)
SRC = os.environ.get('IRONGATE_DIR') or os.path.join(REPO_ROOT, 'src')
if SRC not in sys.path:
    sys.path.insert(0, SRC)

sys.modules.setdefault('scapy', None)
sys.modules.setdefault('scapy.all', None)

import ipaddress  # noqa: E402
import irongate  # noqa: E402


def _unpack_arp_frame(frame):
    """Unpack a 42-byte Ethernet + ARP frame into a structured dict."""
    assert len(frame) >= 42, f"Expected >=42 bytes, got {len(frame)}"
    eth_dst_b, eth_src_b, eth_type = struct.unpack('!6s6sH', frame[:14])
    assert eth_type == 0x0806, f"Expected ARP ethertype 0x0806, got {eth_type:#x}"
    htype, ptype, hlen, plen, op, hwsrc_b, psrc_b, hwdst_b, pdst_b = struct.unpack(
        '!HHBBH6s4s6s4s', frame[14:42]
    )
    assert htype == 1 and ptype == 0x0800 and hlen == 6 and plen == 4
    fmt_mac = lambda b: ':'.join(f'{x:02x}' for x in b)
    return {
        'eth_dst': fmt_mac(eth_dst_b),
        'eth_src': fmt_mac(eth_src_b),
        'op': op,
        'hwsrc': fmt_mac(hwsrc_b),
        'psrc': socket.inet_ntoa(psrc_b),
        'hwdst': fmt_mac(hwdst_b),
        'pdst': socket.inet_ntoa(pdst_b),
    }


def _parse_nft_ruleset(rules_text):
    """Parse table inet irongate sets and forward chain rules from rendered nft text."""
    sets = {}
    for m in re.finditer(
        r'set\s+([A-Za-z0-9_-]+)\s*\{[^{}]*?elements\s*=\s*\{([^}]*)\}[^{}]*?\}',
        rules_text,
        re.DOTALL,
    ):
        name, elems_raw = m.group(1), m.group(2)
        elems = set()
        for item in elems_raw.split(','):
            item = item.strip()
            if item and item != '0.0.0.0':
                elems.add(item)
        sets[name] = elems

    chain_m = re.search(r'chain\s+forward\s*\{(.*?)\n\s*\}', rules_text, re.DOTALL)
    assert chain_m, "chain forward not found in rendered nftables text"
    rule_lines = []
    for raw in chain_m.group(1).splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith('type '):
            continue
        rule_lines.append(line)
    return sets, rule_lines


def _match_ip_expr(ip_str, expr, sets):
    expr = expr.strip()
    if expr.startswith('@'):
        return ip_str in sets.get(expr[1:], set())
    if expr.startswith('{') and expr.endswith('}'):
        addr = ipaddress.IPv4Address(ip_str)
        for item in expr[1:-1].split(','):
            item = item.strip()
            if not item:
                continue
            if addr in ipaddress.IPv4Network(item, strict=False):
                return True
        return False
    addr = ipaddress.IPv4Address(ip_str)
    return addr in ipaddress.IPv4Network(expr, strict=False)


def _eval_inet_irongate_forward(rules_text, src_ip, dst_ip, ct_state='new'):
    """Semantic evaluator for rendered table inet irongate -> chain forward."""
    sets, rule_lines = _parse_nft_ruleset(rules_text)
    for rule in rule_lines:
        if rule == 'ct state established,related accept':
            if ct_state in ('established', 'related'):
                return 'accept'
            continue
        verdict = 'accept' if rule.endswith(' accept') else ('drop' if rule.endswith(' drop') else None)
        if not verdict:
            continue
        body = rule.rsplit(' ', 1)[0].strip()

        need_new = False
        if 'ct state new' in body:
            need_new = True
            body = re.sub(r'\bct\s+state\s+new\b', '', body).strip()

        if need_new and ct_state != 'new':
            continue

        m_both_sd = re.fullmatch(r'ip\s+saddr\s+(\{[^}]+\}|@\S+|\S+)\s+ip\s+daddr\s+(\{[^}]+\}|@\S+|\S+)', body)
        m_both_ds = re.fullmatch(r'ip\s+daddr\s+(\{[^}]+\}|@\S+|\S+)\s+ip\s+saddr\s+(\{[^}]+\}|@\S+|\S+)', body)
        m_s = re.fullmatch(r'ip\s+saddr\s+(\{[^}]+\}|@\S+|\S+)', body)
        m_d = re.fullmatch(r'ip\s+daddr\s+(\{[^}]+\}|@\S+|\S+)', body)

        matched = False
        if m_both_sd:
            matched = _match_ip_expr(src_ip, m_both_sd.group(1), sets) and _match_ip_expr(dst_ip, m_both_sd.group(2), sets)
        elif m_both_ds:
            matched = _match_ip_expr(dst_ip, m_both_ds.group(1), sets) and _match_ip_expr(src_ip, m_both_ds.group(2), sets)
        elif m_s:
            matched = _match_ip_expr(src_ip, m_s.group(1), sets)
        elif m_d:
            matched = _match_ip_expr(dst_ip, m_d.group(1), sets)

        if matched:
            return verdict
    return 'accept'


def _eval_ip_filter_forward(docker_user_rules, src_ip, iif='end0', oif='end0', dport=None, dnat=False):
    """Simulate Docker nf_tables table ip filter -> chain FORWARD (policy drop) + DOCKER-USER."""
    for rule in docker_user_rules:
        if rule == '-A DOCKER-USER -i end0 -o end0 -j ACCEPT':
            if iif == 'end0' and oif == 'end0':
                return 'accept'
        elif 'custom-guard' in rule or '9080' in rule:
            # e.g. -A DOCKER-USER -i end0 -m conntrack --ctstate DNAT --ctorigdstport 9080 ... -j DROP
            if iif == 'end0' and dnat and dport == 9080:
                if '! -s 192.168.1.10' in rule and src_ip != '192.168.1.10':
                    return 'drop'
                if '-s 192.168.1.10' in rule and '! -s' not in rule and src_ip == '192.168.1.10':
                    return 'accept'
    if iif == 'docker0' or oif == 'docker0':
        if not (iif == 'end0' and dnat and dport == 9080):
            return 'accept'
    return 'drop'


def _eval_combined_forward(rules_text, docker_user_rules, src_ip, dst_ip, ct_state='new',
                           iif='end0', oif='end0', dport=None, dnat=False):
    """Combined Netfilter forward hook verdict: BOTH table ip filter and table inet irongate must accept."""
    v_docker = _eval_ip_filter_forward(docker_user_rules, src_ip, iif=iif, oif=oif, dport=dport, dnat=dnat)
    if v_docker != 'accept':
        return v_docker
    return _eval_inet_irongate_forward(rules_text, src_ip, dst_ip, ct_state=ct_state)


def _sample_config():
    return {
        'network': {
            'interface': 'end0',
            'local_ip': '192.168.1.2',
            'local_mac': '02:00:00:00:00:02',
            'gateway_ip': '192.168.1.1',
            'gateway_mac': '02:00:00:00:00:01',
        },
        'mode': 'single',
        'layers': {
            'arp_defense': True,
            'ipv6_ra': True,
            'gateway_takeover': True,
            'bypass_detection': True,
            'firewall': True,
        },
        'custom_groups': [],
        'devices': [
            {'mac': '02:00:00:00:01:10', 'ip': '192.168.1.10', 'zone': 'trusted'},
            {'mac': '02:00:00:00:01:11', 'ip': '192.168.1.11', 'zone': 'trusted'},
            {'mac': '02:00:00:00:02:20', 'ip': '192.168.1.20', 'zone': 'isolated'},
            {'mac': '02:00:00:00:02:21', 'ip': '192.168.1.21', 'zone': 'isolated'},
            {'mac': '02:00:00:00:02:22', 'ip': '192.168.1.22', 'zone': 'isolated'},
            {'mac': '00:11:22:33:44:10', 'ip': '192.168.1.30', 'zone': 'servers'},
        ],
    }


SAMPLE_LEASES = """\
1795574557 02:00:00:00:04:41 192.168.1.41 media-player 01:02:00:00:00:04:41
1795574558 02:00:00:00:02:22 192.168.1.23 sensor-node 01:02:00:00:00:02:22
1795574559 02:42:ac:11:00:02 192.168.1.40 unlisted-node 01:02:42:ac:11:00:02
1795574560 02:00:00:00:00:02 192.168.1.2 irongate 01:02:00:00:00:00:02
1795574561 02:00:00:00:00:01 192.168.1.1 gateway-gw 01:02:00:00:00:00:01
1795574562 02:00:00:00:01:11 192.168.1.11 trusted-peer 01:02:00:00:00:01:11
"""


class FakeIptables:
    """Stateful fake iptables supporting -V, -S DOCKER-USER, -I DOCKER-USER 1 ..., -D DOCKER-USER ..."""

    def __init__(self, backend='nf_tables', initial_rules=None):
        self.backend = backend
        self.docker_user = list(initial_rules or [
            '-A DOCKER-USER -i end0 -s 192.168.1.10/32 -m conntrack --ctstate DNAT --ctorigdstport 9080 -j ACCEPT',
            '-A DOCKER-USER -i end0 ! -s 192.168.1.10/32 -m conntrack --ctstate DNAT --ctorigdstport 9080 -j DROP',
        ])
        self.calls = []

    def run(self, argv):
        self.calls.append(list(argv))
        if argv[1:] == ['-V']:
            return mock.Mock(returncode=0, stdout=f'iptables v1.8.10 ({self.backend})\n', stderr='')
        if argv[1:] == ['-S', 'DOCKER-USER']:
            body = '\n'.join(['-N DOCKER-USER'] + self.docker_user) + '\n'
            return mock.Mock(returncode=0, stdout=body, stderr='')
        if len(argv) >= 4 and argv[1] == '-I' and argv[2] == 'DOCKER-USER':
            idx = 0
            rest = argv[3:]
            if rest and rest[0].isdigit():
                idx = max(0, int(rest[0]) - 1)
                rest = rest[1:]
            rule = '-A DOCKER-USER ' + ' '.join(rest)
            self.docker_user.insert(idx, rule)
            return mock.Mock(returncode=0, stdout='', stderr='')
        if len(argv) >= 4 and argv[1] == '-D' and argv[2] == 'DOCKER-USER':
            rule = '-A DOCKER-USER ' + ' '.join(argv[3:])
            if rule in self.docker_user:
                self.docker_user.remove(rule)
                return mock.Mock(returncode=0, stdout='', stderr='')
            return mock.Mock(returncode=1, stdout='', stderr='iptables: Bad rule\n')
        return mock.Mock(returncode=1, stdout='', stderr='unsupported\n')


class W7IsolatedForwardingTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix='w7-test-')
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self.leases_path = os.path.join(self.tmpdir, 'dnsmasq.leases')
        with open(self.leases_path, 'w', encoding='utf-8') as f:
            f.write(SAMPLE_LEASES)
        self.grace_path = os.path.join(self.tmpdir, 'dhcp_grace.list')

    def _make_engine(self):
        eng = irongate.Irongate()
        eng.config = _sample_config()
        eng.leases_file = self.leases_path
        eng.dhcp_grace_file = self.grace_path
        net = eng.config['network']
        eng.interface = net['interface']
        eng.local_ip = net['local_ip']
        eng.local_mac = net['local_mac']
        eng.gateway_ip = net['gateway_ip']
        eng.gateway_mac = net['gateway_mac']
        eng.protected_devices = [
            (d['ip'], d['mac'], d['zone'])
            for d in eng.config['devices'] if d['zone'] != 'trusted'
        ]
        eng.trusted_devices = [
            (d['ip'], d['mac'])
            for d in eng.config['devices'] if d['zone'] == 'trusted'
        ]
        return eng

    def test_full_forwarding_and_isolation_matrix(self):
        eng = self._make_engine()
        captured_rules = {}

        def fake_system(cmd):
            if cmd.startswith('nft -f '):
                with open(cmd[len('nft -f '):], encoding='utf-8') as fh:
                    captured_rules['text'] = fh.read()
            return 0

        # 1. Verify setup_kernel() resolves interface from config and sets send_redirects=0
        sysctls_live = {
            'net.ipv4.ip_forward': '0',
            'net.ipv4.conf.all.send_redirects': '1',
            'net.ipv4.conf.end0.send_redirects': '1',
        }
        sysctl_writes = []

        def fake_subproc_run(argv, **kw):
            if argv[0] == 'sysctl' and len(argv) == 3 and argv[1] == '-n':
                key = argv[2]
                return mock.Mock(returncode=0, stdout=sysctls_live.get(key, '0') + '\n', stderr='')
            if argv[0] == 'sysctl' and len(argv) == 3 and argv[1] == '-w':
                k, v = argv[2].split('=', 1)
                sysctl_writes.append((k, v))
                sysctls_live[k] = v
                return mock.Mock(returncode=0, stdout='', stderr='')
            return mock.Mock(returncode=0, stdout='', stderr='')

        eng.interface = 'eth0'  # deliberate default mismatch before setup_kernel()
        with mock.patch.object(irongate.subprocess, 'run', fake_subproc_run):
            eng.setup_kernel()
        self.assertEqual(eng.interface, 'end0')
        self.assertEqual(sysctls_live['net.ipv4.ip_forward'], '1')
        self.assertEqual(sysctls_live['net.ipv4.conf.all.send_redirects'], '0')
        self.assertEqual(sysctls_live['net.ipv4.conf.end0.send_redirects'], '0')
        self.assertTrue(hasattr(eng, '_restore_kernel_sysctls'), "Missing _restore_kernel_sysctls()")
        with mock.patch.object(irongate.subprocess, 'run', fake_subproc_run):
            eng._restore_kernel_sysctls()
        self.assertEqual(sysctls_live['net.ipv4.conf.all.send_redirects'], '1')
        self.assertEqual(sysctls_live['net.ipv4.conf.end0.send_redirects'], '1')

        # 2. Verify _setup_firewall() rules + dynamic lease drift (.22 -> .23)
        with mock.patch.object(irongate.os, 'system', fake_system):
            eng._setup_firewall()
        rules_text = captured_rules.get('text', '')
        self.assertTrue(rules_text, "_setup_firewall() did not emit nft ruleset")

        docker_rules = ['-A DOCKER-USER -i end0 -o end0 -j ACCEPT']
        matrix = [
            # (src, dst, ct_state, expected, desc)
            ('192.168.1.20', '1.1.1.1', 'new', 'accept', 'isolated -> internet'),
            ('192.168.1.23', '1.1.1.1', 'new', 'accept', 'lease-drifted isolated -> internet'),
            ('203.0.113.5', '192.168.1.20', 'new', 'accept', 'public internet (UPnP/PF) -> isolated'),
            ('192.168.1.20', '192.168.1.21', 'new', 'drop', 'isolated -> isolated'),
            ('192.168.1.20', '192.168.1.40', 'new', 'drop', 'isolated -> unlisted'),
            ('192.168.1.20', '192.168.1.41', 'new', 'drop', 'isolated -> unlisted media device unlisted'),
            ('192.168.1.20', '192.168.1.11', 'new', 'drop', 'isolated -> trusted'),
            ('192.168.1.23', '192.168.1.11', 'new', 'drop', 'lease-drifted isolated -> trusted'),
            ('192.168.1.20', '192.168.1.30', 'new', 'drop', 'isolated -> servers'),
            ('192.168.1.40', '192.168.1.20', 'new', 'drop', 'unlisted -> isolated (new)'),
            ('192.168.1.30', '192.168.1.20', 'new', 'drop', 'servers -> isolated (new)'),
            ('169.254.10.20', '192.168.1.20', 'new', 'drop', 'link-local -> isolated (new)'),
            ('192.168.1.20', '169.254.10.20', 'new', 'drop', 'isolated -> link-local'),
            ('192.168.1.11', '192.168.1.20', 'new', 'accept', 'trusted -> isolated (new)'),
            ('192.168.1.20', '192.168.1.11', 'established', 'accept', 'isolated -> trusted (established reply)'),
        ]
        for src, dst, ct_st, expected, desc in matrix:
            got = _eval_combined_forward(rules_text, docker_rules, src, dst, ct_state=ct_st)
            self.assertEqual(got, expected, f"Matrix failure for {desc} ({src} -> {dst} {ct_st}): got {got}")

        # 3. Verify 60s dynamic lease-based L2 interposition state
        with mock.patch.object(irongate.subprocess, 'run', fake_subproc_run):
            eng._load_lan_devices()
        state = getattr(eng, '_interposition_state', None)
        self.assertIsNotNone(state, "Missing _interposition_state after _load_lan_devices()")
        self.assertNotIn('192.168.1.2', state.peer_map)
        self.assertNotIn('192.168.1.1', state.peer_map)
        self.assertIn('192.168.1.23', state.isolated_map)
        self.assertIn('192.168.1.41', state.unlisted_map)
        self.assertNotIn('192.168.1.41', state.isolated_map)

        gw_unpacked = [_unpack_arp_frame(f) for _, f in state.gw_frames]
        gw_dst_ips = {p['pdst'] for p in gw_unpacked}
        self.assertIn('192.168.1.20', gw_dst_ips)
        self.assertIn('192.168.1.23', gw_dst_ips)
        self.assertNotIn('192.168.1.41', gw_dst_ips)
        self.assertNotIn('192.168.1.11', gw_dst_ips)

        peer_unpacked = [_unpack_arp_frame(f) for _, f in state.peer_frames]
        peer_pairs = {(p['pdst'], p['psrc']) for p in peer_unpacked}
        # isolated <-> isolated
        self.assertIn(('192.168.1.20', '192.168.1.21'), peer_pairs)
        self.assertIn(('192.168.1.21', '192.168.1.20'), peer_pairs)
        # isolated <-> unlisted (incl. unlisted media device)
        self.assertIn(('192.168.1.20', '192.168.1.41'), peer_pairs)
        self.assertIn(('192.168.1.41', '192.168.1.20'), peer_pairs)
        # isolated <-> trusted (both directions)
        self.assertIn(('192.168.1.20', '192.168.1.11'), peer_pairs)
        self.assertIn(('192.168.1.11', '192.168.1.20'), peer_pairs)
        # Never spoof a device's own IP
        for p in peer_unpacked:
            self.assertNotEqual(p['pdst'], p['psrc'])

        # Verify ARP defense helper: never spoof GW to unlisted media device, DO spoof GW/peers to isolated
        sent_frames = []
        with mock.patch.object(eng, '_send_raw_frame', lambda f, count=1: sent_frames.append((_unpack_arp_frame(f), count))):
            eng._handle_arp_fields(1, '192.168.1.41', '02:00:00:00:04:41', '192.168.1.1', '00:00:00:00:00:00')
            self.assertEqual(sent_frames, [], "Must NEVER spoof gateway to unlisted unlisted media device")
            eng._handle_arp_fields(1, '192.168.1.20', '02:00:00:00:02:20', '192.168.1.11', '00:00:00:00:00:00')
            self.assertTrue(any(f['pdst'] == '192.168.1.20' and f['psrc'] == '192.168.1.11' for f, _ in sent_frames))

        # Verify 60s refresh picks up new DHCP lease IP (.23 -> .24) and syncs nft sets
        with open(self.leases_path, 'w', encoding='utf-8') as f:
            f.write(SAMPLE_LEASES.replace('192.168.1.23', '192.168.1.24'))
        nft_sync_calls = []

        def fake_sync_run(argv, **kw):
            if argv[0] == 'nft' and len(argv) >= 3 and argv[1] == '-f':
                with open(argv[2], encoding='utf-8') as fh:
                    nft_sync_calls.append(fh.read())
            return mock.Mock(returncode=0, stdout='', stderr='')

        with mock.patch.object(irongate.subprocess, 'run', fake_sync_run):
            eng._load_lan_devices()
        self.assertIn('192.168.1.24', eng._interposition_state.isolated_map)
        self.assertTrue(any('192.168.1.24' in c for c in nft_sync_calls), "60s refresh did not update nft sets")

    def test_lateral_dropped_when_docker_user_accepts(self):
        eng = self._make_engine()
        captured_rules = {}

        def fake_system(cmd):
            if cmd.startswith('nft -f '):
                with open(cmd[len('nft -f '):], encoding='utf-8') as fh:
                    captured_rules['text'] = fh.read()
            return 0

        with mock.patch.object(irongate.os, 'system', fake_system):
            eng._setup_firewall()
        rules_text = captured_rules['text']

        docker_user_rules = [
            '-A DOCKER-USER -i end0 -o end0 -j ACCEPT',
            '-A DOCKER-USER -i end0 -s 192.168.1.10/32 -m conntrack --ctstate DNAT --ctorigdstport 9080 -j ACCEPT',
            '-A DOCKER-USER -i end0 ! -s 192.168.1.10/32 -m conntrack --ctstate DNAT --ctorigdstport 9080 -j DROP',
        ]
        # Positive forwarding with DOCKER-USER accepting end0 -> end0
        self.assertEqual(_eval_combined_forward(rules_text, docker_user_rules, '192.168.1.20', '1.1.1.1', 'new'), 'accept')
        self.assertEqual(_eval_combined_forward(rules_text, docker_user_rules, '198.51.100.42', '192.168.1.20', 'new'), 'accept')
        self.assertEqual(_eval_combined_forward(rules_text, docker_user_rules, '192.168.1.11', '192.168.1.20', 'new'), 'accept')

        # All lateral paths MUST still drop in table inet irongate even though DOCKER-USER returned ACCEPT
        for s, d in [
            ('192.168.1.20', '192.168.1.21'),
            ('192.168.1.20', '192.168.1.40'),
            ('192.168.1.40', '192.168.1.20'),
            ('192.168.1.20', '192.168.1.11'),
        ]:
            self.assertEqual(_eval_combined_forward(rules_text, docker_user_rules, s, d, 'new'), 'drop', f'{s} -> {d}')

        # custom-guard :9080 on end0 -> docker0 preserved intact
        self.assertEqual(
            _eval_combined_forward(rules_text, docker_user_rules, '192.168.1.20', '172.17.0.2', 'new',
                                   iif='end0', oif='docker0', dport=9080, dnat=True),
            'drop',
        )
        self.assertEqual(
            _eval_combined_forward(rules_text, docker_user_rules, '192.168.1.10', '172.17.0.2', 'new',
                                   iif='end0', oif='docker0', dport=9080, dnat=True),
            'accept',
        )

    def test_docker_user_rule_removed_on_stop_and_rollback(self):
        fake_ipt = FakeIptables(backend='nf_tables')
        eng = irongate.Irongate()
        eng.config = _sample_config()
        eng.leases_file = self.leases_path
        eng.dhcp_grace_file = self.grace_path

        events = []

        def fake_subproc_run(argv, **kw):
            if argv[0] in ('iptables', 'iptables-nft', 'iptables-legacy'):
                if len(argv) >= 2 and argv[1] == '-I':
                    events.append('docker_user_insert')
                return fake_ipt.run(argv)
            if argv[0] == 'nft':
                return mock.Mock(returncode=0, stdout='', stderr='')
            return mock.Mock(returncode=0, stdout='', stderr='')

        def fake_system(cmd):
            if cmd.startswith('nft -f '):
                events.append('setup_firewall')
            return 0

        class FakeThread:
            def __init__(self, target=None, daemon=None):
                self.target = target
            def start(self):
                events.append(f'start_{self.target.__name__}')
            def join(self, timeout=None):
                pass

        with mock.patch.object(irongate.subprocess, 'run', fake_subproc_run), \
             mock.patch.object(irongate.os, 'system', fake_system), \
             mock.patch.object(eng, '_open_raw_socket', lambda: events.append('open_raw_socket')), \
             mock.patch.object(eng, '_close_raw_socket', lambda: None), \
             mock.patch.object(eng, '_restore_arp_tables', lambda: None), \
             mock.patch.object(irongate.threading, 'Thread', FakeThread):
            eng.running = True
            ok = eng.run_single_nic()
            self.assertTrue(ok)

        self.assertIn('setup_firewall', events)
        self.assertIn('docker_user_insert', events)
        self.assertLess(events.index('setup_firewall'), events.index('docker_user_insert'),
                        f"DOCKER-USER inserted before firewall! events={events}")
        self.assertLess(events.index('start__middleground_arp_spoof_loop'), events.index('docker_user_insert'),
                        f"DOCKER-USER inserted before L2 interposition started! events={events}")
        self.assertEqual(fake_ipt.docker_user[0], '-A DOCKER-USER -i end0 -o end0 -j ACCEPT')
        self.assertEqual(len(fake_ipt.docker_user), 3)  # our rule + 2 custom-guard rules

        # Simulate external deletion + 60s refresh self-heal
        fake_ipt.docker_user.pop(0)
        sleep_count = {'n': 0}

        def fake_sleep(s):
            sleep_count['n'] += 1
            if sleep_count['n'] >= 60:
                eng.running = False

        prev_disable = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        try:
            with mock.patch.object(irongate.subprocess, 'run', fake_subproc_run), \
                 mock.patch.object(irongate.time, 'sleep', fake_sleep):
                with self.assertLogs('irongate', level='WARNING') as cm:
                    eng.running = True
                    eng._lan_device_refresh_loop()
        finally:
            logging.disable(prev_disable)
        self.assertTrue(any('DOCKER_USER_RULE_RESTORED' in ln for ln in cm.output), cm.output)
        self.assertEqual(fake_ipt.docker_user[0], '-A DOCKER-USER -i end0 -o end0 -j ACCEPT')

        # Duplicate rule + stop() must remove ONLY our rule(s) and preserve custom-guard
        fake_ipt.docker_user.append('-A DOCKER-USER -i end0 -o end0 -j ACCEPT')
        with mock.patch.object(irongate.subprocess, 'run', fake_subproc_run), \
             mock.patch.object(irongate.os, 'system', fake_system), \
             mock.patch.object(eng, '_restore_arp_tables', lambda: None), \
             mock.patch.object(eng, '_close_raw_socket', lambda: None):
            eng.stop()
        self.assertEqual(len(fake_ipt.docker_user), 2)
        self.assertTrue(all('9080' in r for r in fake_ipt.docker_user))

        # Test irongate-guarded-apply.sh --rollback cleans lingering DOCKER-USER rule after crash
        sc = os.path.join(self.tmpdir, 'rb_sc')
        for sub in ('bin', 'etc/irongate', 'var/backups/irongate-w7rb', 'run', 'state'):
            os.makedirs(os.path.join(sc, sub), exist_ok=True)
        cfg_file = os.path.join(sc, 'etc/irongate/config.yaml')
        with open(cfg_file, 'w', encoding='utf-8') as f:
            f.write(
                'network:\n  interface: "end0"\n  local_ip: "192.168.1.2"\n'
                '  local_mac: "02:00:00:00:00:02"\n  gateway_ip: "192.168.1.1"\n'
                '  gateway_mac: "02:00:00:00:00:01"\n'
                'devices:\n  - mac: "02:00:00:00:02:20"\n    ip: "192.168.1.20"\n    zone: "isolated"\n'
            )
        bk_dir = os.path.join(sc, 'var/backups/irongate-w7rb')
        shutil.copy2(cfg_file, os.path.join(bk_dir, 'config.yaml.bak'))
        ipt_state = os.path.join(sc, 'state/docker_user.rules')
        with open(ipt_state, 'w', encoding='utf-8') as f:
            f.write(
                '-N DOCKER-USER\n'
                '-A DOCKER-USER -i end0 -o end0 -j ACCEPT\n'
                '-A DOCKER-USER -i end0 -s 192.168.1.10/32 -m conntrack --ctstate DNAT --ctorigdstport 9080 -j ACCEPT\n'
                '-A DOCKER-USER -i end0 ! -s 192.168.1.10/32 -m conntrack --ctstate DNAT --ctorigdstport 9080 -j DROP\n'
            )
        mock_ipt = os.path.join(sc, 'bin/iptables')
        with open(mock_ipt, 'w', encoding='utf-8') as f:
            f.write(f"""#!/usr/bin/env python3
import sys
p = {ipt_state!r}
lines = open(p).read().splitlines()
args = sys.argv[1:]
if args == ['-V']:
    print('iptables v1.8.10 (nf_tables)')
    sys.exit(0)
if args == ['-S', 'DOCKER-USER']:
    print('\\n'.join(lines))
    sys.exit(0)
if len(args) >= 3 and args[0] == '-D' and args[1] == 'DOCKER-USER':
    target = '-A DOCKER-USER ' + ' '.join(args[2:])
    if target in lines:
        lines.remove(target)
        open(p, 'w').write('\\n'.join(lines) + '\\n')
        sys.exit(0)
    sys.exit(1)
sys.exit(0)
""")
        os.chmod(mock_ipt, 0o755)
        for tool, body in {
            'systemctl': '#!/bin/sh\nexit 0\n',
            'nft': '#!/bin/sh\necho "table inet irongate {}"\nexit 0\n',
            'pgrep': '#!/bin/sh\nif [ ! -f "' + sc + '/state/restarted" ]; then touch "' + sc + '/state/restarted"; echo 111; else echo 222; fi\n',
            'curl': '#!/bin/sh\nprintf 404\nexit 0\n',
            'ping': '#!/bin/sh\nexit 0\n',
            'sysctl': '#!/bin/sh\necho 1\n',
            'ip': '#!/bin/sh\nexit 0\n',
        }.items():
            tp = os.path.join(sc, 'bin', tool)
            with open(tp, 'w', encoding='utf-8') as f:
                f.write(body)
            os.chmod(tp, 0o755)
        mock_py = os.path.join(sc, 'bin/python')
        with open(mock_py, 'w', encoding='utf-8') as f:
            f.write('#!/usr/bin/env python3\nimport sys, os\nos.execv("/usr/bin/python3", ["/usr/bin/python3"] + sys.argv[1:])\n')
        os.chmod(mock_py, 0o755)

        env = os.environ.copy()
        env.update({
            'CONFIG_FILE': cfg_file,
            'BACKUP_BASE': os.path.join(sc, 'var/backups'),
            'LOCK_FILE': os.path.join(sc, 'run/guard.lock'),
            'IPTABLES_BIN': mock_ipt,
            'PYTHON_BIN': mock_py,
            'SYSTEMCTL_BIN': os.path.join(sc, 'bin/systemctl'),
            'NFT_BIN': os.path.join(sc, 'bin/nft'),
            'PGREP_BIN': os.path.join(sc, 'bin/pgrep'),
            'CURL_BIN': os.path.join(sc, 'bin/curl'),
            'PING_BIN': os.path.join(sc, 'bin/ping'),
            'SYSCTL_BIN': os.path.join(sc, 'bin/sysctl'),
            'IP_BIN': os.path.join(sc, 'bin/ip'),
            'SETTLE_HOLD_SEC': '0',
            'SETTLE_DEADLINE_SEC': '3',
            'POLL_INTERVAL_SEC': '1',
            'REPROBE_RETRIES': '1',
            'REPROBE_SLEEP_SEC': '0',
        })
        script = os.path.join(REPO_ROOT, 'irongate-guarded-apply.sh')
        res = subprocess.run(['fakeroot', script, '--rollback', '--run-id', 'w7rb', '--gw-mac', '02:00:00:00:00:01'], env=env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"--rollback failed: {res.stdout}\n{res.stderr}")
        remaining = open(ipt_state, encoding='utf-8').read()
        self.assertNotIn('-i end0 -o end0 -j ACCEPT', remaining)
        self.assertIn('--ctorigdstport 9080', remaining)

    def test_restore_arp_covers_all_interposed_peers(self):
        eng = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', lambda *a, **kw: mock.Mock(returncode=0, stdout='', stderr='')):
            eng._load_lan_devices()

        emitted = []

        class FakeRawSock:
            def send(self, frame):
                emitted.append(_unpack_arp_frame(frame))
            def close(self):
                pass

        eng._raw_sock = FakeRawSock()
        with mock.patch.object(irongate.time, 'sleep', lambda s: None), \
             mock.patch.object(irongate.os, 'system', lambda cmd: 0), \
             mock.patch.object(irongate.subprocess, 'run', lambda *a, **kw: mock.Mock(returncode=0, stdout='', stderr='')):
            eng.stop()

        self.assertTrue(emitted, "No ARP restore frames emitted (Scapy-free raw restore missing)")

        # Index observed (dst_ip, dst_mac, claimed_ip) -> set of claimed_macs
        restored = {}
        for pkt in emitted:
            self.assertEqual(pkt['op'], 2)
            key = (pkt['pdst'], pkt['hwdst'], pkt['psrc'])
            restored.setdefault(key, []).append(pkt['hwsrc'])

        # 1. Isolated -> gateway real MAC (02:00:00:00:00:01, count >= 5)
        for iso_ip, iso_mac in [('192.168.1.20', '02:00:00:00:02:20'),
                                ('192.168.1.21', '02:00:00:00:02:21'),
                                ('192.168.1.23', '02:00:00:00:02:22')]:
            macs = restored.get((iso_ip, iso_mac, '192.168.1.1'), [])
            self.assertGreaterEqual(len(macs), 5, f"Missing GW restore for {iso_ip}")
            self.assertEqual(set(macs), {'02:00:00:00:00:01'})

        # 2. isolated <-> isolated real MACs
        self.assertEqual(set(restored.get(('192.168.1.20', '02:00:00:00:02:20', '192.168.1.21'), [])),
                         {'02:00:00:00:02:21'})
        self.assertEqual(set(restored.get(('192.168.1.21', '02:00:00:00:02:21', '192.168.1.20'), [])),
                         {'02:00:00:00:02:20'})

        # 3. isolated <-> trusted real MACs (both directions)
        self.assertEqual(set(restored.get(('192.168.1.20', '02:00:00:00:02:20', '192.168.1.11'), [])),
                         {'02:00:00:00:01:11'})
        self.assertEqual(set(restored.get(('192.168.1.11', '02:00:00:00:01:11', '192.168.1.20'), [])),
                         {'02:00:00:00:02:20'})

        # 4. isolated <-> unlisted (incl. unlisted media device 192.168.1.41) real MACs and 0 GW spoofs to unlisted media device
        self.assertEqual(set(restored.get(('192.168.1.20', '02:00:00:00:02:20', '192.168.1.41'), [])),
                         {'02:00:00:00:04:41'})
        self.assertEqual(set(restored.get(('192.168.1.41', '02:00:00:00:04:41', '192.168.1.20'), [])),
                         {'02:00:00:00:02:20'})
        media_gw = [p for p in emitted if p['pdst'] == '192.168.1.41' and p['psrc'] == '192.168.1.1']
        self.assertEqual(media_gw, [], f"unlisted media device should receive 0 GW ARPs from irongate: {media_gw}")

    def test_arp_defense_loop_emits_zero_frames_when_not_running(self):
        eng = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', lambda *a, **kw: mock.Mock(returncode=0, stdout='', stderr='')):
            eng._load_lan_devices()

        class FakeARPProto:
            pass

        class FakeARPLayer:
            def __init__(self, op, psrc, hwsrc, pdst, hwdst):
                self.op = op
                self.psrc = psrc
                self.hwsrc = hwsrc
                self.pdst = pdst
                self.hwdst = hwdst

        class FakePkt:
            def __init__(self, arp_layer):
                self._arp = arp_layer
            def __contains__(self, item):
                return item is FakeARPProto
            def __getitem__(self, item):
                if item is FakeARPProto:
                    return self._arp
                raise KeyError(item)

        sent_frames = []
        gw_restore_pkt = FakePkt(FakeARPLayer(
            2, '192.168.1.1', '02:00:00:00:00:01', '192.168.1.20', '02:00:00:00:02:20'
        ))
        captured_callbacks = {}

        def fake_sniff(**kwargs):
            captured_callbacks['prn'] = kwargs['prn']
            captured_callbacks['stop_filter'] = kwargs['stop_filter']
            # Simulate stop() setting eng.running = False while sniff() is still blocked
            eng.running = False
            # Scapy invokes prn before stop_filter on incoming/looped restore frames
            kwargs['prn'](gw_restore_pkt)

        with mock.patch.object(irongate, 'SCAPY_AVAILABLE', True), \
             mock.patch.object(irongate, 'ARP', FakeARPProto, create=True), \
             mock.patch.object(irongate, 'sniff', fake_sniff, create=True), \
             mock.patch.object(eng, '_send_raw_frame', lambda f, count=1: sent_frames.append((_unpack_arp_frame(f), count))):
            eng.running = True
            eng._arp_defense_loop()
            self.assertEqual(sent_frames, [], "handle_arp must emit 0 frames when self.running is False")
            self.assertTrue(captured_callbacks['stop_filter'](gw_restore_pkt))

            # Contrast: same packet while running=True DOES trigger counter-spoof
            eng.running = True
            captured_callbacks['prn'](gw_restore_pkt)
            self.assertEqual(len(sent_frames), 1)
            self.assertEqual(sent_frames[0][1], 5)
            self.assertEqual(sent_frames[0][0]['psrc'], '192.168.1.1')
            self.assertEqual(sent_frames[0][0]['hwsrc'], '02:00:00:00:00:02')

        # Also verify _send_raw_frame refuses to auto-reopen _raw_sock when running=False
        eng.running = False
        eng._raw_sock = None
        with mock.patch.object(eng, '_open_raw_socket', side_effect=AssertionError("must not auto-reopen socket when stopped")):
            eng._send_raw_frame(b'\x00' * 42, count=1)

    def test_rfc5227_self_dad_probe_and_edge_cases(self):
        eng = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', lambda *a, **kw: mock.Mock(returncode=0, stdout='', stderr='')):
            eng._load_lan_devices()

        sent_frames = []
        with mock.patch.object(eng, '_send_raw_frame', lambda f, count=1: sent_frames.append((_unpack_arp_frame(f), count))):
            # RFC 5227 self-DAD probe from isolated host for its own IP must emit 0 frames
            eng._handle_arp_fields(1, '0.0.0.0', '02:00:00:00:02:20', '192.168.1.20', '00:00:00:00:00:00')
            self.assertEqual(sent_frames, [], "RFC 5227 0.0.0.0 self-DAD probe must be ignored")

            # Contrast: 0.0.0.0 probe from a DIFFERENT host for an isolated IP must still be countered
            eng._handle_arp_fields(1, '0.0.0.0', '02:00:00:00:02:21', '192.168.1.20', '00:00:00:00:00:00')
            self.assertEqual(len(sent_frames), 1)
            self.assertEqual(sent_frames[0][0]['psrc'], '192.168.1.20')
            self.assertEqual(sent_frames[0][0]['pdst'], '0.0.0.0')
            self.assertEqual(sent_frames[0][0]['hwdst'], '02:00:00:00:02:21')

            # op=2 with zero target_mac (00:00:00:00:00:00) must be ignored
            sent_frames.clear()
            eng._handle_arp_fields(2, '192.168.1.20', '02:00:00:00:02:20', '192.168.1.21', '00:00:00:00:00:00')
            self.assertEqual(sent_frames, [], "op=2 with 00:00:00:00:00:00 target_mac must be ignored")

        # Non-UTF8 byte in dnsmasq.leases hostname must not raise UnicodeDecodeError
        with open(self.leases_path, 'wb') as f:
            f.write(b'1795574558 02:00:00:00:02:22 192.168.1.23 bad\xffhost 01:02:00:00:00:02:22\n')
        lease_by_mac, lease_by_ip = eng._read_leases()
        self.assertEqual(lease_by_mac.get('02:00:00:00:02:22'), '192.168.1.23')
        self.assertEqual(lease_by_ip.get('192.168.1.23'), '02:00:00:00:02:22')

        # _send_raw_frame retries ENOBUFS/EAGAIN up to 4 times before succeeding on 5th attempt
        class FlakyRawSock:
            def __init__(self, fail_times):
                self.fail_times = fail_times
                self.calls = 0
                self.sent = []
            def send(self, frame):
                self.calls += 1
                if self.calls <= self.fail_times:
                    raise OSError(105, 'No buffer space available')
                self.sent.append(frame)

        eng.running = True
        eng._raw_sock = FlakyRawSock(4)
        with mock.patch.object(irongate.time, 'sleep', lambda s: None):
            eng._send_raw_frame(b'\x01' * 42, count=1)
        self.assertEqual(eng._raw_sock.calls, 5)
        self.assertEqual(len(eng._raw_sock.sent), 1)

        eng._raw_sock = FlakyRawSock(5)
        with mock.patch.object(irongate.time, 'sleep', lambda s: None):
            with self.assertRaises(OSError):
                eng._send_raw_frame(b'\x01' * 42, count=1)


if __name__ == '__main__':
    unittest.main()
