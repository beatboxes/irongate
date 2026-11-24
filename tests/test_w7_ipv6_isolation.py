#!/usr/bin/env python3
"""
W7 Window 2 (IPv6 link-local fe80::/64) RED->GREEN test suite for Irongate.

Tests the 5 IPv6 lateral isolation components using sanitized synthetic fixtures:
1. 86-byte NDP NA & 62-byte ICMPv6 Echo wire format, RFC 4443/4861 checksum, hop_limit=255, O=1.
2. 4-source dynamic fe80:: peer discovery (ip -6 neigh, passive wire learning, ff02::1 probe, EUI-64)
   with excluded peer (02:00:00:00:00:41), self, gateway, and router exclusions + separate _raw_v6_sock TX.
3. Scapy-free NDP defense (_handle_ndp_frame / _ndp_defense_loop) for NS 135 & NA 136,
   RFC 4862 DAD (src=::) ignore, and self.running == False guard.
4. table inet irongate ip6 forward + input semantic evaluator, _sync_firewall_sets, and
   Irongate.__new__(Irongate) compatibility (::1 / fe80::1 never rendered, '::' empty placeholder).
5. Full peer NDP restoration in _restore_ndp_tables() / stop() without polluting _raw_sock.
"""

import ipaddress
import logging
import os
import re
import shutil
import socket
import struct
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

import irongate  # noqa: E402

EXCLUDED_MAC = '02:00:00:00:00:41'
EXCLUDED_EUI64 = 'fe80::ff:fe00:41'


def _rfc4443_icmpv6_checksum(src_ip6_bytes, dst_ip6_bytes, icmpv6_bytes):
    """Independent RFC 4443 / RFC 8200 IPv6 pseudo-header ICMPv6 checksum."""
    pseudo = src_ip6_bytes + dst_ip6_bytes + struct.pack('!I3xB', len(icmpv6_bytes), 58)
    data = pseudo + icmpv6_bytes
    if len(data) % 2:
        data += b'\x00'
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _unpack_ndp_na_frame(frame):
    """Unpack and validate an 86-byte Ethernet + IPv6 + ICMPv6 Neighbor Advertisement frame."""
    assert len(frame) == 86, f"Expected 86-byte NDP NA frame, got {len(frame)}"
    eth_dst_b, eth_src_b, eth_type = struct.unpack('!6s6sH', frame[:14])
    assert eth_type == 0x86DD, f"Expected IPv6 ethertype 0x86DD, got {eth_type:#x}"

    vtf, payload_len, next_hdr, hop_limit, src_b, dst_b = struct.unpack('!IHBB16s16s', frame[14:54])
    version = (vtf >> 28) & 0xF
    assert version == 6, f"Expected IPv6 version 6, got {version}"
    assert payload_len == 32, f"Expected payload_len=32, got {payload_len}"
    assert next_hdr == 58, f"Expected next_hdr=58 (ICMPv6), got {next_hdr}"

    icmp_bytes = frame[54:86]
    icmp_type, icmp_code, csum, flags, target_b, opt_type, opt_len, tlla_b = struct.unpack(
        '!BBHI16sBB6s', icmp_bytes
    )
    assert icmp_type == 136, f"Expected ICMPv6 NA type 136, got {icmp_type}"
    assert icmp_code == 0, f"Expected ICMPv6 code 0, got {icmp_code}"
    assert opt_type == 2 and opt_len == 1, f"Expected TLLA option (2, 1), got ({opt_type}, {opt_len})"

    # Verify checksum against independent RFC 4443 calculation
    zero_icmp = icmp_bytes[:2] + b'\x00\x00' + icmp_bytes[4:]
    expected_csum = _rfc4443_icmpv6_checksum(src_b, dst_b, zero_icmp)
    assert csum == expected_csum, f"ICMPv6 checksum mismatch: got {csum:#06x}, expected {expected_csum:#06x}"

    fmt_mac = lambda b: ':'.join(f'{x:02x}' for x in b)
    return {
        'eth_dst': fmt_mac(eth_dst_b),
        'eth_src': fmt_mac(eth_src_b),
        'hop_limit': hop_limit,
        'src_ip6': str(ipaddress.IPv6Address(src_b)),
        'dst_ip6': str(ipaddress.IPv6Address(dst_b)),
        'flags': flags,
        'router': bool(flags & 0x80000000),
        'solicited': bool(flags & 0x40000000),
        'override': bool(flags & 0x20000000),
        'target_ip6': str(ipaddress.IPv6Address(target_b)),
        'tlla_mac': fmt_mac(tlla_b),
    }


def _unpack_icmpv6_echo_frame(frame):
    """Unpack and validate a 62-byte Ethernet + IPv6 + ICMPv6 Echo Request frame."""
    assert len(frame) == 62, f"Expected 62-byte Echo frame, got {len(frame)}"
    eth_dst_b, eth_src_b, eth_type = struct.unpack('!6s6sH', frame[:14])
    assert eth_type == 0x86DD
    vtf, payload_len, next_hdr, hop_limit, src_b, dst_b = struct.unpack('!IHBB16s16s', frame[14:54])
    assert (vtf >> 28) == 6 and payload_len == 8 and next_hdr == 58
    icmp_bytes = frame[54:62]
    icmp_type, icmp_code, csum, ident, seq = struct.unpack('!BBHHH', icmp_bytes)
    zero_icmp = icmp_bytes[:2] + b'\x00\x00' + icmp_bytes[4:]
    assert csum == _rfc4443_icmpv6_checksum(src_b, dst_b, zero_icmp)
    fmt_mac = lambda b: ':'.join(f'{x:02x}' for x in b)
    return {
        'eth_dst': fmt_mac(eth_dst_b),
        'eth_src': fmt_mac(eth_src_b),
        'hop_limit': hop_limit,
        'src_ip6': str(ipaddress.IPv6Address(src_b)),
        'dst_ip6': str(ipaddress.IPv6Address(dst_b)),
        'type': icmp_type,
        'code': icmp_code,
        'ident': ident,
        'seq': seq,
    }


def _build_rx_ns_frame(eth_src, eth_dst, src_ip6, dst_ip6, target_ip6, slla_mac=None):
    """Build a raw Ethernet + IPv6 + ICMPv6 Neighbor Solicitation (type=135) frame."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    tgt_b = ipaddress.IPv6Address(target_ip6).packed
    opt = struct.pack('!BB6s', 1, 1, bytes.fromhex(slla_mac.replace(':', ''))) if slla_mac else b''
    icmp_zero = struct.pack('!BBHI16s', 135, 0, 0, 0, tgt_b) + opt
    csum = _rfc4443_icmpv6_checksum(src_b, dst_b, icmp_zero)
    icmp = struct.pack('!BBHI16s', 135, 0, csum, 0, tgt_b) + opt
    ip6 = struct.pack('!IHBB16s16s', 0x60000000, len(icmp), 58, 255, src_b, dst_b)
    eth = struct.pack('!6s6sH', bytes.fromhex(eth_dst.replace(':', '')), bytes.fromhex(eth_src.replace(':', '')), 0x86DD)
    return eth + ip6 + icmp


def _build_rx_na_frame(eth_src, eth_dst, src_ip6, dst_ip6, target_ip6, tlla_mac, solicited=True, override=True):
    """Build a raw Ethernet + IPv6 + ICMPv6 Neighbor Advertisement (type=136) frame."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    tgt_b = ipaddress.IPv6Address(target_ip6).packed
    flags = (0x40000000 if solicited else 0) | (0x20000000 if override else 0)
    icmp_zero = struct.pack('!BBHI16sBB6s', 136, 0, 0, flags, tgt_b, 2, 1, bytes.fromhex(tlla_mac.replace(':', '')))
    csum = _rfc4443_icmpv6_checksum(src_b, dst_b, icmp_zero)
    icmp = struct.pack('!BBHI16sBB6s', 136, 0, csum, flags, tgt_b, 2, 1, bytes.fromhex(tlla_mac.replace(':', '')))
    ip6 = struct.pack('!IHBB16s16s', 0x60000000, len(icmp), 58, 255, src_b, dst_b)
    eth = struct.pack('!6s6sH', bytes.fromhex(eth_dst.replace(':', '')), bytes.fromhex(eth_src.replace(':', '')), 0x86DD)
    return eth + ip6 + icmp


def _build_rx_echo_reply_frame(eth_src, eth_dst, src_ip6, dst_ip6):
    """Build a raw Ethernet + IPv6 + ICMPv6 Echo Reply (type=129) frame."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    icmp_zero = struct.pack('!BBHHH', 129, 0, 0, 1, 1)
    csum = _rfc4443_icmpv6_checksum(src_b, dst_b, icmp_zero)
    icmp = struct.pack('!BBHHH', 129, 0, csum, 1, 1)
    ip6 = struct.pack('!IHBB16s16s', 0x60000000, len(icmp), 58, 64, src_b, dst_b)
    eth = struct.pack('!6s6sH', bytes.fromhex(eth_dst.replace(':', '')), bytes.fromhex(eth_src.replace(':', '')), 0x86DD)
    return eth + ip6 + icmp


def _parse_nft_v6_ruleset(rules_text):
    """Parse table inet irongate IPv6 sets plus forward and input chains."""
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
            if item and item not in ('0.0.0.0', '::'):
                elems.add(item)
        sets[name] = elems

    chains = {}
    for cname in ('prerouting', 'forward', 'input'):
        cm = re.search(rf'chain\s+{cname}\s*\{{(.*?)\n\s*\}}', rules_text, re.DOTALL)
        if cm:
            lines = []
            for raw in cm.group(1).splitlines():
                line = raw.strip()
                if not line or line.startswith('#') or line.startswith('type '):
                    continue
                lines.append(line)
            chains[cname] = lines
    return sets, chains


def _match_ip6_expr(ip6_str, expr, sets):
    expr = expr.strip()
    if expr.startswith('@'):
        return str(ipaddress.IPv6Address(ip6_str)) in sets.get(expr[1:], set())
    addr = ipaddress.IPv6Address(ip6_str)
    if expr.startswith('{') and expr.endswith('}'):
        for item in expr[1:-1].split(','):
            item = item.strip()
            if item and addr in ipaddress.IPv6Network(item, strict=False):
                return True
        return False
    return addr in ipaddress.IPv6Network(expr, strict=False)


def _eval_inet_irongate_v6_forward(rules_text, src_ip6, dst_ip6, ct_state='new'):
    """Semantic evaluator for table inet irongate -> chain forward IPv6 rules."""
    sets, chains = _parse_nft_v6_ruleset(rules_text)
    assert 'forward' in chains, "chain forward missing"
    for rule in chains['forward']:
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

        m_both_sd = re.fullmatch(r'ip6\s+saddr\s+(\{[^}]+\}|@\S+|\S+)\s+ip6\s+daddr\s+(\{[^}]+\}|@\S+|\S+)', body)
        m_both_ds = re.fullmatch(r'ip6\s+daddr\s+(\{[^}]+\}|@\S+|\S+)\s+ip6\s+saddr\s+(\{[^}]+\}|@\S+|\S+)', body)
        m_s = re.fullmatch(r'ip6\s+saddr\s+(\{[^}]+\}|@\S+|\S+)', body)
        m_d = re.fullmatch(r'ip6\s+daddr\s+(\{[^}]+\}|@\S+|\S+)', body)

        matched = False
        if m_both_sd:
            matched = _match_ip6_expr(src_ip6, m_both_sd.group(1), sets) and _match_ip6_expr(dst_ip6, m_both_sd.group(2), sets)
        elif m_both_ds:
            matched = _match_ip6_expr(dst_ip6, m_both_ds.group(1), sets) and _match_ip6_expr(src_ip6, m_both_ds.group(2), sets)
        elif m_s:
            matched = _match_ip6_expr(src_ip6, m_s.group(1), sets)
        elif m_d:
            matched = _match_ip6_expr(dst_ip6, m_d.group(1), sets)
        if matched:
            return verdict
    return 'accept'


def _eval_inet_irongate_v6_input(rules_text, src_ip6, iif='end0', ct_state='new', icmpv6_type=None):
    """Semantic evaluator for table inet irongate -> chain input IPv6 rules."""
    sets, chains = _parse_nft_v6_ruleset(rules_text)
    assert 'input' in chains, "chain input missing"
    for rule in chains['input']:
        verdict = 'accept' if rule.endswith(' accept') else ('drop' if rule.endswith(' drop') else None)
        if not verdict:
            continue
        body = rule.rsplit(' ', 1)[0].strip()

        m_iif = re.match(r'^iifname\s+"([^"]+)"\s+(.*)$', body)
        if m_iif:
            if m_iif.group(1) != iif:
                continue
            body = m_iif.group(2).strip()

        if body == 'ct state established,related':
            if ct_state in ('established', 'related'):
                return verdict
            continue
        m_icmp = re.fullmatch(r'icmpv6\s+type\s+\{([^}]+)\}', body)
        if m_icmp:
            allowed_names = {t.strip() for t in m_icmp.group(1).split(',') if t.strip()}
            type_map = {135: 'nd-neighbor-solicit', 136: 'nd-neighbor-advert'}
            if icmpv6_type in type_map and type_map[icmpv6_type] in allowed_names:
                return verdict
            continue
        m_s = re.fullmatch(r'ip6\s+saddr\s+(\{[^}]+\}|@\S+|\S+)', body)
        if m_s and _match_ip6_expr(src_ip6, m_s.group(1), sets):
            return verdict
    return 'accept'


def _eval_inet_irongate_v6_prerouting(rules_text, src_ip6, dst_ip6, iif='end0'):
    """Semantic evaluator for table inet irongate -> chain prerouting IPv6 shield."""
    sets, chains = _parse_nft_v6_ruleset(rules_text)
    assert 'prerouting' in chains, "chain prerouting missing"
    for rule in chains['prerouting']:
        verdict = 'accept' if rule.endswith(' accept') else ('drop' if rule.endswith(' drop') else None)
        if not verdict:
            continue
        body = rule.rsplit(' ', 1)[0].strip()
        m_iif = re.match(r'^iifname\s+"([^"]+)"\s+(.*)$', body)
        if m_iif:
            if m_iif.group(1) != iif:
                continue
            body = m_iif.group(2).strip()
        m_rule = re.fullmatch(
            r'ip6\s+saddr\s+(\S+)\s+ip6\s+daddr\s+(\S+)\s+ip6\s+daddr\s+!=\s+(\S+)',
            body,
        )
        if m_rule:
            if (_match_ip6_expr(src_ip6, m_rule.group(1), sets)
                    and _match_ip6_expr(dst_ip6, m_rule.group(2), sets)
                    and not _match_ip6_expr(dst_ip6, m_rule.group(3), sets)):
                return verdict
    return 'accept'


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
            {'mac': '00:11:22:33:44:10', 'ip': '192.168.1.30', 'zone': 'servers'},
        ],
    }


SAMPLE_LEASES = f"""\
1795574557 {EXCLUDED_MAC} 192.168.1.41 unlisted-excluded-peer 01:{EXCLUDED_MAC}
1795574558 02:42:ac:11:00:02 192.168.1.40 unlisted-privacy-node 01:02:42:ac:11:00:02
1795574559 02:42:ac:11:00:03 192.168.1.42 unlisted-eui-node 01:02:42:ac:11:00:03
1795574560 02:00:00:00:00:02 192.168.1.2 local-gateway-appliance 01:02:00:00:00:00:02
1795574561 02:00:00:00:00:01 192.168.1.1 upstream-router 01:02:00:00:00:00:01
"""

SAMPLE_IP6_NEIGH = f"""\
fe80::1234:5678:9abc:def0 lladdr 02:42:ac:11:00:02 STALE
fe80::ff:fe42:ac11:3 lladdr 02:42:ac:11:00:03 REACHABLE
{EXCLUDED_EUI64} lladdr {EXCLUDED_MAC} STALE
fe80::2222:3333:4444:5555 lladdr 02:00:00:00:00:99 router STALE
fe80::dead:beef:0:1 FAILED
fe80::dead:beef:0:2 lladdr 02:42:ac:11:00:04 INCOMPLETE
"""


class W7Ipv6IsolationTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix='w7-v6-test-')
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        self.leases_path = os.path.join(self.tmpdir, 'dnsmasq.leases')
        with open(self.leases_path, 'w', encoding='utf-8') as f:
            f.write(SAMPLE_LEASES)
        self.grace_path = os.path.join(self.tmpdir, 'dhcp_grace.list')
        self.excluded_macs_path = os.path.join(self.tmpdir, 'excluded_macs')
        with open(self.excluded_macs_path, 'w', encoding='utf-8') as f:
            f.write(f"# synthetic excluded peer\n{EXCLUDED_MAC}\n")

    def _make_engine(self):
        eng = irongate.Irongate()
        eng.config = _sample_config()
        eng.leases_file = self.leases_path
        eng.dhcp_grace_file = self.grace_path
        eng.excluded_macs_file = self.excluded_macs_path
        eng._excluded_ndp_macs = eng._load_excluded_ndp_macs()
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

    def _fake_subproc_with_v6_neigh(self, neigh_stdout=SAMPLE_IP6_NEIGH):
        def fake_run(argv, **kw):
            if argv[:4] == ['ip', '-6', 'neigh', 'show']:
                return mock.Mock(returncode=0, stdout=neigh_stdout, stderr='')
            return mock.Mock(returncode=0, stdout='', stderr='')
        return fake_run

    # --- Group 1: NDP NA & Echo Wire Format, RFC 4443 Checksum, hop_limit=255 ---
    def test_ndp_na_and_echo_wire_format_checksum_and_hop_limit(self):
        self.assertTrue(hasattr(irongate, '_build_ndp_na_frame'))
        self.assertTrue(hasattr(irongate, '_build_icmpv6_echo_frame'))

        na_unsol = irongate._build_ndp_na_frame(
            '02:00:00:00:02:20', '02:00:00:00:00:02',
            'fe80::ff:fe00:221', 'fe80::ff:fe00:220',
            '02:00:00:00:00:02', solicited=False, override=True,
        )
        parsed = _unpack_ndp_na_frame(na_unsol)
        self.assertEqual(parsed['hop_limit'], 255)
        self.assertEqual(parsed['flags'], 0x20000000)
        self.assertFalse(parsed['solicited'])
        self.assertTrue(parsed['override'])
        self.assertEqual(parsed['src_ip6'], 'fe80::ff:fe00:221')
        self.assertEqual(parsed['target_ip6'], 'fe80::ff:fe00:221')
        self.assertEqual(parsed['dst_ip6'], 'fe80::ff:fe00:220')
        self.assertEqual(parsed['tlla_mac'], '02:00:00:00:00:02')

        na_sol = irongate._build_ndp_na_frame(
            '02:00:00:00:02:20', '02:00:00:00:00:02',
            'fe80::ff:fe00:221', 'fe80::ff:fe00:220',
            '02:00:00:00:00:02', solicited=True, override=True,
        )
        parsed_sol = _unpack_ndp_na_frame(na_sol)
        self.assertEqual(parsed_sol['hop_limit'], 255)
        self.assertEqual(parsed_sol['flags'], 0x60000000)
        self.assertTrue(parsed_sol['solicited'])
        self.assertTrue(parsed_sol['override'])
        self.assertFalse(parsed_sol['router'])

        na_rtr = irongate._build_ndp_na_frame(
            '02:00:00:00:02:20', '02:00:00:00:00:02',
            'fe80::ff:fe00:1', 'fe80::ff:fe00:220',
            '02:00:00:00:00:01', solicited=False, override=True, router=True,
        )
        parsed_rtr = _unpack_ndp_na_frame(na_rtr)
        self.assertEqual(parsed_rtr['flags'], 0xA0000000)
        self.assertTrue(parsed_rtr['router'])
        self.assertFalse(parsed_rtr['solicited'])
        self.assertTrue(parsed_rtr['override'])

        # Mutating a single byte must invalidate RFC 4443 checksum check
        bad = bytearray(na_unsol)
        bad[-1] ^= 0x01
        with self.assertRaises(AssertionError):
            _unpack_ndp_na_frame(bytes(bad))

        echo = irongate._build_icmpv6_echo_frame('02:00:00:00:00:02', 'fe80::ff:fe00:2')
        parsed_echo = _unpack_icmpv6_echo_frame(echo)
        self.assertEqual(parsed_echo['eth_dst'], '33:33:00:00:00:01')
        self.assertEqual(parsed_echo['dst_ip6'], 'ff02::1')
        self.assertEqual(parsed_echo['type'], 128)
        self.assertEqual(parsed_echo['hop_limit'], 255)

    # --- Group 2: Dynamic fe80:: Discovery, Excluded Peer / Self / GW / Router Exclusions, Separate _raw_v6_sock ---
    def test_ipv6_discovery_exclusions_and_separate_v6_socket(self):
        self.assertEqual(
            irongate._mac_to_eui64_link_local('02:00:00:00:01:10'),
            'fe80::ff:fe00:110',
        )
        self.assertEqual(
            irongate._mac_to_eui64_link_local('00:11:22:33:44:55'),
            'fe80::211:22ff:fe33:4455',
        )
        self.assertEqual(
            irongate._mac_to_eui64_link_local('aa:bb:cc:dd:ee:01'),
            'fe80::a8bb:ccff:fedd:ee01',
        )

        eng = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', self._fake_subproc_with_v6_neigh()), \
             mock.patch.object(eng, '_read_local_link_local_v6s', return_value={'fe80::abcd:1234:5678:90ab', 'fe80::ff:fe00:2'}):
            eng._load_lan_devices()

        state = eng._interposition_state
        self.assertIsNotNone(state)

        # Stable-privacy unlisted peer discovered via ip -6 neigh; FAILED/INCOMPLETE skipped
        self.assertEqual(state.unlisted_v6.get('fe80::1234:5678:9abc:def0'), '02:42:ac:11:00:02')
        self.assertNotIn('fe80::dead:beef:0:1', state.peer_v6)
        self.assertNotIn('fe80::dead:beef:0:2', state.peer_v6)

        # Excluded peer (02:00:00:00:00:41) must remain completely excluded from NDP maps & frames
        self.assertNotIn(EXCLUDED_MAC, state.isolated_macs)
        self.assertNotIn(EXCLUDED_EUI64, state.isolated_v6)
        self.assertNotIn(EXCLUDED_EUI64, state.unlisted_v6)
        self.assertNotIn(EXCLUDED_EUI64, state.peer_v6)

        # Non-gateway router-flagged neighbor (02:00:00:00:00:99) MUST NOT be in gateway_v6;
        # it stays in unlisted_v6/peer_v6 while gateway_v6 contains ONLY true gateway_mac.
        self.assertNotIn('fe80::2222:3333:4444:5555', state.gateway_v6)
        self.assertEqual(state.unlisted_v6.get('fe80::2222:3333:4444:5555'), '02:00:00:00:00:99')
        self.assertEqual(state.gateway_v6, {'fe80::ff:fe00:1': '02:00:00:00:00:01'})
        self.assertIn('02:00:00:00:00:99', eng._router_macs)
        self.assertIn('02:00:00:00:00:01', eng._router_macs)

        # Local link-local v6s never poisoned
        self.assertNotIn('fe80::abcd:1234:5678:90ab', state.peer_v6)
        self.assertNotIn('fe80::ff:fe00:2', state.peer_v6)

        # Isolated-only unsolicited NDP: 0 frames sent to non_iso_peer_macs (trusted/unlisted)
        ndp_unpacked = [_unpack_ndp_na_frame(f) for _, f in state.ndp_frames]
        self.assertTrue(ndp_unpacked)
        non_iso_macs = {
            '02:00:00:00:01:10', '02:00:00:00:01:11',
            '02:42:ac:11:00:02', '02:42:ac:11:00:03', '02:00:00:00:00:99',
        }
        for pkt in ndp_unpacked:
            self.assertEqual(pkt['hop_limit'], 255)
            self.assertTrue(pkt['override'])
            self.assertNotEqual(pkt['dst_ip6'], pkt['target_ip6'])
            self.assertIn(pkt['eth_dst'], state.isolated_macs)
            self.assertNotIn(pkt['eth_dst'], non_iso_macs)
            self.assertNotIn(pkt['eth_dst'], {EXCLUDED_MAC, '02:00:00:00:00:02', '02:00:00:00:00:01'})
            self.assertNotEqual(pkt['target_ip6'], EXCLUDED_EUI64)
            self.assertNotIn(pkt['target_ip6'], {'fe80::abcd:1234:5678:90ab', 'fe80::ff:fe00:2'})

        # Isolated devices receive spoofs for true gateway_v6, non-gateway router unlisted, stable-privacy unlisted, trusted, and other isolated
        iso_20_targets = {p['target_ip6'] for p in ndp_unpacked if p['eth_dst'] == '02:00:00:00:02:20'}
        self.assertIn('fe80::2222:3333:4444:5555', iso_20_targets)
        self.assertIn('fe80::ff:fe00:1', iso_20_targets)
        self.assertIn('fe80::1234:5678:9abc:def0', iso_20_targets)
        self.assertIn('fe80::ff:fe00:110', iso_20_targets)
        self.assertIn('fe80::ff:fe00:221', iso_20_targets)

        # Router-flagged trusted neighbor & observed fe80:: skipping synthetic EUI-64
        neigh_obs = SAMPLE_IP6_NEIGH + (
            "fe80::eeee:1111:2222:3333 lladdr 02:00:00:00:01:11 router STALE\n"
        )
        eng_obs = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', self._fake_subproc_with_v6_neigh(neigh_obs)), \
             mock.patch.object(eng_obs, '_read_local_link_local_v6s', return_value={'fe80::ff:fe00:2'}):
            eng_obs._load_lan_devices()
        st_obs = eng_obs._interposition_state
        self.assertNotIn('fe80::eeee:1111:2222:3333', st_obs.gateway_v6)
        self.assertEqual(st_obs.trusted_v6.get('fe80::eeee:1111:2222:3333'), '02:00:00:00:01:11')
        # Synthetic EUI-64 for 02:00:00:00:01:11 MUST be skipped because observed fe80:: exists!
        self.assertNotIn('fe80::ff:fe00:111', st_obs.trusted_v6)
        self.assertNotIn('fe80::ff:fe00:111', st_obs.peer_v6)
        self.assertIn('02:00:00:00:01:11', eng_obs._router_macs)

        # Verify _middleground_arp_spoof_loop sends 0x0806 via _raw_sock and 0x86DD via _raw_v6_sock
        arp_sent = []
        v6_sent = []

        class FakeArpSock:
            def send(self, frame):
                etype = struct.unpack('!H', frame[12:14])[0]
                assert etype == 0x0806, f"_raw_sock received non-ARP ethertype {etype:#x}"
                arp_sent.append(frame)

        class FakeV6Sock:
            def send(self, frame):
                etype = struct.unpack('!H', frame[12:14])[0]
                assert etype == 0x86DD, f"_raw_v6_sock received non-IPv6 ethertype {etype:#x}"
                v6_sent.append(_unpack_ndp_na_frame(frame))

        eng._raw_sock = FakeArpSock()
        eng._raw_v6_sock = FakeV6Sock()
        eng.running = True
        sleep_calls = {'n': 0}

        def stop_after_one_tick(_secs):
            sleep_calls['n'] += 1
            if sleep_calls['n'] >= 1:
                eng.running = False

        with mock.patch.object(irongate.time, 'sleep', stop_after_one_tick):
            eng._middleground_arp_spoof_loop()

        self.assertTrue(arp_sent)
        self.assertTrue(v6_sent)

    # --- Group 3: NDP Defense (NS 135 & NA 136), DAD :: Ignore, & running=False Guard ---
    def test_ndp_defense_ns_na_dad_ignore_and_running_guard(self):
        eng = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', self._fake_subproc_with_v6_neigh()), \
             mock.patch.object(eng, '_read_local_link_local_v6s', return_value={'fe80::ff:fe00:2'}):
            eng._load_lan_devices()

        sent_v6 = []
        eng.running = True
        with mock.patch.object(eng, '_read_local_link_local_v6s', side_effect=AssertionError("must use cached local_v6s, not re-open /proc/net/if_inet6 per packet")), \
             mock.patch.object(eng, '_send_raw_v6_frame', lambda f, count=1: sent_v6.append((_unpack_ndp_na_frame(f), count))):
            # 1. RFC 4862 DAD NS (src=::) from isolated host for its own IP -> MUST emit 0 frames
            dad_ns = _build_rx_ns_frame(
                '02:00:00:00:02:20', '33:33:ff:00:02:20',
                '::', 'ff02::1:ff00:220', 'fe80::ff:fe00:220',
            )
            eng._handle_ndp_frame(dad_ns)
            self.assertEqual(sent_v6, [], "RFC 4862 DAD NS (src=::) must emit 0 frames")

            # 2. Isolated -> stable-privacy unlisted NS -> forward S=1,O=1 + reverse S=0,O=1, count=5
            ns_iso_to_unlisted = _build_rx_ns_frame(
                '02:00:00:00:02:20', '33:33:ff:bc:de:f0',
                'fe80::ff:fe00:220', 'ff02::1:ffbc:def0', 'fe80::1234:5678:9abc:def0',
                slla_mac='02:00:00:00:02:20',
            )
            eng._handle_ndp_frame(ns_iso_to_unlisted)
            self.assertEqual(len(sent_v6), 2)
            pkt, cnt = sent_v6[0]
            self.assertEqual(cnt, 5)
            self.assertTrue(pkt['solicited'] and pkt['override'])
            self.assertEqual(pkt['hop_limit'], 255)
            self.assertEqual(pkt['eth_dst'], '02:00:00:00:02:20')
            self.assertEqual(pkt['tlla_mac'], '02:00:00:00:00:02')
            self.assertEqual(pkt['target_ip6'], 'fe80::1234:5678:9abc:def0')
            self.assertEqual(pkt['dst_ip6'], 'fe80::ff:fe00:220')
            rev_pkt, rev_cnt = sent_v6[1]
            self.assertEqual(rev_cnt, 5)
            self.assertFalse(rev_pkt['solicited'])
            self.assertTrue(rev_pkt['override'])
            self.assertEqual(rev_pkt['hop_limit'], 255)
            self.assertEqual(rev_pkt['eth_dst'], '02:42:ac:11:00:02')
            self.assertEqual(rev_pkt['tlla_mac'], '02:00:00:00:00:02')
            self.assertEqual(rev_pkt['target_ip6'], 'fe80::ff:fe00:220')
            self.assertEqual(rev_pkt['dst_ip6'], 'fe80::1234:5678:9abc:def0')

            # 3. Isolated -> non-gateway router-flagged neighbor NS -> forward S=1,O=1 + reverse S=0,O=1 (never ignored!)
            sent_v6.clear()
            ns_iso_to_router = _build_rx_ns_frame(
                '02:00:00:00:02:20', '33:33:ff:44:55:55',
                'fe80::ff:fe00:220', 'ff02::1:ff44:5555', 'fe80::2222:3333:4444:5555',
                slla_mac='02:00:00:00:02:20',
            )
            eng._handle_ndp_frame(ns_iso_to_router)
            self.assertEqual(len(sent_v6), 2)
            self.assertTrue(sent_v6[0][0]['solicited'] and sent_v6[0][0]['override'])
            self.assertEqual(sent_v6[0][0]['eth_dst'], '02:00:00:00:02:20')
            self.assertFalse(sent_v6[1][0]['solicited'])
            self.assertEqual(sent_v6[1][0]['eth_dst'], '02:00:00:00:00:99')

            # 3b. Non-gateway router-flagged neighbor -> isolated NS -> forward S=1,O=1 + reverse S=0,O=1
            sent_v6.clear()
            ns_router_to_iso = _build_rx_ns_frame(
                '02:00:00:00:00:99', '33:33:ff:00:02:20',
                'fe80::2222:3333:4444:5555', 'ff02::1:ff00:220', 'fe80::ff:fe00:220',
                slla_mac='02:00:00:00:00:99',
            )
            eng._handle_ndp_frame(ns_router_to_iso)
            self.assertEqual(len(sent_v6), 2)
            self.assertEqual(sent_v6[0][0]['eth_dst'], '02:00:00:00:00:99')
            self.assertEqual(sent_v6[1][0]['eth_dst'], '02:00:00:00:02:20')

            # 3c. Isolated -> true gateway_mac NS -> forward S=1,O=1 ONLY (0 reverse spoof to gateway)
            sent_v6.clear()
            ns_iso_to_gw = _build_rx_ns_frame(
                '02:00:00:00:02:20', '33:33:ff:00:00:01',
                'fe80::ff:fe00:220', 'ff02::1:ff00:1', 'fe80::ff:fe00:1',
                slla_mac='02:00:00:00:02:20',
            )
            eng._handle_ndp_frame(ns_iso_to_gw)
            self.assertEqual(len(sent_v6), 1)
            self.assertEqual(sent_v6[0][0]['eth_dst'], '02:00:00:00:02:20')

            # 4. Unlisted -> non-gateway router fe80:: NS -> 0 frames (neither is isolated)
            sent_v6.clear()
            ns_unlisted_to_router = _build_rx_ns_frame(
                '02:42:ac:11:00:02', '33:33:ff:44:55:55',
                'fe80::1234:5678:9abc:def0', 'ff02::1:ff44:5555', 'fe80::2222:3333:4444:5555',
                slla_mac='02:42:ac:11:00:02',
            )
            eng._handle_ndp_frame(ns_unlisted_to_router)
            self.assertEqual(sent_v6, [], "Must emit 0 frames for non-isolated <-> non-isolated")

            # 4b. Wildcard req_is_iso NS for previously unseen RFC 7217 unlisted address (multicast + unicast)
            sent_v6.clear()
            ns_iso_to_unseen_mcast = _build_rx_ns_frame(
                '02:00:00:00:02:20', '33:33:ff:77:88:99',
                'fe80::ff:fe00:220', 'ff02::1:ff77:8899', 'fe80::5555:6666:7777:8899',
                slla_mac='02:00:00:00:02:20',
            )
            eng._handle_ndp_frame(ns_iso_to_unseen_mcast)
            self.assertEqual(len(sent_v6), 2)
            self.assertTrue(sent_v6[0][0]['solicited'] and sent_v6[0][0]['override'])
            self.assertEqual(sent_v6[0][1], 5)
            self.assertEqual(sent_v6[0][0]['eth_dst'], '02:00:00:00:02:20')
            self.assertEqual(sent_v6[0][0]['target_ip6'], 'fe80::5555:6666:7777:8899')
            self.assertFalse(sent_v6[1][0]['solicited'])
            self.assertTrue(sent_v6[1][0]['override'])
            self.assertEqual(sent_v6[1][1], 5)
            self.assertEqual(sent_v6[1][0]['eth_dst'], '33:33:ff:77:88:99')
            self.assertEqual(sent_v6[1][0]['dst_ip6'], 'ff02::1:ff77:8899')
            self.assertEqual(sent_v6[1][0]['target_ip6'], 'fe80::ff:fe00:220')

            sent_v6.clear()
            ns_iso_to_unseen_ucast = _build_rx_ns_frame(
                '02:00:00:00:02:20', '02:42:ac:99:00:01',
                'fe80::ff:fe00:220', 'fe80::5555:6666:7777:8899', 'fe80::5555:6666:7777:8899',
                slla_mac='02:00:00:00:02:20',
            )
            eng._handle_ndp_frame(ns_iso_to_unseen_ucast)
            self.assertEqual(len(sent_v6), 2)
            self.assertEqual(sent_v6[1][0]['eth_dst'], '02:42:ac:99:00:01')
            self.assertEqual(sent_v6[1][0]['dst_ip6'], 'fe80::5555:6666:7777:8899')
            self.assertEqual(sent_v6[1][0]['target_ip6'], 'fe80::ff:fe00:220')

            # 4c. Wildcard req_is_iso NS targeting excluded_v6s or local_v6s -> 0 frames
            sent_v6.clear()
            ns_iso_to_excluded = _build_rx_ns_frame(
                '02:00:00:00:02:20', '33:33:ff:00:00:41',
                'fe80::ff:fe00:220', 'ff02::1:ff00:41', EXCLUDED_EUI64,
                slla_mac='02:00:00:00:02:20',
            )
            eng._handle_ndp_frame(ns_iso_to_excluded)
            self.assertEqual(sent_v6, [], "Must emit 0 frames for excluded_v6s target")

            sent_v6.clear()
            ns_iso_to_local = _build_rx_ns_frame(
                '02:00:00:00:02:20', '33:33:ff:00:00:02',
                'fe80::ff:fe00:220', 'ff02::1:ff00:2', 'fe80::ff:fe00:2',
                slla_mac='02:00:00:00:02:20',
            )
            eng._handle_ndp_frame(ns_iso_to_local)
            self.assertEqual(sent_v6, [], "Must emit 0 frames for local_v6s target")

            # 5. Peer -> isolated NS -> forward S=1,O=1 + reverse S=0,O=1, count=5
            sent_v6.clear()
            ns_peer_to_iso = _build_rx_ns_frame(
                '02:42:ac:11:00:02', '33:33:ff:00:02:20',
                'fe80::1234:5678:9abc:def0', 'ff02::1:ff00:220', 'fe80::ff:fe00:220',
                slla_mac='02:42:ac:11:00:02',
            )
            eng._handle_ndp_frame(ns_peer_to_iso)
            self.assertEqual(len(sent_v6), 2)
            self.assertEqual(sent_v6[0][1], 5)
            self.assertTrue(sent_v6[0][0]['solicited'] and sent_v6[0][0]['override'])
            self.assertEqual(sent_v6[0][0]['eth_dst'], '02:42:ac:11:00:02')
            self.assertEqual(sent_v6[1][1], 5)
            self.assertFalse(sent_v6[1][0]['solicited'])
            self.assertTrue(sent_v6[1][0]['override'])
            self.assertEqual(sent_v6[1][0]['eth_dst'], '02:00:00:00:02:20')
            self.assertEqual(sent_v6[1][0]['tlla_mac'], '02:00:00:00:00:02')
            self.assertEqual(sent_v6[1][0]['target_ip6'], 'fe80::1234:5678:9abc:def0')
            self.assertEqual(sent_v6[1][0]['dst_ip6'], 'fe80::ff:fe00:220')

            # 6. Excluded peer NS -> 0 frames
            sent_v6.clear()
            ns_excluded = _build_rx_ns_frame(
                EXCLUDED_MAC, '33:33:ff:00:02:20',
                EXCLUDED_EUI64, 'ff02::1:ff00:220', 'fe80::ff:fe00:220',
                slla_mac=EXCLUDED_MAC,
            )
            eng._handle_ndp_frame(ns_excluded)
            self.assertEqual(sent_v6, [], "Excluded peer must receive 0 NDP frames")

            # 7. Real-MAC NA (type=136) for isolated -> counters with S=0, O=1, count=3
            sent_v6.clear()
            na_real = _build_rx_na_frame(
                '02:00:00:00:02:20', '02:42:ac:11:00:02',
                'fe80::ff:fe00:220', 'fe80::1234:5678:9abc:def0',
                'fe80::ff:fe00:220', '02:00:00:00:02:20',
            )
            eng._handle_ndp_frame(na_real)
            self.assertEqual(len(sent_v6), 1)
            self.assertEqual(sent_v6[0][1], 3)
            self.assertFalse(sent_v6[0][0]['solicited'])
            self.assertTrue(sent_v6[0][0]['override'])
            self.assertEqual(sent_v6[0][0]['tlla_mac'], '02:00:00:00:00:02')

            # 7b. Wildcard NA (type=136) from previously unseen peer -> isolated counters immediately (S=0, O=1, count=3)
            sent_v6.clear()
            na_unseen_to_iso = _build_rx_na_frame(
                '02:42:ac:99:00:02', '02:00:00:00:02:20',
                'fe80::6666:7777:8888:9999', 'fe80::ff:fe00:220',
                'fe80::6666:7777:8888:9999', '02:42:ac:99:00:02',
            )
            eng._handle_ndp_frame(na_unseen_to_iso)
            self.assertEqual(len(sent_v6), 1)
            self.assertEqual(sent_v6[0][1], 3)
            self.assertFalse(sent_v6[0][0]['solicited'])
            self.assertTrue(sent_v6[0][0]['override'])
            self.assertEqual(sent_v6[0][0]['eth_dst'], '02:00:00:00:02:20')
            self.assertEqual(sent_v6[0][0]['target_ip6'], 'fe80::6666:7777:8888:9999')
            self.assertEqual(sent_v6[0][0]['tlla_mac'], '02:00:00:00:00:02')

            # 7c. Excluded NA -> 0 frames
            sent_v6.clear()
            na_excluded = _build_rx_na_frame(
                EXCLUDED_MAC, '02:00:00:00:02:20',
                EXCLUDED_EUI64, 'fe80::ff:fe00:220',
                EXCLUDED_EUI64, EXCLUDED_MAC,
            )
            eng._handle_ndp_frame(na_excluded)
            self.assertEqual(sent_v6, [], "Excluded NA must emit 0 frames")

            # 8. Our own NA (tlla == local_mac) -> 0 frames (no self-loop)
            sent_v6.clear()
            na_self = _build_rx_na_frame(
                '02:00:00:00:00:02', '02:42:ac:11:00:02',
                'fe80::ff:fe00:220', 'fe80::1234:5678:9abc:def0',
                'fe80::ff:fe00:220', '02:00:00:00:00:02',
            )
            eng._handle_ndp_frame(na_self)
            self.assertEqual(sent_v6, [])

            # 9. Passive wire learning from Echo Reply (type=129)
            echo_rep = _build_rx_echo_reply_frame(
                '02:42:ac:11:00:02', '02:00:00:00:00:02',
                'fe80::aaaa:bbbb:cccc:dddd', 'fe80::ff:fe00:2',
            )
            eng._handle_ndp_frame(echo_rep)
            self.assertIn('fe80::aaaa:bbbb:cccc:dddd', eng._learned_v6_by_mac.get('02:42:ac:11:00:02', set()))
            self.assertTrue(eng._v6_dirty)

            # 10. running=False guard: emits 0 frames
            sent_v6.clear()
            eng.running = False
            eng._handle_ndp_frame(ns_iso_to_unlisted)
            self.assertEqual(sent_v6, [], "_handle_ndp_frame must emit 0 frames when running=False")

        # _send_raw_v6_frame must NOT auto-reopen socket when running=False
        eng.running = False
        eng._raw_v6_sock = None
        with mock.patch.object(eng, '_open_raw_v6_socket', side_effect=AssertionError("must not auto-reopen v6 socket when stopped")):
            eng._send_raw_v6_frame(b'\x00' * 86, count=1)

    # --- Group 4: table inet irongate IPv6 Rules, _sync_firewall_sets, & __new__ Compatibility ---
    def test_firewall_v6_matrix_sync_and_new_compatibility(self):
        captured = {}

        def fake_system(cmd):
            if cmd.startswith('nft -f '):
                with open(cmd[len('nft -f '):], encoding='utf-8') as fh:
                    captured['rules'] = fh.read()
            return 0

        # 1. Irongate.__new__(Irongate) compatibility (matches test_validation.py)
        bare = irongate.Irongate.__new__(irongate.Irongate)
        bare.config = {
            'devices': [
                {'mac': '02:00:00:00:02:20', 'ip': '::1', 'zone': 'isolated'},
                {'mac': '02:00:00:00:02:21', 'ip': 'fe80::1', 'zone': 'isolated'},
                {'mac': '02:00:00:00:02:22', 'ip': '192.168.1.22', 'zone': 'isolated'},
            ],
            'custom_groups': [],
        }
        with mock.patch.object(irongate.os, 'system', fake_system):
            ok = bare._setup_firewall()
        self.assertTrue(ok)
        bare_rules = captured['rules']
        self.assertNotIn('::1', bare_rules)
        self.assertNotIn('fe80::1', bare_rules)
        self.assertIn('set isolated_v6', bare_rules)
        self.assertIn('set trusted_v6', bare_rules)
        self.assertIn('set servers_v6', bare_rules)
        self.assertIn('set local_v6', bare_rules)
        self.assertIn('chain prerouting', bare_rules)
        self.assertIn('elements = { :: }', bare_rules)

        # 2. Full IPv6 prerouting + forward + input matrix
        eng = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', self._fake_subproc_with_v6_neigh()), \
             mock.patch.object(eng, '_read_local_link_local_v6s', return_value={'fe80::ff:fe00:2'}), \
             mock.patch.object(irongate.os, 'system', fake_system):
            self.assertTrue(eng._setup_firewall())
        rules_text = captured['rules']

        prerouting_matrix = [
            ('fe80::ff:fe00:220', 'fe80::1234:5678:9abc:def0', 'end0', 'drop', 'isolated -> non-local fe80:: dropped in prerouting'),
            ('fe80::ff:fe00:220', 'fe80::ff:fe00:221', 'end0', 'drop', 'isolated -> isolated fe80:: dropped in prerouting'),
            ('fe80::ff:fe00:220', 'fe80::ff:fe00:2', 'end0', 'accept', 'isolated -> local_v6 allowed through prerouting'),
            ('fe80::ff:fe00:110', 'fe80::ff:fe00:220', 'end0', 'accept', 'trusted_v6 -> isolated_v6 NOT dropped in prerouting'),
            ('fe80::ff:fe00:220', '2001:db8::1', 'end0', 'accept', 'isolated -> public IPv6 NOT dropped in prerouting'),
            ('fe80::ff:fe00:220', 'ff02::1:ff00:220', 'end0', 'accept', 'isolated -> solicited-node multicast NOT dropped in prerouting'),
            ('fe80::ff:fe00:220', 'fe80::1234:5678:9abc:def0', 'tailscale0', 'accept', 'non-end0 iface preserved'),
        ]
        for src6, dst6, iif, exp, desc in prerouting_matrix:
            got = _eval_inet_irongate_v6_prerouting(rules_text, src6, dst6, iif=iif)
            self.assertEqual(got, exp, f"v6 prerouting failure for {desc}: got {got}")

        fwd_matrix = [
            ('fe80::ff:fe00:220', 'fe80::ff:fe00:221', 'new', 'drop', 'isolated -> isolated'),
            ('fe80::ff:fe00:220', 'fe80::1234:5678:9abc:def0', 'new', 'drop', 'isolated -> unlisted'),
            ('fe80::ff:fe00:220', 'fe80::ff:fe00:110', 'new', 'drop', 'isolated -> trusted'),
            ('fe80::ff:fe00:220', 'fc00::1', 'new', 'drop', 'isolated -> ULA'),
            ('fe80::1234:5678:9abc:def0', 'fe80::ff:fe00:220', 'new', 'drop', 'unlisted -> isolated (new)'),
            ('fe80::211:22ff:fe33:4410', 'fe80::ff:fe00:220', 'new', 'drop', 'servers -> isolated (new)'),
            ('fc00::1', 'fe80::ff:fe00:220', 'new', 'drop', 'ULA -> isolated (new)'),
            ('fe80::ff:fe00:110', 'fe80::ff:fe00:220', 'new', 'accept', 'trusted -> isolated (new)'),
            ('fe80::ff:fe00:220', 'fe80::ff:fe00:110', 'established', 'accept', 'isolated -> trusted (established)'),
            ('fe80::ff:fe00:220', '2001:db8::1', 'new', 'accept', 'isolated -> public IPv6'),
            ('2001:db8::1', 'fe80::ff:fe00:220', 'new', 'accept', 'public IPv6 -> isolated'),
        ]
        for src6, dst6, st, exp, desc in fwd_matrix:
            got = _eval_inet_irongate_v6_forward(rules_text, src6, dst6, ct_state=st)
            self.assertEqual(got, exp, f"v6 forward failure for {desc}: got {got}")

        input_matrix = [
            ('fe80::ff:fe00:220', 'end0', 'new', None, 'drop', 'isolated -> irongate new on end0'),
            ('fe80::ff:fe00:220', 'end0', 'established', None, 'accept', 'isolated established on end0'),
            ('fe80::ff:fe00:220', 'end0', 'new', 135, 'accept', 'isolated NDP NS on end0'),
            ('fe80::ff:fe00:220', 'end0', 'new', 136, 'accept', 'isolated NDP NA on end0'),
            ('fe80::ff:fe00:110', 'end0', 'new', None, 'accept', 'trusted -> irongate on end0'),
            ('fe80::ff:fe00:220', 'tailscale0', 'new', None, 'accept', 'tailscale0 preserved'),
            ('fe80::ff:fe00:220', 'docker0', 'new', None, 'accept', 'docker0 preserved'),
        ]
        for src6, iif, st, t_icmp, exp, desc in input_matrix:
            got = _eval_inet_irongate_v6_input(rules_text, src6, iif=iif, ct_state=st, icmpv6_type=t_icmp)
            self.assertEqual(got, exp, f"v6 input failure for {desc}: got {got}")

        # 3. _sync_firewall_sets updates isolated_v6 when new fe80:: learned
        eng._learned_v6_by_mac['02:00:00:00:02:20'] = {'fe80::9999:8888:7777:6666'}
        sync_nft = []

        def fake_sync_run(argv, **kw):
            if argv[:2] == ['nft', '-f']:
                with open(argv[2], encoding='utf-8') as fh:
                    sync_nft.append(fh.read())
            if argv[:4] == ['ip', '-6', 'neigh', 'show']:
                return mock.Mock(returncode=0, stdout=SAMPLE_IP6_NEIGH, stderr='')
            return mock.Mock(returncode=0, stdout='', stderr='')

        with mock.patch.object(irongate.subprocess, 'run', fake_sync_run):
            eng._load_lan_devices()
        self.assertTrue(any('isolated_v6' in s and 'fe80::9999:8888:7777:6666' in s for s in sync_nft))

        # 4. e2e-checks.sh:56 invariant: must NOT emit Layer: IPv6 RA Guard - ACTIVE or Bypass Detection - ACTIVE
        src_text = open(os.path.join(SRC, 'irongate.py'), encoding='utf-8').read()
        self.assertIsNone(re.search(r'Layer: (IPv6 RA Guard|Bypass Detection) - ACTIVE', src_text))
        self.assertIn('Layer: IPv6 NDP Isolation - ACTIVE', src_text)

    # --- Group 5: Full Peer NDP Restoration (_restore_ndp_tables / stop()) ---
    def test_restore_ndp_tables_on_stop_without_touching_arp_socket(self):
        eng = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', self._fake_subproc_with_v6_neigh()), \
             mock.patch.object(eng, '_read_local_link_local_v6s', return_value={'fe80::ff:fe00:2'}):
            eng._load_lan_devices()

        arp_frames = []
        ndp_frames = []

        class FakeArpRawSock:
            def send(self, frame):
                etype = struct.unpack('!H', frame[12:14])[0]
                assert etype == 0x0806, f"ARP socket received non-ARP frame {etype:#x}"
                arp_frames.append(frame)
            def close(self):
                pass

        class FakeNdpRawSock:
            def send(self, frame):
                ndp_frames.append(_unpack_ndp_na_frame(frame))
            def close(self):
                pass

        eng._raw_sock = FakeArpRawSock()
        eng._raw_v6_sock = FakeNdpRawSock()
        with mock.patch.object(irongate.time, 'sleep', lambda _s: None), \
             mock.patch.object(irongate.os, 'system', lambda _cmd: 0), \
             mock.patch.object(irongate.subprocess, 'run', lambda *a, **kw: mock.Mock(returncode=0, stdout='', stderr='')):
            eng.stop()

        self.assertTrue(arp_frames)
        self.assertTrue(ndp_frames, "No NDP restore frames emitted by _restore_ndp_tables() / stop()")

        # CRITICAL: ZERO restore frames (ARP or NDP) may use a foreign eth_src != local_mac!
        for af in arp_frames:
            eth_src_b = af[6:12]
            eth_src_s = ':'.join(f'{b:02x}' for b in eth_src_b)
            self.assertEqual(eth_src_s, '02:00:00:00:00:02', f"ARP restore used foreign eth_src {eth_src_s}")

        restored = {}
        restored_flags = {}
        for pkt in ndp_frames:
            self.assertEqual(pkt['eth_src'], '02:00:00:00:00:02', f"NDP restore used foreign eth_src {pkt['eth_src']}")
            self.assertEqual(pkt['hop_limit'], 255)
            self.assertTrue(pkt['override'])
            self.assertFalse(pkt['solicited'])
            self.assertNotIn(pkt['eth_dst'], {EXCLUDED_MAC, '02:00:00:00:00:01'})
            self.assertNotEqual(pkt['target_ip6'], EXCLUDED_EUI64)
            key = (pkt['eth_dst'], pkt['dst_ip6'], pkt['target_ip6'])
            restored.setdefault(key, []).append(pkt['tlla_mac'])
            restored_flags.setdefault(key, set()).add(pkt['flags'])

        # 1. Isolated -> gateway & non-gateway router-flagged real MACs restored with R=1 (0xA0000000)
        self.assertEqual(
            set(restored.get(('02:00:00:00:02:20', 'fe80::ff:fe00:220', 'fe80::ff:fe00:1'), [])),
            {'02:00:00:00:00:01'},
        )
        self.assertEqual(
            restored_flags.get(('02:00:00:00:02:20', 'fe80::ff:fe00:220', 'fe80::ff:fe00:1')),
            {0xA0000000},
        )
        self.assertEqual(
            set(restored.get(('02:00:00:00:02:20', 'fe80::ff:fe00:220', 'fe80::2222:3333:4444:5555'), [])),
            {'02:00:00:00:00:99'},
        )
        self.assertEqual(
            restored_flags.get(('02:00:00:00:02:20', 'fe80::ff:fe00:220', 'fe80::2222:3333:4444:5555')),
            {0xA0000000},
        )
        # Non-gateway router peer (02:00:00:00:00:99) also gets isolated_v6 restored with R=0 (0x20000000)
        self.assertEqual(
            set(restored.get(('02:00:00:00:00:99', 'fe80::2222:3333:4444:5555', 'fe80::ff:fe00:220'), [])),
            {'02:00:00:00:02:20'},
        )
        self.assertEqual(
            restored_flags.get(('02:00:00:00:00:99', 'fe80::2222:3333:4444:5555', 'fe80::ff:fe00:220')),
            {0x20000000},
        )
        # 2. Isolated <-> isolated real MACs restored with R=0
        self.assertEqual(
            set(restored.get(('02:00:00:00:02:20', 'fe80::ff:fe00:220', 'fe80::ff:fe00:221'), [])),
            {'02:00:00:00:02:21'},
        )
        self.assertEqual(
            restored_flags.get(('02:00:00:00:02:20', 'fe80::ff:fe00:220', 'fe80::ff:fe00:221')),
            {0x20000000},
        )
        # 3. Isolated <-> stable-privacy unlisted real MACs restored (both directions)
        self.assertEqual(
            set(restored.get(('02:00:00:00:02:20', 'fe80::ff:fe00:220', 'fe80::1234:5678:9abc:def0'), [])),
            {'02:42:ac:11:00:02'},
        )
        self.assertEqual(
            set(restored.get(('02:42:ac:11:00:02', 'fe80::1234:5678:9abc:def0', 'fe80::ff:fe00:220'), [])),
            {'02:00:00:00:02:20'},
        )
        # 4. Isolated <-> trusted real MACs restored (both directions)
        self.assertEqual(
            set(restored.get(('02:00:00:00:01:10', 'fe80::ff:fe00:110', 'fe80::ff:fe00:220'), [])),
            {'02:00:00:00:02:20'},
        )

    def test_arp_who_has_unicast_broadcast_bidirectional_and_cadence_pacing(self):
        eng = self._make_engine()
        self.assertEqual(eng.peer_spoof_interval, 1.8)
        self.assertEqual(eng.ndp_spoof_interval, 12.0)
        prev_disable = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        try:
            with mock.patch.object(irongate.subprocess, 'run', self._fake_subproc_with_v6_neigh()), \
                 mock.patch.object(eng, '_read_local_link_local_v6s', return_value={'fe80::ff:fe00:2'}), \
                 self.assertLogs('irongate', level='INFO') as budget_logs:
                eng._load_lan_devices()
        finally:
            logging.disable(prev_disable)
        budget_joined = '\n'.join(budget_logs.output)
        self.assertIn('ARP_FRAME_BUDGET:', budget_joined)
        self.assertIn('peer_cadence=1.8s', budget_joined)
        self.assertIn('NDP_FRAME_BUDGET:', budget_joined)
        self.assertIn('ndp_cadence=12.0s', budget_joined)
        self.assertIn('non_iso_ndp_frames=0', budget_joined)

        def _build_arp_req(eth_dst, eth_src, psrc, hwsrc, pdst, hwdst):
            mb = lambda s: bytes.fromhex(s.replace(':', ''))
            return (
                struct.pack('!6s6sH', mb(eth_dst), mb(eth_src), 0x0806)
                + struct.pack(
                    '!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, 1,
                    mb(hwsrc), socket.inet_aton(psrc),
                    mb(hwdst), socket.inet_aton(pdst),
                )
            )

        def _unpack_arp(frame):
            _, _, etype = struct.unpack('!6s6sH', frame[:14])
            self.assertEqual(etype, 0x0806)
            _, _, _, _, op, hwsrc_b, psrc_b, hwdst_b, pdst_b = struct.unpack('!HHBBH6s4s6s4s', frame[14:42])
            fm = lambda b: ':'.join(f'{x:02x}' for x in b)
            return {'op': op, 'hwsrc': fm(hwsrc_b), 'psrc': socket.inet_ntoa(psrc_b),
                    'hwdst': fm(hwdst_b), 'pdst': socket.inet_ntoa(pdst_b)}

        sent_arp = []

        class FakeRawArpSock:
            def send(self, frame):
                sent_arp.append(_unpack_arp(frame))

        eng._raw_sock = FakeRawArpSock()
        eng.running = True

        # 1. Broadcast who-has from isolated -> trusted: immediate bidirectional reply via _raw_sock
        bcast_req = _build_arp_req(
            'ff:ff:ff:ff:ff:ff', '02:00:00:00:02:20',
            '192.168.1.20', '02:00:00:00:02:20',
            '192.168.1.10', '00:00:00:00:00:00',
        )
        eng._handle_raw_arp_frame(bcast_req)
        pairs = {(p['pdst'], p['psrc'], p['hwsrc']) for p in sent_arp}
        self.assertIn(('192.168.1.20', '192.168.1.10', '02:00:00:00:00:02'), pairs)
        self.assertIn(('192.168.1.10', '192.168.1.20', '02:00:00:00:00:02'), pairs)
        self.assertEqual(len(sent_arp), 10)  # 5 + 5

        # 2. Unicast DELAY->PROBE who-has directed at local_mac -> immediate bidirectional reply
        sent_arp.clear()
        ucast_probe = _build_arp_req(
            '02:00:00:00:00:02', '02:00:00:00:02:20',
            '192.168.1.20', '02:00:00:00:02:20',
            '192.168.1.40', '02:00:00:00:00:02',
        )
        eng._handle_raw_arp_frame(ucast_probe)
        pairs_u = {(p['pdst'], p['psrc'], p['hwsrc']) for p in sent_arp}
        self.assertIn(('192.168.1.20', '192.168.1.40', '02:00:00:00:00:02'), pairs_u)
        self.assertIn(('192.168.1.40', '192.168.1.20', '02:00:00:00:00:02'), pairs_u)
        self.assertEqual(len(sent_arp), 10)

        # 3. Multi-tick pacing in _middleground_arp_spoof_loop(): 6 ticks (1.8s) per peer ARP cycle,
        #    40 ticks (12.0s) per NDP cycle, gw_frames on every tick, 1 _grace_lock per tick.
        loop_arp = []
        loop_v6 = []

        class LoopArpSock:
            def send(self, frame):
                loop_arp.append(frame)

        class LoopV6Sock:
            def send(self, frame):
                loop_v6.append(frame)

        eng._raw_sock = LoopArpSock()
        eng._raw_v6_sock = LoopV6Sock()
        eng.running = True
        state = eng._interposition_state
        tick_sleep = {'n': 0}

        def stop_after_40_ticks(_secs):
            tick_sleep['n'] += 1
            if tick_sleep['n'] >= 40:
                eng.running = False

        with mock.patch.object(irongate.time, 'sleep', stop_after_40_ticks), \
             mock.patch.object(eng, '_get_active_grace_macs', wraps=eng._get_active_grace_macs) as grace_spy:
            eng._middleground_arp_spoof_loop()

        self.assertEqual(tick_sleep['n'], 40)
        self.assertEqual(grace_spy.call_count, 40)
        # Across 40 ticks (0..39): gw_frames sent 40x; peer_frames (period=6) sent across ticks 0..39
        expected_peer_sends = sum(
            len(state.peer_frames[t % 6::6]) for t in range(40)
        )
        self.assertEqual(len(loop_arp), 40 * len(state.gw_frames) + expected_peer_sends)
        # Over 40 ticks (period=40), every ndp_frame is sent exactly once
        self.assertEqual(len(loop_v6), len(state.ndp_frames))
        self.assertEqual(
            loop_v6,
            [f for t in range(40) for _, f in state.ndp_frames[t::40]],
        )

    def test_load_excluded_ndp_macs_sources_and_new_compatibility(self):
        # 1. Empty default when nothing configured & drop-in file absent
        eng = irongate.Irongate()
        eng.config = {}
        eng.excluded_macs_file = os.path.join(self.tmpdir, 'missing_excluded_macs')
        clean_env = {
            k: v for k, v in os.environ.items()
            if k not in ('IRONGATE_EXCLUDED_NDP_MACS', 'IRONGATE_EXCLUDED_MACS_FILE')
        }
        with mock.patch.dict(os.environ, clean_env, clear=True):
            self.assertEqual(eng._load_excluded_ndp_macs(), frozenset())

        # 2. Irongate.__new__(Irongate) safety
        bare = irongate.Irongate.__new__(irongate.Irongate)
        bare.config = {'excluded_macs': ['02:00:00:00:00:51']}
        with mock.patch.dict(
            os.environ,
            {**clean_env, 'IRONGATE_EXCLUDED_MACS_FILE': eng.excluded_macs_file},
            clear=True,
        ):
            self.assertEqual(bare._load_excluded_ndp_macs(), frozenset({'02:00:00:00:00:51'}))

        # 3. Combines config keys (top-level + network), env var, and drop-in file (comments/whitespace/case)
        dropin = os.path.join(self.tmpdir, 'dropin_excluded_macs')
        with open(dropin, 'w', encoding='utf-8') as fh:
            fh.write(
                "# header comment\n"
                "  02:00:00:00:00:61   # inline comment\n"
                "not-a-mac, 02:00:00:00:00:62\n"
                "\n"
                "02:00:00:00:00:63\n"
            )
        eng.excluded_macs_file = dropin
        eng.config = {
            'excluded_macs': ['02:00:00:00:00:51'],
            'excluded_ndp_macs': '02:00:00:00:00:52',
            'network': {
                'excluded_macs': ['02:00:00:00:00:53'],
                'excluded_ndp_macs': ['02:00:00:00:00:54'],
            },
        }
        with mock.patch.dict(
            os.environ,
            {**clean_env, 'IRONGATE_EXCLUDED_NDP_MACS': '02:00:00:00:00:71, 02:00:00:00:00:72 invalid'},
            clear=True,
        ):
            loaded = eng._load_excluded_ndp_macs()
        self.assertEqual(
            loaded,
            frozenset({
                '02:00:00:00:00:51',
                '02:00:00:00:00:52',
                '02:00:00:00:00:53',
                '02:00:00:00:00:54',
                '02:00:00:00:00:61',
                '02:00:00:00:00:62',
                '02:00:00:00:00:63',
                '02:00:00:00:00:71',
                '02:00:00:00:00:72',
            }),
        )

        # 4. load_config() updates _excluded_ndp_macs and logs only count (never MAC literals)
        cfg_yml = os.path.join(self.tmpdir, 'config.yaml')
        with open(cfg_yml, 'w', encoding='utf-8') as fh:
            fh.write("excluded_macs:\n  - 02:00:00:00:00:51\ndevices: []\n")
        eng.config_path = cfg_yml
        prev_disable = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        try:
            with mock.patch.dict(os.environ, clean_env, clear=True), \
                 self.assertLogs('irongate', level='INFO') as cm:
                self.assertTrue(eng.load_config())
        finally:
            logging.disable(prev_disable)
        self.assertEqual(
            eng._excluded_ndp_macs,
            frozenset({
                '02:00:00:00:00:51',
                '02:00:00:00:00:61',
                '02:00:00:00:00:62',
                '02:00:00:00:00:63',
            }),
        )
        log_joined = '\n'.join(cm.output)
        self.assertIn('Excluded NDP MACs: 4', log_joined)
        self.assertNotIn('02:00:00:00:00:51', log_joined)
        self.assertNotIn('02:00:00:00:00:61', log_joined)

    def test_ff02_1_probe_prefers_kernel_link_local_and_falls_back_to_eui64(self):
        eng = self._make_engine()
        sent_echoes = []

        # 1. Kernel fe80::ffff:1:2:3 sorts AFTER unassigned EUI-64 fe80::ff:fe00:2,
        # yet probe MUST prefer kernel-assigned address.
        with mock.patch.object(eng, '_read_kernel_link_local_v6s', return_value={'fe80::ffff:1:2:3'}), \
             mock.patch.object(eng, '_send_raw_v6_frame', lambda f, count=1: sent_echoes.append((_unpack_icmpv6_echo_frame(f), count))):
            self.assertTrue(eng._send_ff02_1_probe())
        self.assertEqual(len(sent_echoes), 1)
        self.assertEqual(sent_echoes[0][0]['src_ip6'], 'fe80::ffff:1:2:3')

        # 2. Fallback to EUI-64 when kernel list is empty
        sent_echoes.clear()
        with mock.patch.object(eng, '_read_kernel_link_local_v6s', return_value=set()), \
             mock.patch.object(eng, '_send_raw_v6_frame', lambda f, count=1: sent_echoes.append((_unpack_icmpv6_echo_frame(f), count))):
            self.assertTrue(eng._send_ff02_1_probe())
        self.assertEqual(len(sent_echoes), 1)
        self.assertEqual(sent_echoes[0][0]['src_ip6'], 'fe80::ff:fe00:2')

    def test_lan_device_refresh_loop_has_no_periodic_ff02_1_probe(self):
        eng = self._make_engine()
        eng.running = True
        sleeps = {'n': 0}

        def fake_sleep(_s):
            sleeps['n'] += 1
            if sleeps['n'] >= 360:
                eng.running = False

        with mock.patch.object(irongate.time, 'sleep', fake_sleep), \
             mock.patch.object(eng, '_load_lan_devices', lambda: None), \
             mock.patch.object(eng, '_send_ff02_1_probe', side_effect=AssertionError("periodic ff02::1 probe must not run in refresh loop")):
            eng._lan_device_refresh_loop()
        self.assertGreaterEqual(sleeps['n'], 360)

    def test_hot_loop_hygiene_grace_batch_and_stall_logging(self):
        eng = self._make_engine()
        with mock.patch.object(irongate.subprocess, 'run', self._fake_subproc_with_v6_neigh()), \
             mock.patch.object(eng, '_read_local_link_local_v6s', return_value={'fe80::ff:fe00:2'}):
            eng._load_lan_devices()

        # 1. _get_active_grace_macs returns active MACs with single lock acquisition and drops expired ones
        now = irongate.time.time()
        eng.dhcp_grace_cache = {
            '02:00:00:00:02:20': now + 60,
            '02:00:00:00:02:21': now - 10,
        }
        eng._dhcp_grace_last_load = now
        active = eng._get_active_grace_macs()
        self.assertEqual(active, frozenset({'02:00:00:00:02:20'}))

        # 2. _send_raw_frames_batch / _send_raw_v6_frames_batch acquire lock once per batch
        class CountingLock:
            def __init__(self):
                self.enters = 0
            def __enter__(self):
                self.enters += 1
                return self
            def __exit__(self, *args):
                return False

        class DummySock:
            def __init__(self):
                self.frames = []
            def send(self, f):
                self.frames.append(f)

        arp_lock = CountingLock()
        v6_lock = CountingLock()
        eng._sock_lock = arp_lock
        eng._sock_v6_lock = v6_lock
        eng._raw_sock = DummySock()
        eng._raw_v6_sock = DummySock()
        eng.running = True
        eng._send_raw_frames_batch([b'\x01' * 42, b'\x02' * 42, b'\x03' * 42], pace_every=0)
        eng._send_raw_v6_frames_batch([b'\x04' * 86, b'\x05' * 86], pace_every=0)
        self.assertEqual(arp_lock.enters, 1)
        self.assertEqual(v6_lock.enters, 1)
        self.assertEqual(len(eng._raw_sock.frames), 3)
        self.assertEqual(len(eng._raw_v6_sock.frames), 2)

        # 3. SPOOF_LOOP_STALL logged when elapsed > 0.5s
        ticks = {'n': 0}
        mono_vals = iter([100.0, 100.65])

        def fake_sleep(_s):
            ticks['n'] += 1
            eng.running = False

        prev_disable = logging.root.manager.disable
        logging.disable(logging.NOTSET)
        try:
            with mock.patch.object(irongate.time, 'monotonic', side_effect=lambda: next(mono_vals)), \
                 mock.patch.object(irongate.time, 'sleep', fake_sleep), \
                 self.assertLogs('irongate', level='WARNING') as stall_logs:
                eng._middleground_arp_spoof_loop()
        finally:
            logging.disable(prev_disable)
        self.assertTrue(any('SPOOF_LOOP_STALL:' in ln for ln in stall_logs.output), stall_logs.output)


if __name__ == '__main__':
    unittest.main()
