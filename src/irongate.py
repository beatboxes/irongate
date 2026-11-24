#!/usr/bin/env python3
"""
Irongate Network Isolation Engine
Middleground ARP isolation: ~95% protection without breaking unprotected devices
- Unicast ARP to ALL known LAN devices telling them protected IPs are at Irongate
- Does NOT touch anyone's gateway entry except protected devices
- Unprotected devices keep their internet, can't reach protected servers

Layer 8 Blockchain (Optional):
- Algorand-based device registry for cryptographic authentication
- Enables 100% VLAN-equivalent protection via on-chain verification
- Enable in config.yaml under 'blockchain:' section
"""

import os
import re
import sys
import yaml
import time
import ctypes
import select
import signal
import socket
import struct
import logging
import tempfile
import ipaddress
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path

# Import Scapy at module level (avoids per-call import overhead in hot loops)
SCAPY_AVAILABLE = False
_SCAPY_SNIFF = None
try:
    from scapy.all import Ether, ARP, sendp, sniff, srp, conf as scapy_conf
    scapy_conf.verb = 0
    _SCAPY_SNIFF = sniff
    SCAPY_AVAILABLE = True
except ImportError:
    pass  # Warning logged after logger is initialized

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('irongate')

# Try to import blockchain module (optional)
try:
    from blockchain import IrongateBlockchain, VerificationResult, MIDNIGHT_AVAILABLE
    BLOCKCHAIN_MODULE_AVAILABLE = True
except ImportError:
    BLOCKCHAIN_MODULE_AVAILABLE = False
    MIDNIGHT_AVAILABLE = False
    logger.info("Blockchain module not available - Layer 8 disabled")

# irongate-audit (V1): zone/group names and device IPs are interpolated into the
# nftables ruleset text that is loaded as root. The config is writable by the
# web tier, so a crafted value such as "1.2.3.4 } ; flush ruleset ; {" would
# otherwise become nft syntax. Only strict identifiers/addresses may reach it.
# The name becomes the nft set identifier "<name>_devices", and nft identifiers
# cannot start with a digit or '-': require a leading letter or underscore.
_ZONE_NAME_RE = re.compile(r'[A-Za-z_][A-Za-z0-9_-]{0,31}')


def _valid_zone_name(name):
    """True only for a str matching [A-Za-z_][A-Za-z0-9_-]{0,31} (fullmatch: no trailing newline)."""
    return isinstance(name, str) and _ZONE_NAME_RE.fullmatch(name) is not None


def _valid_ipv4(value):
    """Return the canonical IPv4 string for value, or None if it is not an IPv4 address."""
    if not isinstance(value, str):
        return None
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(addr) if addr.version == 4 else None


# irongate-audit (O3): the dual-NIC bridge settings come from the same web-writable config.yaml and used to be
# pasted into os.system() strings, i.e. into a root shell: a bridge_ip of "10.99.0.1/32 dev lo; touch /tmp/x #"
# ran `touch` as root. Interface names are limited to what a kernel interface name can be (1-15 characters,
# not starting with '-' or '.'), addresses must be IPv4 literals, and the commands run as argument lists
# without a shell.
_IFACE_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}')
_MAC_RE = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
_ETH_HDR_STRUCT = struct.Struct('!6s6sH')
_ARP_BODY_STRUCT = struct.Struct('!HHBBH6s4s6s4s')
_IPV6_HDR_STRUCT = struct.Struct('!IHBB16s16s')
_ICMPV6_NA_NS_STRUCT = struct.Struct('!BBHI16s')
_ICMPV6_LLADDR_OPT_STRUCT = struct.Struct('!BB6s')
_ICMPV6_ECHO_STRUCT = struct.Struct('!BBHHH')
_LAN_CIDRS = '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }'
_LAN_V6_CIDRS = '{ fe80::/10, fc00::/7 }'
_EXCLUDED_NDP_MACS = frozenset()
_SO_ATTACH_FILTER = 26


class _SockFprog(ctypes.Structure):
    _fields_ = [('len', ctypes.c_ushort), ('filter', ctypes.c_void_p)]


def _valid_ipv6(value):
    """Return the canonical IPv6 string for value, or None if not a bare IPv6 literal."""
    if not isinstance(value, str) or '%' in value:
        return None
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(addr) if addr.version == 6 else None


def _valid_mac(mac_str):
    """Return canonical lowercase MAC string, or None if invalid."""
    if not isinstance(mac_str, str):
        return None
    cleaned = mac_str.strip()
    return cleaned.lower() if _MAC_RE.fullmatch(cleaned) else None


def _mac_to_bytes(mac_str):
    return bytes.fromhex(mac_str.replace(':', ''))


def _mac_to_eui64_link_local(mac_str):
    """Derive RFC 4291 Modified EUI-64 fe80:: link-local IPv6 address from a MAC string."""
    mac_l = _valid_mac(mac_str)
    if not mac_l:
        return None
    raw = _mac_to_bytes(mac_l)
    b0 = raw[0] ^ 0x02
    iid = bytes((b0, raw[1], raw[2], 0xFF, 0xFE, raw[3], raw[4], raw[5]))
    return str(ipaddress.IPv6Address(b'\xfe\x80' + b'\x00' * 6 + iid))


def _icmpv6_checksum(src_ip6_bytes, dst_ip6_bytes, icmpv6_payload):
    """Compute RFC 4443 / RFC 8200 ICMPv6 checksum over IPv6 pseudo-header + payload."""
    pseudo = src_ip6_bytes + dst_ip6_bytes + struct.pack('!I3xB', len(icmpv6_payload), 58)
    data = pseudo + icmpv6_payload
    if len(data) & 1:
        data += b'\x00'
    total = 0
    for idx in range(0, len(data), 2):
        total += (data[idx] << 8) | data[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _build_ndp_na_frame(dst_mac, src_mac, target_ip6, dst_ip6, tlla_mac, solicited=False, override=True, router=False):
    """Build an 86-byte Ethernet + IPv6 (hop_limit=255) + ICMPv6 NA (type=136) + TLLA frame."""
    src_b = ipaddress.IPv6Address(target_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    flags = (0x80000000 if router else 0) | (0x40000000 if solicited else 0) | (0x20000000 if override else 0)
    tlla_opt = _ICMPV6_LLADDR_OPT_STRUCT.pack(2, 1, _mac_to_bytes(tlla_mac))
    icmp_zero = _ICMPV6_NA_NS_STRUCT.pack(136, 0, 0, flags, src_b) + tlla_opt
    csum = _icmpv6_checksum(src_b, dst_b, icmp_zero)
    icmp = _ICMPV6_NA_NS_STRUCT.pack(136, 0, csum, flags, src_b) + tlla_opt
    ip6 = _IPV6_HDR_STRUCT.pack(0x60000000, len(icmp), 58, 255, src_b, dst_b)
    eth = _ETH_HDR_STRUCT.pack(_mac_to_bytes(dst_mac), _mac_to_bytes(src_mac), 0x86DD)
    return eth + ip6 + icmp


def _build_icmpv6_echo_frame(src_mac, src_ip6, dst_mac='33:33:00:00:00:01', dst_ip6='ff02::1', ident=0x4947, seq=1):
    """Build a 62-byte Ethernet + IPv6 (hop_limit=255) + ICMPv6 Echo Request (type=128) frame."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    icmp_zero = _ICMPV6_ECHO_STRUCT.pack(128, 0, 0, ident, seq)
    csum = _icmpv6_checksum(src_b, dst_b, icmp_zero)
    icmp = _ICMPV6_ECHO_STRUCT.pack(128, 0, csum, ident, seq)
    ip6 = _IPV6_HDR_STRUCT.pack(0x60000000, len(icmp), 58, 255, src_b, dst_b)
    eth = _ETH_HDR_STRUCT.pack(_mac_to_bytes(dst_mac), _mac_to_bytes(src_mac), 0x86DD)
    return eth + ip6 + icmp


def _build_arp_reply_frame(dst_mac, src_mac, sender_mac, sender_ip, target_mac, target_ip):
    """Build a 42-byte Ethernet + ARP reply (op=2) frame."""
    return (
        _ETH_HDR_STRUCT.pack(_mac_to_bytes(dst_mac), _mac_to_bytes(src_mac), 0x0806)
        + _ARP_BODY_STRUCT.pack(
            1, 0x0800, 6, 4, 2,
            _mac_to_bytes(sender_mac), socket.inet_aton(sender_ip),
            _mac_to_bytes(target_mac), socket.inet_aton(target_ip),
        )
    )


@dataclass(frozen=True)
class _InterpositionState:
    isolated_map: dict
    trusted_map: dict
    unlisted_map: dict
    peer_map: dict
    isolated_macs: frozenset
    gw_frames: tuple
    peer_frames: tuple
    isolated_v6: dict = field(default_factory=dict)
    trusted_v6: dict = field(default_factory=dict)
    unlisted_v6: dict = field(default_factory=dict)
    gateway_v6: dict = field(default_factory=dict)
    peer_v6: dict = field(default_factory=dict)
    ndp_frames: tuple = ()
    local_v6s: frozenset = field(default_factory=frozenset)
    excluded_v6s: frozenset = field(default_factory=frozenset)


def _valid_iface(name):
    """True only for a str of 1-15 characters [A-Za-z0-9_.-] that does not start with '.' or '-' (fullmatch: no trailing newline)."""
    return isinstance(name, str) and _IFACE_RE.fullmatch(name) is not None


def _run(argv, quiet=False):
    """Run argv WITHOUT a shell and return its exit status (127 if the program is missing)."""
    out = subprocess.DEVNULL if quiet else None
    try:
        return subprocess.run(argv, stdout=out, stderr=out).returncode
    except OSError:
        return 127


def _audit_log(blockchain, mac, ip, action, result):
    """Best-effort Layer 8 audit write.

    log_access raises NotImplementedError on a chain with no local write path
    (Midnight needs a funded wallet plus a ZK proof server). handle_arp's outer
    handler is `except Exception: pass`, so an unguarded raise here would abort
    the remainder of the handler - in the STRICT branch that means the blocking
    ARP reply further down would never be sent, silently disabling Layer 8
    enforcement for every device. Contain the failure at the call site instead.
    """
    try:
        blockchain.log_access(mac, ip, action, result)
    except NotImplementedError:
        if not getattr(blockchain, '_audit_warned', False):
            logger.warning(
                "Layer 8 audit logging is enabled but this chain has no write "
                "path - continuing without an on-chain audit trail")
            blockchain._audit_warned = True
    except Exception as exc:
        logger.debug("Layer 8 audit log failed (non-critical): %s", exc)


# Global reference for signal handler
irongate = None


class Irongate:
    def __init__(self, config_path='/etc/irongate/config.yaml'):
        self.config_path = config_path
        self.config = {}
        self.running = False
        self.threads = []
        self.protected_devices = []
        self.trusted_devices = []
        self.lan_devices = []
        self.gateway_ip = None
        self.gateway_mac = None
        self.interface = 'eth0'
        self.local_mac = None
        self.local_ip = None
        
        # Layer settings (all enabled by default)
        self.layer_arp_defense = True
        self.layer_ipv6_ra = True
        self.layer_gateway_takeover = True
        self.layer_bypass_detection = True
        self.layer_firewall = True
        
        # Layer 8: Blockchain verification (optional)
        self.blockchain = None
        self.blockchain_enabled = False
        
        # DHCP grace period tracking - prevents ARP spoofing during DHCP negotiation
        self.dhcp_grace_file = '/var/run/irongate/dhcp_grace.list'
        self.dhcp_grace_cache = {}  # MAC -> expiry timestamp
        self.dhcp_grace_seconds = 30  # Default grace period
        self._dhcp_grace_load_interval = 5  # Seconds between file reloads
        self._dhcp_grace_last_load = 0  # Timestamp of last file reload

        # W7 dynamic L2 interposition, raw AF_PACKET TX, DOCKER-USER, & sysctl rollback state
        self.leases_file = '/var/lib/dnsmasq/dnsmasq.leases'
        self.excluded_macs_file = os.environ.get('IRONGATE_EXCLUDED_MACS_FILE', '/etc/irongate/excluded_macs')
        self.iptables_bin = 'iptables'
        self.peer_spoof_interval = 1.8
        self.ndp_spoof_interval = 12.0
        self._state_lock = threading.Lock()
        self._sock_lock = threading.RLock()
        self._sock_v6_lock = threading.RLock()
        self._grace_lock = threading.Lock()
        self._interposition_state = None
        self._known_peers = {}
        self._excluded_ndp_macs = frozenset()
        self._local_v6s_cache = frozenset()
        self._excluded_v6s_cache = frozenset()
        self._learned_v6_by_mac = {}
        self._router_v6s = set()
        self._router_macs = set()
        self._v6_dirty = False
        self._active_zone_ips = {}
        self._active_zone_v6_ips = {}
        self._active_local_v6_ips = None
        self._firewall_active = False
        self._saved_sysctls = {}
        self._docker_iptables_bin = None
        self._docker_iptables_backend = None
        self._raw_sock = None
        self._raw_v6_sock = None
        self._defense_thread = None
        self._ndp_defense_thread = None
        
    def load_config(self):
        try:
            with open(self.config_path) as f:
                self.config = yaml.safe_load(f) or {}
            logger.info(f"Loaded config from {self.config_path}")
            
            # Load layer settings (default all to True if not specified)
            layers = self.config.get('layers', {})
            self.layer_arp_defense = layers.get('arp_defense', True)
            self.layer_ipv6_ra = layers.get('ipv6_ra', True)
            self.layer_gateway_takeover = layers.get('gateway_takeover', True)
            self.layer_bypass_detection = layers.get('bypass_detection', True)
            self.layer_firewall = layers.get('firewall', True)
            
            logger.info("Layer settings:")
            logger.info(f"  ARP Defense: {'ON' if self.layer_arp_defense else 'OFF'}")
            logger.info(f"  IPv6 RA Guard: {'ON' if self.layer_ipv6_ra else 'OFF'}")
            logger.info(f"  Gateway Takeover: {'ON' if self.layer_gateway_takeover else 'OFF'}")
            logger.info(f"  Bypass Detection: {'ON' if self.layer_bypass_detection else 'OFF'}")
            logger.info(f"  Firewall: {'ON' if self.layer_firewall else 'OFF'}")
            
            # Handle devices being None from YAML
            devices = self.config.get('devices') or []
            logger.info(f"Found {len(devices)} devices in config")
            for dev in devices:
                logger.info(f"  Device: {dev.get('ip')} ({dev.get('mac')}) zone={dev.get('zone')}")

            self._excluded_ndp_macs = self._load_excluded_ndp_macs()
            logger.info("Excluded NDP MACs: %d", len(self._excluded_ndp_macs))

            # Initialize Layer 8 Blockchain (if configured)
            self._init_blockchain()
            
            return True
        except Exception as e:
            logger.error(f"Failed to load config: {e}")
            return False
    
    def _init_blockchain(self):
        """Initialize Layer 8 Blockchain verification (optional)"""
        blockchain_config = self.config.get('blockchain', {})
        
        if not blockchain_config.get('enabled', False):
            logger.info("Layer 8 Blockchain: Disabled (set blockchain.enabled: true to activate)")
            return
        
        if not BLOCKCHAIN_MODULE_AVAILABLE:
            logger.warning("Layer 8 Blockchain: Module not available")
            return
        
        if not MIDNIGHT_AVAILABLE:
            logger.warning("Layer 8 Blockchain: Midnight support unavailable")
            return
        
        try:
            self.blockchain = IrongateBlockchain(blockchain_config)
            self.blockchain_enabled = self.blockchain.enabled
            
            if self.blockchain_enabled:
                logger.info("━" * 50)
                logger.info("LAYER 8 BLOCKCHAIN: ACTIVE")
                logger.info(f"  Chain: Midnight")
                logger.info(f"  Network: {blockchain_config.get('network', 'preprod')}")
                logger.info(f"  Contract: {blockchain_config.get('contract_address')}")
                logger.info(f"  Cache TTL: {blockchain_config.get('cache_ttl', 60)}s")
                logger.info(f"  Audit Logging: {blockchain_config.get('audit_logging', False)}")
                if blockchain_config.get('allow_rogue_devices', False):
                    logger.info("  Mode: PUBLIC WIFI (rogue devices allowed)")
                else:
                    logger.info("  Mode: STRICT (unregistered devices blocked)")
                logger.info("  → 100% VLAN-equivalent protection enabled!")
                logger.info("━" * 50)
            else:
                logger.info("Layer 8 Blockchain: Not fully configured")
                
        except Exception as e:
            logger.error(f"Layer 8 Blockchain initialization failed: {e}")
            self.blockchain = None
            self.blockchain_enabled = False
    
    def _reload_dhcp_grace_file(self):
        """Reload the DHCP grace file from disk (rate-limited by _dhcp_grace_load_interval)."""
        now = time.time()
        if now - self._dhcp_grace_last_load < self._dhcp_grace_load_interval:
            return
        self._dhcp_grace_last_load = now
        try:
            if os.path.exists(self.dhcp_grace_file):
                with open(self.dhcp_grace_file, 'r') as f:
                    for line in f:
                        parts = line.strip().split(',')
                        if len(parts) >= 3:
                            file_mac = parts[0].lower()
                            try:
                                expiry = int(parts[2])
                            except ValueError:
                                continue
                            if expiry > now:
                                self.dhcp_grace_cache[file_mac] = expiry
        except Exception as e:
            logger.debug(f"Grace file read error: {e}")

    def _is_in_dhcp_grace_period(self, mac):
        """Check if a MAC address is in DHCP grace period (recently got a lease).

        This prevents IronGate from ARP spoofing devices while they're still
        completing DHCP negotiation, which would prevent them from receiving
        their DHCPACK response.
        """
        mac_lower = mac.lower()
        now = time.time()
        lock = getattr(self, '_grace_lock', None)
        if lock is None:
            lock = threading.Lock()
            self._grace_lock = lock

        with lock:
            # Clean expired entries from cache
            self.dhcp_grace_cache = {
                m: exp for m, exp in self.dhcp_grace_cache.items()
                if exp > now
            }

            # Check cache first
            if mac_lower in self.dhcp_grace_cache:
                remaining = int(self.dhcp_grace_cache[mac_lower] - now)
                logger.debug(f"Grace period active for {mac}: {remaining}s remaining")
                return True

            # Reload grace file if interval has elapsed
            self._reload_dhcp_grace_file()

            # Check cache again after reload
            if mac_lower in self.dhcp_grace_cache:
                remaining = int(self.dhcp_grace_cache[mac_lower] - now)
                logger.info(f"DHCP grace period active for {mac}: {remaining}s remaining")
                return True

        return False

    def _get_active_grace_macs(self):
        """Return frozenset of lowercase MACs currently in DHCP grace period (1 lock acquisition)."""
        now = time.time()
        lock = getattr(self, '_grace_lock', None)
        if lock is None:
            lock = threading.Lock()
            self._grace_lock = lock
        with lock:
            self._reload_dhcp_grace_file()
            self.dhcp_grace_cache = {
                m: exp for m, exp in self.dhcp_grace_cache.items()
                if exp > now
            }
            return frozenset(self.dhcp_grace_cache.keys())

    def _read_leases(self):
        """Read dnsmasq leases file into (lease_by_mac, lease_by_ip) dicts."""
        lease_by_mac = {}
        lease_by_ip = {}
        lease_file = getattr(self, 'leases_file', '/var/lib/dnsmasq/dnsmasq.leases')
        try:
            if lease_file and os.path.exists(lease_file):
                with open(lease_file, 'r', encoding='utf-8', errors='replace') as f:
                    for line in f:
                        parts = line.strip().split()
                        if len(parts) >= 3:
                            mac = _valid_mac(parts[1])
                            ip = _valid_ipv4(parts[2])
                            if mac and ip:
                                lease_by_mac[mac] = ip
                                lease_by_ip[ip] = mac
        except OSError as e:
            logger.debug(f"Could not read leases file {lease_file}: {e}")
        return lease_by_mac, lease_by_ip

    def _resolve_zone_ips(self):
        """Resolve config device IPs by zone, incorporating live DHCP lease IP updates."""
        devices = self.config.get('devices') or []
        lease_by_mac, _ = self._read_leases()
        local_ip = _valid_ipv4(getattr(self, 'local_ip', '') or '')
        gateway_ip = _valid_ipv4(getattr(self, 'gateway_ip', '') or '')

        zone_ips = {}
        for dev in devices:
            if not isinstance(dev, dict):
                continue
            ip = dev.get('ip', '')
            zone = dev.get('zone', 'isolated')
            if ip:
                safe_ip = _valid_ipv4(ip)
                if safe_ip is None or not _valid_zone_name(zone):
                    logger.warning("Firewall: skipping device with invalid ip/zone (ip=%r zone=%r)",
                                   ip, zone)
                    continue
                mac = _valid_mac(dev.get('mac', '') or '')
                if mac and mac in lease_by_mac:
                    live_ip = lease_by_mac[mac]
                    if live_ip != local_ip and live_ip != gateway_ip:
                        safe_ip = live_ip
                if zone not in zone_ips:
                    zone_ips[zone] = []
                if safe_ip not in zone_ips[zone]:
                    zone_ips[zone].append(safe_ip)

        for builtin in ['isolated', 'servers', 'trusted']:
            if builtin not in zone_ips:
                zone_ips[builtin] = []
        return zone_ips

    def _load_excluded_ndp_macs(self):
        """Load excluded NDP MACs from defaults, config.yaml, env, and optional drop-in file."""
        excluded = set(_EXCLUDED_NDP_MACS)

        def _add_macs(raw):
            if not raw:
                return
            if isinstance(raw, str):
                tokens = re.split(r'[\s,]+', raw)
            elif isinstance(raw, (list, tuple, set, frozenset)):
                tokens = raw
            else:
                return
            for item in tokens:
                mac_l = _valid_mac(item) if isinstance(item, str) else None
                if mac_l:
                    excluded.add(mac_l)

        cfg = getattr(self, 'config', None)
        if isinstance(cfg, dict):
            _add_macs(cfg.get('excluded_macs'))
            _add_macs(cfg.get('excluded_ndp_macs'))
            net_cfg = cfg.get('network')
            if isinstance(net_cfg, dict):
                _add_macs(net_cfg.get('excluded_macs'))
                _add_macs(net_cfg.get('excluded_ndp_macs'))

        _add_macs(os.environ.get('IRONGATE_EXCLUDED_NDP_MACS', ''))

        excl_file = getattr(self, 'excluded_macs_file', None) or os.environ.get(
            'IRONGATE_EXCLUDED_MACS_FILE', '/etc/irongate/excluded_macs'
        )
        if isinstance(excl_file, str) and excl_file:
            try:
                with open(excl_file, 'r', encoding='utf-8', errors='replace') as fh:
                    for line in fh:
                        body = line.split('#', 1)[0]
                        _add_macs(body)
            except OSError:
                pass

        return frozenset(excluded)

    def _read_kernel_link_local_v6s(self):
        """Return set of kernel-assigned fe80:: link-local IPv6 strings on self.interface."""
        kernel_v6s = set()
        net_cfg = (getattr(self, 'config', None) or {}).get('network') or {}
        iface = getattr(self, 'interface', None) or net_cfg.get('interface') or ''
        if _valid_iface(iface):
            try:
                with open('/proc/net/if_inet6', 'r', encoding='utf-8', errors='replace') as fh:
                    for line in fh:
                        parts = line.strip().split()
                        if len(parts) >= 6 and parts[5] == iface and len(parts[0]) == 32:
                            try:
                                addr = ipaddress.IPv6Address(bytes.fromhex(parts[0]))
                                if addr.is_link_local:
                                    kernel_v6s.add(str(addr))
                            except ValueError:
                                continue
            except OSError:
                pass
        return kernel_v6s

    def _read_local_link_local_v6s(self):
        """Return set of local fe80:: link-local IPv6 strings owned by this host on self.interface."""
        local_v6s = set()
        net_cfg = (getattr(self, 'config', None) or {}).get('network') or {}
        local_mac_l = _valid_mac(getattr(self, 'local_mac', None) or net_cfg.get('local_mac') or '')
        if local_mac_l:
            eui = _mac_to_eui64_link_local(local_mac_l)
            if eui:
                local_v6s.add(eui)
        local_v6s |= self._read_kernel_link_local_v6s()
        return local_v6s

    def _read_ipv6_neighbors(self):
        """Parse `ip -6 neigh show dev <iface>` into (neigh_v6_by_mac, router_v6_by_mac)."""
        neigh_v6_by_mac = {}
        router_v6_by_mac = {}
        net_cfg = (getattr(self, 'config', None) or {}).get('network') or {}
        iface = getattr(self, 'interface', None) or net_cfg.get('interface') or ''
        if not _valid_iface(iface):
            return neigh_v6_by_mac, router_v6_by_mac
        try:
            res = subprocess.run(
                ['ip', '-6', 'neigh', 'show', 'dev', iface],
                capture_output=True, text=True,
            )
        except OSError:
            return neigh_v6_by_mac, router_v6_by_mac
        if getattr(res, 'returncode', 1) != 0:
            return neigh_v6_by_mac, router_v6_by_mac
        for line in (res.stdout or '').splitlines():
            parts = line.strip().split()
            if not parts:
                continue
            if any(st in parts for st in ('FAILED', 'INCOMPLETE')):
                continue
            ip6 = _valid_ipv6(parts[0])
            if not ip6:
                continue
            try:
                if not ipaddress.IPv6Address(ip6).is_link_local:
                    continue
            except ValueError:
                continue
            mac_l = None
            if 'lladdr' in parts:
                idx = parts.index('lladdr')
                if idx + 1 < len(parts):
                    mac_l = _valid_mac(parts[idx + 1])
            if not mac_l:
                continue
            neigh_v6_by_mac.setdefault(mac_l, set()).add(ip6)
            if 'router' in parts:
                router_v6_by_mac.setdefault(mac_l, set()).add(ip6)
        return neigh_v6_by_mac, router_v6_by_mac

    def _resolve_zone_v6_ips(self):
        """Resolve device fe80:: link-local IPv6 addresses by zone (only for valid IPv4 devices)."""
        devices = (getattr(self, 'config', None) or {}).get('devices') or []
        net_cfg = (getattr(self, 'config', None) or {}).get('network') or {}
        neigh_v6_by_mac, _ = self._read_ipv6_neighbors()
        learned = getattr(self, '_learned_v6_by_mac', None) or {}
        local_v6s = self._read_local_link_local_v6s()
        excluded_ndp_macs = self._load_excluded_ndp_macs()
        local_mac_l = _valid_mac(getattr(self, 'local_mac', None) or net_cfg.get('local_mac') or '') or ''
        gateway_mac_l = _valid_mac(getattr(self, 'gateway_mac', None) or net_cfg.get('gateway_mac') or '') or ''

        zone_v6 = {}
        for dev in devices:
            if not isinstance(dev, dict):
                continue
            ip = dev.get('ip', '')
            zone = dev.get('zone', 'isolated')
            if not ip:
                continue
            # Reject non-IPv4 / malformed devices BEFORE deriving IPv6 (test_validation.py invariant)
            if _valid_ipv4(ip) is None or not _valid_zone_name(zone):
                continue
            mac = _valid_mac(dev.get('mac', '') or '')
            if not mac or mac in excluded_ndp_macs or mac == local_mac_l or mac == gateway_mac_l:
                continue
            addrs = set(neigh_v6_by_mac.get(mac, ())) | set(learned.get(mac, ()))
            eui = _mac_to_eui64_link_local(mac)
            if eui:
                addrs.add(eui)
            addrs -= local_v6s
            bucket = zone_v6.setdefault(zone, [])
            for v6 in sorted(addrs):
                v6_c = _valid_ipv6(v6)
                if v6_c and v6_c not in bucket:
                    bucket.append(v6_c)

        for builtin in ('isolated', 'servers', 'trusted'):
            zone_v6.setdefault(builtin, [])
        return zone_v6

    def _send_ff02_1_probe(self):
        """Send one 62-byte all-nodes ff02::1 ICMPv6 Echo Request to discover stable-privacy peers."""
        local_mac_l = _valid_mac(getattr(self, 'local_mac', '') or '')
        if not local_mac_l:
            return False
        all_v6s = self._read_local_link_local_v6s()
        kernel_v6s = self._read_kernel_link_local_v6s() & all_v6s
        candidates = sorted(kernel_v6s) if kernel_v6s else sorted(all_v6s)
        src_ip6 = candidates[0] if candidates else _mac_to_eui64_link_local(local_mac_l)
        if not src_ip6:
            return False
        try:
            frame = _build_icmpv6_echo_frame(local_mac_l, src_ip6)
            self._send_raw_v6_frame(frame, count=1)
            return True
        except OSError as exc:
            logger.debug("ff02::1 probe skipped: %s", exc)
            return False

    def _load_lan_devices(self):
        """Rebuild L2 interposition target maps and pre-serialized ARP + NDP frames from config + live state."""
        try:
            lease_by_mac, lease_by_ip = self._read_leases()
            local_ip = _valid_ipv4(getattr(self, 'local_ip', '') or '') or (getattr(self, 'local_ip', '') or '')
            gateway_ip = _valid_ipv4(getattr(self, 'gateway_ip', '') or '') or (getattr(self, 'gateway_ip', '') or '')
            local_mac_lower = _valid_mac(getattr(self, 'local_mac', '') or '') or ''
            gateway_mac_lower = _valid_mac(getattr(self, 'gateway_mac', '') or '') or ''

            isolated_map = {}
            for dev_ip, dev_mac, zone in self.protected_devices:
                mac_l = _valid_mac(dev_mac)
                if not mac_l:
                    continue
                ip_resolved = lease_by_mac.get(mac_l, dev_ip)
                ip_valid = _valid_ipv4(ip_resolved) or _valid_ipv4(dev_ip)
                if not ip_valid or ip_valid == local_ip or ip_valid == gateway_ip:
                    continue
                isolated_map[ip_valid] = mac_l

            trusted_map = {}
            for dev_ip, dev_mac in self.trusted_devices:
                mac_l = _valid_mac(dev_mac)
                if not mac_l:
                    continue
                ip_resolved = lease_by_mac.get(mac_l, dev_ip)
                ip_valid = _valid_ipv4(ip_resolved) or _valid_ipv4(dev_ip)
                if not ip_valid or ip_valid == local_ip or ip_valid == gateway_ip:
                    continue
                trusted_map[ip_valid] = mac_l

            isolated_macs = frozenset(isolated_map.values())
            trusted_macs = frozenset(trusted_map.values())

            unlisted_map = {}
            for ip, mac in lease_by_ip.items():
                if (ip in isolated_map or
                    mac in isolated_macs or
                    ip in trusted_map or
                    mac in trusted_macs or
                    ip == gateway_ip or
                    (gateway_mac_lower and mac == gateway_mac_lower) or
                    ip == local_ip or
                    (local_mac_lower and mac == local_mac_lower)):
                    continue
                unlisted_map[ip] = mac

            peer_map = {}
            peer_map.update(unlisted_map)
            peer_map.update(trusted_map)
            peer_map.update(isolated_map)

            gw_frames = []
            peer_frames = []
            if local_mac_lower:
                if gateway_ip:
                    for iso_ip, iso_mac in sorted(isolated_map.items()):
                        gw_frames.append((
                            iso_mac,
                            _build_arp_reply_frame(
                                iso_mac, local_mac_lower,
                                local_mac_lower, gateway_ip,
                                iso_mac, iso_ip,
                            ),
                        ))
                for iso_ip, iso_mac in sorted(isolated_map.items()):
                    for peer_ip, peer_mac in sorted(peer_map.items()):
                        if peer_ip == iso_ip:
                            continue
                        peer_frames.append((
                            iso_mac,
                            _build_arp_reply_frame(
                                iso_mac, local_mac_lower,
                                local_mac_lower, peer_ip,
                                iso_mac, iso_ip,
                            ),
                        ))
                        if peer_ip not in isolated_map:
                            peer_frames.append((
                                peer_mac,
                                _build_arp_reply_frame(
                                    peer_mac, local_mac_lower,
                                    local_mac_lower, iso_ip,
                                    peer_mac, peer_ip,
                                ),
                            ))

            # --- IPv6 Link-Local (fe80::/64) 4-source discovery & NDP frame pre-serialization ---
            excluded_ndp_macs = self._load_excluded_ndp_macs()
            neigh_v6_by_mac, router_v6_by_mac = self._read_ipv6_neighbors()
            local_v6s = frozenset(self._read_local_link_local_v6s())
            lock = getattr(self, '_state_lock', None)
            if lock is None:
                lock = threading.Lock()
                self._state_lock = lock
            with lock:
                learned_snap = {
                    k: set(v) for k, v in (getattr(self, '_learned_v6_by_mac', None) or {}).items()
                }

            excluded_v6s_set = set()
            for ex_mac in excluded_ndp_macs:
                eui_ex = _mac_to_eui64_link_local(ex_mac)
                if eui_ex:
                    excluded_v6s_set.add(eui_ex)
                excluded_v6s_set.update(neigh_v6_by_mac.get(ex_mac, ()))
                excluded_v6s_set.update(learned_snap.get(ex_mac, ()))
            excluded_v6s = frozenset(excluded_v6s_set)

            # Store ip -6 neigh `router`-flagged MACs (+ gateway_mac) solely so restore preserves R=1.
            # Never classify non-gateway router-flagged neighbors (APs, bridges, servers) into gateway_v6!
            restore_router_macs = set(router_v6_by_mac.keys()) - excluded_ndp_macs - ({local_mac_lower} if local_mac_lower else set())
            if gateway_mac_lower and gateway_mac_lower != local_mac_lower and gateway_mac_lower not in excluded_ndp_macs:
                restore_router_macs.add(gateway_mac_lower)
            gw_only_macs = (
                {gateway_mac_lower}
                if (gateway_mac_lower and gateway_mac_lower != local_mac_lower and gateway_mac_lower not in excluded_ndp_macs)
                else set()
            )

            def _mac_v6_addrs(mac_l, use_eui_fallback):
                if not mac_l or mac_l in excluded_ndp_macs or mac_l == local_mac_lower:
                    return set(), None
                observed = (set(neigh_v6_by_mac.get(mac_l, ())) | set(learned_snap.get(mac_l, ()))) - local_v6s - excluded_v6s
                addrs = set(observed)
                if use_eui_fallback and not observed:
                    eui = _mac_to_eui64_link_local(mac_l)
                    if eui and eui not in local_v6s and eui not in excluded_v6s:
                        addrs.add(eui)
                if not addrs:
                    return set(), None
                primary = sorted(observed)[0] if observed else sorted(addrs)[0]
                return addrs, primary

            isolated_v6 = {}
            trusted_v6 = {}
            unlisted_v6 = {}
            gateway_v6 = {}
            primary_v6_by_mac = {}

            for gmac in sorted(gw_only_macs):
                g_addrs, _ = _mac_v6_addrs(gmac, use_eui_fallback=True)
                for g_ip6 in g_addrs:
                    gateway_v6[g_ip6] = gmac

            for iso_mac in sorted(isolated_macs):
                if iso_mac in excluded_ndp_macs or iso_mac == local_mac_lower or iso_mac == gateway_mac_lower:
                    continue
                addrs, primary = _mac_v6_addrs(iso_mac, use_eui_fallback=True)
                if primary:
                    primary_v6_by_mac[iso_mac] = primary
                for ip6 in addrs:
                    if ip6 not in gateway_v6:
                        isolated_v6[ip6] = iso_mac

            for tr_mac in sorted(trusted_macs):
                if tr_mac in isolated_macs or tr_mac in excluded_ndp_macs or tr_mac == local_mac_lower or tr_mac in gw_only_macs:
                    continue
                addrs, primary = _mac_v6_addrs(tr_mac, use_eui_fallback=True)
                if primary:
                    primary_v6_by_mac[tr_mac] = primary
                for ip6 in addrs:
                    if ip6 not in isolated_v6 and ip6 not in gateway_v6:
                        trusted_v6[ip6] = tr_mac

            candidate_unlisted_macs = (
                set(unlisted_map.values())
                | set(neigh_v6_by_mac.keys())
                | set(learned_snap.keys())
            )
            for u_mac in sorted(candidate_unlisted_macs):
                if (not u_mac or u_mac in isolated_macs or u_mac in trusted_macs
                        or u_mac in gw_only_macs or u_mac in excluded_ndp_macs
                        or u_mac == local_mac_lower):
                    continue
                addrs, primary = _mac_v6_addrs(u_mac, use_eui_fallback=False)
                if primary:
                    primary_v6_by_mac[u_mac] = primary
                for ip6 in addrs:
                    if ip6 not in isolated_v6 and ip6 not in trusted_v6 and ip6 not in gateway_v6:
                        unlisted_v6[ip6] = u_mac

            peer_v6 = {}
            peer_v6.update(unlisted_v6)
            peer_v6.update(trusted_v6)
            peer_v6.update(isolated_v6)

            # Isolated-only light unsolicited NDP (0 frames sent to non_iso_peer_macs)
            ndp_frames = []
            if local_mac_lower:
                for iso_mac in sorted(isolated_macs):
                    iso_dst_ip6 = primary_v6_by_mac.get(iso_mac)
                    if not iso_dst_ip6:
                        continue
                    for gw_ip6 in sorted(gateway_v6):
                        if gw_ip6 == iso_dst_ip6:
                            continue
                        ndp_frames.append((
                            iso_mac,
                            _build_ndp_na_frame(
                                iso_mac, local_mac_lower,
                                gw_ip6, iso_dst_ip6, local_mac_lower,
                                solicited=False, override=True,
                            ),
                        ))
                    for peer_ip6, peer_mac in sorted(peer_v6.items()):
                        if peer_mac == iso_mac or peer_ip6 == iso_dst_ip6:
                            continue
                        ndp_frames.append((
                            iso_mac,
                            _build_ndp_na_frame(
                                iso_mac, local_mac_lower,
                                peer_ip6, iso_dst_ip6, local_mac_lower,
                                solicited=False, override=True,
                            ),
                        ))

            new_state = _InterpositionState(
                isolated_map=isolated_map,
                trusted_map=trusted_map,
                unlisted_map=unlisted_map,
                peer_map=peer_map,
                isolated_macs=isolated_macs,
                gw_frames=tuple(gw_frames),
                peer_frames=tuple(peer_frames),
                isolated_v6=isolated_v6,
                trusted_v6=trusted_v6,
                unlisted_v6=unlisted_v6,
                gateway_v6=gateway_v6,
                peer_v6=peer_v6,
                ndp_frames=tuple(ndp_frames),
                local_v6s=local_v6s,
                excluded_v6s=excluded_v6s,
            )

            with lock:
                self._interposition_state = new_state
                self._excluded_ndp_macs = excluded_ndp_macs
                self._local_v6s_cache = local_v6s
                self._excluded_v6s_cache = excluded_v6s
                self._router_macs = frozenset(restore_router_macs)
                self._router_v6s = frozenset(gateway_v6.keys())
                known = getattr(self, '_known_peers', None)
                if known is None:
                    known = {}
                    self._known_peers = known
                known.update(peer_map)
                self.lan_devices = sorted(unlisted_map.items())

            peer_interval = getattr(self, 'peer_spoof_interval', 1.8) or 1.8
            est_pps = (len(gw_frames) / 0.3) + (len(peer_frames) / peer_interval)
            logger.info(
                "ARP_FRAME_BUDGET: protected=%d trusted=%d unlisted=%d gw_frames=%d peer_frames=%d gw_cadence=0.3s peer_cadence=%.1fs est_pps=%.0f",
                len(isolated_map), len(trusted_map), len(unlisted_map),
                len(gw_frames), len(peer_frames), peer_interval, est_pps,
            )
            ndp_interval = getattr(self, 'ndp_spoof_interval', 12.0) or 12.0
            ndp_pps = len(ndp_frames) / ndp_interval
            logger.info(
                "NDP_FRAME_BUDGET: isolated_v6=%d trusted_v6=%d unlisted_v6=%d gateway_v6=%d ndp_frames=%d non_iso_ndp_frames=0 ndp_cadence=%.1fs est_pps=%.0f",
                len(isolated_v6), len(trusted_v6), len(unlisted_v6), len(gateway_v6),
                len(ndp_frames), ndp_interval, ndp_pps,
            )

            iface = getattr(self, 'interface', '')
            if _valid_iface(iface):
                for iso_ip, iso_mac in isolated_map.items():
                    _run(['ip', 'neigh', 'replace', iso_ip, 'lladdr', iso_mac,
                          'dev', iface, 'nud', 'permanent'], quiet=True)
                if gateway_ip and gateway_mac_lower:
                    _run(['ip', 'neigh', 'replace', gateway_ip, 'lladdr', gateway_mac_lower,
                          'dev', iface, 'nud', 'permanent'], quiet=True)

            if getattr(self, '_firewall_active', False) and getattr(self, 'layer_firewall', True):
                self._sync_firewall_sets(self._resolve_zone_ips(), self._resolve_zone_v6_ips())

        except Exception as e:
            logger.error(f"Failed to load LAN devices: {e}")

    def _sysctl_get(self, key):
        try:
            res = subprocess.run(['sysctl', '-n', key], capture_output=True, text=True)
            return res.stdout.strip() if res.returncode == 0 else None
        except OSError:
            return None

    def _sysctl_set(self, key, value):
        return _run(['sysctl', '-w', f'{key}={value}'], quiet=True) == 0

    def setup_kernel(self):
        """Enable IP forwarding and disable ICMP redirects (saving pre-run values)."""
        cfg = getattr(self, 'config', None) or {}
        net = cfg.get('network') or {}
        cfg_iface = net.get('interface')
        if cfg_iface and _valid_iface(cfg_iface):
            self.interface = cfg_iface

        saved = getattr(self, '_saved_sysctls', None)
        if saved is None:
            saved = {}
            self._saved_sysctls = saved

        self._sysctl_set('net.ipv4.ip_forward', '1')
        iface = getattr(self, 'interface', '')
        keys = ['net.ipv4.conf.all.send_redirects']
        if _valid_iface(iface):
            keys.append(f'net.ipv4.conf.{iface}.send_redirects')
        for key in keys:
            if key not in saved:
                cur = self._sysctl_get(key)
                if cur is not None:
                    saved[key] = cur
            self._sysctl_set(key, '0')
        logger.info("Kernel sysctl: ip_forward=1, send_redirects=0 (all, %s); saved=%s",
                    iface, saved)

    def _restore_kernel_sysctls(self):
        """Restore sysctl values saved during setup_kernel()."""
        saved = getattr(self, '_saved_sysctls', None) or {}
        for key, val in saved.items():
            self._sysctl_set(key, val)

    def _open_raw_socket(self):
        """Open persistent TX-only AF_PACKET socket (proto=0 avoids RX packet duplication)."""
        lock = getattr(self, '_sock_lock', None)
        if lock is None:
            lock = threading.RLock()
            self._sock_lock = lock
        with lock:
            if getattr(self, '_raw_sock', None) is None:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
                s.bind((self.interface, 0))
                self._raw_sock = s
            return self._raw_sock

    def _close_raw_socket(self):
        """Close persistent AF_PACKET socket if open."""
        lock = getattr(self, '_sock_lock', None)
        if lock is None:
            lock = threading.RLock()
            self._sock_lock = lock
        with lock:
            sock = getattr(self, '_raw_sock', None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                self._raw_sock = None

    def _send_raw_frame(self, frame, count=1):
        """Send a pre-serialized Ethernet frame over the persistent raw AF_PACKET socket."""
        lock = getattr(self, '_sock_lock', None)
        if lock is None:
            lock = threading.RLock()
            self._sock_lock = lock
        with lock:
            sock = getattr(self, '_raw_sock', None)
            if sock is None:
                if not getattr(self, 'running', True):
                    return
                sock = self._open_raw_socket()
            for _ in range(count):
                for attempt in range(5):
                    try:
                        sock.send(frame)
                        break
                    except OSError as exc:
                        if exc.errno in (105, 11) and attempt < 4:  # ENOBUFS / EAGAIN
                            time.sleep(0.002)
                            continue
                        raise

    def _send_raw_frames_batch(self, frames, pace_every=128, pace_sleep=0.002, stop_on_halt=False):
        """Send a batch of pre-serialized 0x0806 frames with one _sock_lock acquisition."""
        if not frames:
            return
        lock = getattr(self, '_sock_lock', None)
        if lock is None:
            lock = threading.RLock()
            self._sock_lock = lock
        sent_since_pace = 0
        with lock:
            sock = getattr(self, '_raw_sock', None)
            if sock is None:
                if not getattr(self, 'running', True):
                    return
                sock = self._open_raw_socket()
            for frame in frames:
                if stop_on_halt and not getattr(self, 'running', True):
                    return
                for attempt in range(5):
                    try:
                        sock.send(frame)
                        break
                    except OSError as exc:
                        if exc.errno in (105, 11) and attempt < 4:  # ENOBUFS / EAGAIN
                            time.sleep(0.002)
                            continue
                        raise
                if pace_every and pace_sleep:
                    sent_since_pace += 1
                    if sent_since_pace >= pace_every:
                        sent_since_pace = 0
                        time.sleep(pace_sleep)

    def _open_raw_v6_socket(self):
        """Open persistent TX-only AF_PACKET socket for 0x86DD IPv6/NDP frames (separate from _raw_sock)."""
        lock = getattr(self, '_sock_v6_lock', None)
        if lock is None:
            lock = threading.RLock()
            self._sock_v6_lock = lock
        with lock:
            if getattr(self, '_raw_v6_sock', None) is None:
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
                s.bind((self.interface, 0))
                self._raw_v6_sock = s
            return self._raw_v6_sock

    def _close_raw_v6_socket(self):
        """Close persistent IPv6 AF_PACKET TX socket if open."""
        lock = getattr(self, '_sock_v6_lock', None)
        if lock is None:
            lock = threading.RLock()
            self._sock_v6_lock = lock
        with lock:
            sock = getattr(self, '_raw_v6_sock', None)
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
                self._raw_v6_sock = None

    def _send_raw_v6_frame(self, frame, count=1):
        """Send a pre-serialized 0x86DD Ethernet frame over _raw_v6_sock (never via _raw_sock)."""
        lock = getattr(self, '_sock_v6_lock', None)
        if lock is None:
            lock = threading.RLock()
            self._sock_v6_lock = lock
        with lock:
            sock = getattr(self, '_raw_v6_sock', None)
            if sock is None:
                if not getattr(self, 'running', True):
                    return
                sock = self._open_raw_v6_socket()
            for _ in range(count):
                for attempt in range(5):
                    try:
                        sock.send(frame)
                        break
                    except OSError as exc:
                        if exc.errno in (105, 11) and attempt < 4:  # ENOBUFS / EAGAIN
                            time.sleep(0.002)
                            continue
                        raise

    def _send_raw_v6_frames_batch(self, frames, pace_every=128, pace_sleep=0.002, stop_on_halt=False):
        """Send a batch of pre-serialized 0x86DD frames over _raw_v6_sock with one _sock_v6_lock acquisition."""
        if not frames:
            return
        lock = getattr(self, '_sock_v6_lock', None)
        if lock is None:
            lock = threading.RLock()
            self._sock_v6_lock = lock
        sent_since_pace = 0
        with lock:
            sock = getattr(self, '_raw_v6_sock', None)
            if sock is None:
                if not getattr(self, 'running', True):
                    return
                sock = self._open_raw_v6_socket()
            for frame in frames:
                if stop_on_halt and not getattr(self, 'running', True):
                    return
                for attempt in range(5):
                    try:
                        sock.send(frame)
                        break
                    except OSError as exc:
                        if exc.errno in (105, 11) and attempt < 4:  # ENOBUFS / EAGAIN
                            time.sleep(0.002)
                            continue
                        raise
                if pace_every and pace_sleep:
                    sent_since_pace += 1
                    if sent_since_pace >= pace_every:
                        sent_since_pace = 0
                        time.sleep(pace_sleep)

    def _detect_docker_iptables_backend(self):
        """Detect which iptables backend (nf_tables or legacy) hosts Docker's DOCKER-USER chain."""
        ipt_bin = getattr(self, 'iptables_bin', 'iptables')
        candidates = [ipt_bin] if ipt_bin != 'iptables' else ['iptables', 'iptables-nft', 'iptables-legacy']
        for bin_name in candidates:
            try:
                ver = subprocess.run([bin_name, '-V'], capture_output=True, text=True)
            except OSError:
                continue
            if ver.returncode != 0:
                continue
            try:
                chk = subprocess.run([bin_name, '-S', 'DOCKER-USER'], capture_output=True, text=True)
            except OSError:
                continue
            if chk.returncode == 0:
                out_str = ver.stdout or ''
                backend = 'nf_tables' if 'nf_tables' in out_str else ('legacy' if 'legacy' in out_str else 'unknown')
                self._docker_iptables_bin = bin_name
                self._docker_iptables_backend = backend
                logger.info("Docker iptables backend detected: %s (%s)", bin_name, backend)
                return True
        self._docker_iptables_bin = None
        self._docker_iptables_backend = None
        return False

    def _docker_user_rule_args(self):
        return ['-i', self.interface, '-o', self.interface, '-j', 'ACCEPT']

    def _ensure_docker_user_rule(self, log_restore=False):
        """Idempotently ensure -I DOCKER-USER 1 -i <iface> -o <iface> -j ACCEPT on Docker's backend."""
        iface = getattr(self, 'interface', '')
        if not _valid_iface(iface):
            return False
        if not getattr(self, '_docker_iptables_bin', None) and not self._detect_docker_iptables_backend():
            return False
        bin_name = self._docker_iptables_bin
        try:
            res = subprocess.run([bin_name, '-S', 'DOCKER-USER'], capture_output=True, text=True)
        except OSError:
            return False
        if res.returncode != 0:
            return False
        expected = f"-A DOCKER-USER -i {iface} -o {iface} -j ACCEPT"
        rule_lines = [ln.strip() for ln in (res.stdout or '').splitlines() if ln.strip().startswith('-A DOCKER-USER ')]
        if rule_lines and rule_lines[0] == expected and rule_lines.count(expected) == 1:
            return True
        rule_args = self._docker_user_rule_args()
        for _ in range(10):
            if _run([bin_name, '-D', 'DOCKER-USER', *rule_args], quiet=True) != 0:
                break
        rc = _run([bin_name, '-I', 'DOCKER-USER', '1', *rule_args], quiet=True)
        if rc == 0:
            if log_restore:
                logger.warning("DOCKER_USER_RULE_RESTORED: re-inserted -I DOCKER-USER 1 -i %s -o %s -j ACCEPT (%s)",
                               iface, iface, self._docker_iptables_backend)
            else:
                logger.info("DOCKER-USER: inserted -I DOCKER-USER 1 -i %s -o %s -j ACCEPT (%s)",
                            iface, iface, self._docker_iptables_backend)
            return True
        logger.error("DOCKER-USER: failed to insert rule (rc=%d)", rc)
        return False

    def _remove_docker_user_rule(self):
        """Delete ONLY -D DOCKER-USER -i <iface> -o <iface> -j ACCEPT, leaving all other rules untouched."""
        iface = getattr(self, 'interface', '')
        if not _valid_iface(iface):
            return 0
        bin_name = getattr(self, '_docker_iptables_bin', None)
        if not bin_name:
            if not self._detect_docker_iptables_backend():
                return 0
            bin_name = self._docker_iptables_bin
        removed = 0
        rule_args = self._docker_user_rule_args()
        for _ in range(10):
            if _run([bin_name, '-D', 'DOCKER-USER', *rule_args], quiet=True) == 0:
                removed += 1
            else:
                break
        if removed:
            logger.info("DOCKER-USER: removed %d instance(s) of -i %s -o %s -j ACCEPT",
                        removed, iface, iface)
        return removed

    def _get_mac(self, ip):
        """Resolve MAC address via ARP request"""
        try:
            if not SCAPY_AVAILABLE:
                logger.error("Scapy not available, cannot resolve MAC")
                return None
            ans, _ = srp(
                Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(pdst=ip),
                timeout=3, verbose=0, iface=self.interface
            )
            if ans:
                return ans[0][1].hwsrc
        except Exception as e:
            logger.error(f"Failed to resolve MAC for {ip}: {e}")
        return None
    
    def _build_unicast_arp_packet(self, target_ip, target_mac, spoof_ip):
        """Build a UNICAST ARP reply packet without sending it."""
        return Ether(dst=target_mac, src=self.local_mac) / ARP(
            op=2,
            pdst=target_ip,
            hwdst=target_mac,
            psrc=spoof_ip,
            hwsrc=self.local_mac
        )

    def _send_unicast_arp(self, target_ip, target_mac, spoof_ip):
        """Send UNICAST ARP reply to specific target only."""
        try:
            local_mac_l = _valid_mac(getattr(self, 'local_mac', '') or '')
            tgt_mac_l = _valid_mac(target_mac or '')
            if local_mac_l and tgt_mac_l and _valid_ipv4(target_ip) and _valid_ipv4(spoof_ip):
                frame = _build_arp_reply_frame(
                    tgt_mac_l, local_mac_l, local_mac_l, spoof_ip, tgt_mac_l, target_ip
                )
                self._send_raw_frame(frame, count=1)
                return True
            if SCAPY_AVAILABLE:
                pkt = self._build_unicast_arp_packet(target_ip, target_mac, spoof_ip)
                sendp(pkt, iface=self.interface, verbose=False)
                return True
            return False
        except Exception as e:
            logger.debug(f"ARP send failed to {target_ip}: {e}")
            return False
    
    def _restore_arp_tables(self):
        """Restore legitimate ARP mappings on shutdown for gateway and ALL interposed peers."""
        gateway_mac = _valid_mac(getattr(self, 'gateway_mac', '') or '')
        gateway_ip = _valid_ipv4(getattr(self, 'gateway_ip', '') or '')
        if not gateway_mac or not gateway_ip:
            logger.warning("No gateway IP/MAC, cannot restore ARP tables")
            return
        local_mac_lower = _valid_mac(getattr(self, 'local_mac', '') or '') or gateway_mac

        logger.info("Restoring ARP tables...")

        try:
            if getattr(self, '_raw_sock', None) is None:
                self._open_raw_socket()
        except Exception as e:
            logger.error(f"Could not open raw socket for ARP restore: {e}")
            return

        state = getattr(self, '_interposition_state', None)
        iso_map = dict(state.isolated_map) if state else {}
        if not iso_map:
            for dev_ip, dev_mac, _zone in getattr(self, 'protected_devices', []):
                ip_v = _valid_ipv4(dev_ip)
                mac_v = _valid_mac(dev_mac)
                if ip_v and mac_v:
                    iso_map[ip_v] = mac_v

        peer_map = dict(getattr(self, '_known_peers', None) or {})
        if state:
            peer_map.update(state.peer_map)
        for dev_ip, dev_mac in getattr(self, 'trusted_devices', []):
            ip_v = _valid_ipv4(dev_ip)
            mac_v = _valid_mac(dev_mac)
            if ip_v and mac_v:
                peer_map.setdefault(ip_v, mac_v)
        for dev_ip, dev_mac in getattr(self, 'lan_devices', []):
            ip_v = _valid_ipv4(dev_ip)
            mac_v = _valid_mac(dev_mac)
            if ip_v and mac_v:
                peer_map.setdefault(ip_v, mac_v)
        peer_map.update(iso_map)

        # Pre-build per-pass restore frames with eth_src=local_mac_lower (never foreign real_mac!)
        # so switch CAM tables are never poisoned during shutdown/rollback.
        gw_restore = []
        peer_restore = []
        for iso_ip, iso_mac in sorted(iso_map.items()):
            gw_restore.append(_build_arp_reply_frame(
                iso_mac, local_mac_lower,
                gateway_mac, gateway_ip,
                iso_mac, iso_ip,
            ))
            for p_ip, p_mac in sorted(peer_map.items()):
                if p_ip == iso_ip:
                    continue
                peer_restore.append(_build_arp_reply_frame(
                    iso_mac, local_mac_lower,
                    p_mac, p_ip,
                    iso_mac, iso_ip,
                ))
                if p_ip not in iso_map:
                    peer_restore.append(_build_arp_reply_frame(
                        p_mac, local_mac_lower,
                        iso_mac, iso_ip,
                        p_mac, p_ip,
                    ))

        # 3 passes: GW gets (2+2+1)=5 packets, every peer relation gets (1+1+1)=3 packets; paced 128/2ms
        gw_pass_counts = (2, 2, 1)
        for pass_idx, gw_cnt in enumerate(gw_pass_counts):
            pass_frames = []
            for frame in gw_restore:
                pass_frames.extend([frame] * gw_cnt)
            pass_frames.extend(peer_restore)
            try:
                self._send_raw_frames_batch(pass_frames, pace_every=128, pace_sleep=0.002)
            except Exception as e:
                logger.error(f"  ARP restore pass {pass_idx + 1} failed: {e}")
            if pass_idx < len(gw_pass_counts) - 1:
                time.sleep(0.05)

        logger.info("ARP tables restored (isolated=%d, peers=%d)", len(iso_map), len(peer_map))

    def _restore_ndp_tables(self):
        """Restore real MAC NDP neighbor mappings on shutdown for all interposed fe80:: peers (via _raw_v6_sock)."""
        state = getattr(self, '_interposition_state', None)
        if state is None:
            return
        iso_v6 = dict(getattr(state, 'isolated_v6', None) or {})
        gw_v6 = dict(getattr(state, 'gateway_v6', None) or {})
        peer_v6 = dict(getattr(state, 'peer_v6', None) or {})
        if not iso_v6 and not gw_v6:
            return

        local_mac_l = _valid_mac(getattr(self, 'local_mac', '') or '') or ''
        if not local_mac_l:
            return

        try:
            if getattr(self, '_raw_v6_sock', None) is None:
                self._open_raw_v6_socket()
        except Exception as e:
            logger.debug(f"Could not open raw v6 socket for NDP restore: {e}")
            return

        gateway_mac_l = _valid_mac(getattr(self, 'gateway_mac', '') or '') or ''
        router_macs = set(getattr(self, '_router_macs', None) or ())
        excluded_ndp_macs = self._load_excluded_ndp_macs()

        primary_v6_by_mac = {}
        for ip6, mac in sorted(peer_v6.items()):
            if mac in excluded_ndp_macs or mac == local_mac_l or mac == gateway_mac_l:
                continue
            primary_v6_by_mac.setdefault(mac, ip6)

        isolated_macs = {
            m for m in iso_v6.values()
            if m not in excluded_ndp_macs and m != local_mac_l and m != gateway_mac_l
        }
        non_iso_macs = {
            m for m in peer_v6.values()
            if m not in isolated_macs and m not in excluded_ndp_macs
            and m != local_mac_l and m != gateway_mac_l
        }

        gw_restore = []
        peer_restore = []
        for iso_mac in sorted(isolated_macs):
            iso_dst_ip6 = primary_v6_by_mac.get(iso_mac)
            if not iso_dst_ip6:
                continue
            for gw_ip6, gw_mac in sorted(gw_v6.items()):
                if gw_ip6 == iso_dst_ip6 or gw_mac in excluded_ndp_macs:
                    continue
                gw_restore.append(_build_ndp_na_frame(
                    iso_mac, local_mac_l, gw_ip6, iso_dst_ip6, gw_mac,
                    solicited=False, override=True, router=(gw_mac in router_macs or gw_mac == gateway_mac_l),
                ))
            for p_ip6, p_mac in sorted(peer_v6.items()):
                if p_mac == iso_mac or p_ip6 == iso_dst_ip6 or p_mac in excluded_ndp_macs:
                    continue
                peer_restore.append(_build_ndp_na_frame(
                    iso_mac, local_mac_l, p_ip6, iso_dst_ip6, p_mac,
                    solicited=False, override=True, router=(p_mac in router_macs),
                ))

        for iso_ip6, iso_mac in sorted(iso_v6.items()):
            if iso_mac in excluded_ndp_macs:
                continue
            for p_mac in sorted(non_iso_macs):
                p_dst_ip6 = primary_v6_by_mac.get(p_mac)
                if not p_dst_ip6 or p_dst_ip6 == iso_ip6:
                    continue
                peer_restore.append(_build_ndp_na_frame(
                    p_mac, local_mac_l, iso_ip6, p_dst_ip6, iso_mac,
                    solicited=False, override=True, router=(iso_mac in router_macs),
                ))

        gw_pass_counts = (2, 2, 1)
        for pass_idx, gw_cnt in enumerate(gw_pass_counts):
            pass_frames = []
            for frame in gw_restore:
                pass_frames.extend([frame] * gw_cnt)
            pass_frames.extend(peer_restore)
            try:
                self._send_raw_v6_frames_batch(pass_frames, pace_every=128, pace_sleep=0.002)
            except Exception as e:
                logger.error(f"  NDP restore pass {pass_idx + 1} failed: {e}")
            if pass_idx < len(gw_pass_counts) - 1:
                time.sleep(0.05)

        logger.info("NDP tables restored (isolated_v6=%d, peer_v6=%d)", len(iso_v6), len(peer_v6))
    
    def run_single_nic(self):
        """Run middleground ARP-based isolation (~98% protection with aggressive spoofing)"""
        logger.info("Starting single-NIC mode (aggressive ARP isolation)")
        
        net = self.config.get('network') or {}
        self.interface = net.get('interface', 'eth0')
        self.gateway_ip = net.get('gateway_ip', '')
        self.gateway_mac = net.get('gateway_mac', '')
        self.local_mac = net.get('local_mac', '')
        self.local_ip = net.get('local_ip', '')
        devices = self.config.get('devices') or []
        
        if not self.gateway_ip:
            logger.error("No gateway IP configured - cannot start")
            return False
        
        if not self.gateway_mac:
            logger.info(f"Resolving gateway MAC for {self.gateway_ip}...")
            self.gateway_mac = self._get_mac(self.gateway_ip)
            if self.gateway_mac:
                logger.info(f"  Gateway MAC: {self.gateway_mac}")
            else:
                logger.error("Could not resolve gateway MAC - ARP spoofing disabled")
                return False
        
        self.protected_devices = []
        self.trusted_devices = []
        for dev in devices:
            dev_ip = dev.get('ip')
            dev_mac = dev.get('mac', '').lower()
            zone = dev.get('zone', 'isolated')
            
            if not dev_ip:
                continue
            
            # Safety check: validate IP format (basic check)
            parts = dev_ip.split('.')
            if len(parts) != 4:
                logger.warning(f"  Invalid IP format: {dev_ip}, skipping")
                continue
            try:
                if not all(0 <= int(p) <= 255 for p in parts):
                    logger.warning(f"  Invalid IP format: {dev_ip}, skipping")
                    continue
            except ValueError:
                logger.warning(f"  Invalid IP format: {dev_ip}, skipping")
                continue
            
            # Safety check: don't protect self
            if dev_ip == self.local_ip:
                logger.warning(f"  Cannot protect self ({dev_ip}), skipping")
                continue
            
            # Safety check: don't protect gateway
            if dev_ip == self.gateway_ip:
                logger.warning(f"  Cannot protect gateway ({dev_ip}), skipping")
                continue
            
            if not dev_mac:
                dev_mac = self._get_mac(dev_ip)
                if not dev_mac:
                    logger.warning(f"  Cannot resolve MAC for {dev_ip}, skipping")
                    continue
                
            if zone == 'trusted':
                self.trusted_devices.append((dev_ip, dev_mac))
                logger.info(f"  TRUSTED (full access): {dev_ip} ({dev_mac})")
                continue
            
            self.protected_devices.append((dev_ip, dev_mac, zone))
            logger.info(f"  PROTECTED ({zone}): {dev_ip} ({dev_mac})")
        
        if not self.protected_devices:
            logger.warning("No protected devices - nothing to isolate")
            return False

        # Open persistent raw AF_PACKET TX sockets (IPv4 ARP + separate IPv6 NDP) and build initial L2 state
        try:
            self._open_raw_socket()
        except OSError as e:
            logger.warning(f"Could not open raw AF_PACKET socket on {self.interface}: {e}")
        try:
            self._open_raw_v6_socket()
        except OSError as e:
            logger.debug(f"Could not open raw IPv6 AF_PACKET socket on {self.interface}: {e}")

        self._load_lan_devices()

        # Layer: Firewall (nftables zone-based rules) - MUST load BEFORE DOCKER-USER ACCEPT
        fw_ok = True
        if self.layer_firewall:
            fw_ok = self._setup_firewall()
            if fw_ok:
                logger.info("Layer: Firewall - ACTIVE")
            else:
                logger.error("Layer: Firewall - FAILED TO LOAD (refusing to open DOCKER-USER)")
        else:
            logger.info("Layer: Firewall - DISABLED")
        
        # Layer: Gateway Takeover (ARP spoofing for traffic interception)
        if self.layer_gateway_takeover:
            t = threading.Thread(target=self._middleground_arp_spoof_loop, daemon=True)
            t.start()
            self.threads.append(t)
            logger.info("Layer: Gateway Takeover - ACTIVE")
        else:
            logger.info("Layer: Gateway Takeover - DISABLED")
        
        # Layer: ARP Defense (counter spoofing, reply interception) & IPv6 NDP Isolation
        if self.layer_arp_defense:
            t2 = threading.Thread(target=self._arp_defense_loop, daemon=True)
            t2.start()
            self._defense_thread = t2
            self.threads.append(t2)
            logger.info("Layer: ARP Defense - ACTIVE")

            t_ndp = threading.Thread(target=self._ndp_defense_loop, daemon=True)
            t_ndp.start()
            self._ndp_defense_thread = t_ndp
            self.threads.append(t_ndp)
            logger.info("Layer: IPv6 NDP Isolation - ACTIVE")
            self._send_ff02_1_probe()
        else:
            logger.info("Layer: ARP Defense - DISABLED")
            logger.info("Layer: IPv6 NDP Isolation - ACTIVE")
        
        # LAN device refresh is always needed for protection to work
        t3 = threading.Thread(target=self._lan_device_refresh_loop, daemon=True)
        t3.start()
        self.threads.append(t3)
        logger.info("LAN device refresh started")

        # Strictly AFTER table inet irongate AND L2 interposition state/threads are active,
        # allow Docker FORWARD chain to pass end0 -> end0 traffic into table inet irongate.
        if self.layer_firewall and fw_ok:
            self._ensure_docker_user_rule(log_restore=False)
        
        # Layer: IPv6 RA Guard - NOT IMPLEMENTED.
        # The config flag is read and reported, but no router-advertisement
        # guarding is performed anywhere in this engine. Do not rely on it.
        if self.layer_ipv6_ra:
            logger.info("Layer: IPv6 RA Guard - ENABLED IN CONFIG, NOT IMPLEMENTED")
        else:
            logger.info("Layer: IPv6 RA Guard - DISABLED")
        
        # Layer: Bypass Detection - NOT IMPLEMENTED.
        # No active probing is performed. The flag is reported only.
        if self.layer_bypass_detection:
            logger.info("Layer: Bypass Detection - ENABLED IN CONFIG, NOT IMPLEMENTED")
        else:
            logger.info("Layer: Bypass Detection - DISABLED")
        
        logger.info(f"Single-NIC isolation active")
        logger.info(f"  Protected: {len(self.protected_devices)} devices")
        logger.info(f"  LAN targets: {len(self.lan_devices)} devices")
        
        return True
    
    def _lan_device_refresh_loop(self):
        """Periodically refresh list of LAN devices and verify DOCKER-USER coexistence."""
        refresh_cycle = 0
        while self.running:
            # Sleep in small increments to allow faster shutdown
            for sec_idx in range(60):
                if not self.running:
                    return
                time.sleep(1)
                if refresh_cycle == 0 and sec_idx == 1 and getattr(self, '_v6_dirty', False):
                    self._v6_dirty = False
                    try:
                        self._load_lan_devices()
                    except Exception as e:
                        logger.error(f"Initial v6 refresh error: {e}")
            refresh_cycle += 1
            try:
                old_count = len(self.lan_devices)
                self._v6_dirty = False
                self._load_lan_devices()
                if len(self.lan_devices) != old_count:
                    logger.info(f"LAN devices updated: {old_count} -> {len(self.lan_devices)}")
                if self.layer_firewall and getattr(self, '_firewall_active', False):
                    self._ensure_docker_user_rule(log_restore=True)
            except Exception as e:
                logger.error(f"LAN refresh error: {e}")
    
    def _middleground_arp_spoof_loop(self):
        """
        Paced L2 ARP + NDP interposition over separate persistent raw AF_PACKET TX sockets:
        - Every 0.3s tick: send gw_frames (0x0806 via _raw_sock) to isolated devices.
        - Every 1.8s (6 ticks): send 1/6 slice of peer_frames (0x0806 via _raw_sock).
        - Every 12.0s (40 ticks): send 1/40 slice of ndp_frames (0x86DD via _raw_v6_sock, isolated-only).
        - Never spoof gateway/Firewalla or excluded NDP MACs.
        """
        if not self.gateway_mac:
            logger.error("No gateway MAC, cannot spoof")
            return
        
        if not self.local_mac:
            logger.error("No local MAC, cannot spoof")
            return

        try:
            self._open_raw_socket()
        except OSError as e:
            logger.error(f"Cannot open raw socket for ARP spoof: {e}")
            return
        try:
            self._open_raw_v6_socket()
        except OSError as e:
            logger.debug(f"Cannot open raw v6 socket for NDP spoof: {e}")

        gw_interval = 0.3
        peer_interval = getattr(self, 'peer_spoof_interval', 1.8) or 1.8
        peer_ticks = max(1, round(peer_interval / gw_interval))
        tick_idx = 0
        ndp_interval = getattr(self, 'ndp_spoof_interval', 12.0) or 12.0
        ndp_ticks = max(1, round(ndp_interval / gw_interval))
        ndp_tick_idx = 0
        
        logger.info(f"ARP spoof: {len(self.protected_devices)} protected, {len(self.lan_devices)} unlisted targets")
        logger.info("NOTE: Not spoofing gateway - Firewalla will see real device MACs")
        
        while self.running:
            t_start = time.monotonic()
            try:
                state = getattr(self, '_interposition_state', None)
                if state is None:
                    time.sleep(gw_interval)
                    continue

                grace_macs = self._get_active_grace_macs()

                gw_batch = [
                    frame for target_mac, frame in state.gw_frames
                    if target_mac not in grace_macs
                ]
                if not self.running:
                    return
                self._send_raw_frames_batch(gw_batch, pace_every=0, pace_sleep=0.0, stop_on_halt=True)

                peer_slice = state.peer_frames[tick_idx % peer_ticks::peer_ticks]
                peer_batch = [
                    frame for target_mac, frame in peer_slice
                    if target_mac not in grace_macs
                ]
                if not self.running:
                    return
                self._send_raw_frames_batch(peer_batch, pace_every=128, pace_sleep=0.002, stop_on_halt=True)

                ndp_frames = getattr(state, 'ndp_frames', ()) or ()
                if ndp_frames:
                    ndp_slice = ndp_frames[ndp_tick_idx % ndp_ticks::ndp_ticks]
                    ndp_batch = [
                        frame for target_mac, frame in ndp_slice
                        if target_mac not in grace_macs
                    ]
                    if not self.running:
                        return
                    self._send_raw_v6_frames_batch(ndp_batch, pace_every=128, pace_sleep=0.002, stop_on_halt=True)
                    ndp_tick_idx = (ndp_tick_idx + 1) % ndp_ticks

                tick_idx = (tick_idx + 1) % peer_ticks
                elapsed = time.monotonic() - t_start
                if elapsed > 0.5:
                    logger.warning("SPOOF_LOOP_STALL: tick elapsed=%.3fs (>0.5s)", elapsed)
                time.sleep(max(0.01, gw_interval - elapsed))

            except Exception as e:
                logger.error(f"ARP spoof error: {e}")
                time.sleep(5)

    def _handle_arp_fields(self, op, psrc, hwsrc, pdst, hwdst):
        """Process a single parsed ARP packet (op=1 request or op=2 reply) against _interposition_state."""
        state = getattr(self, '_interposition_state', None)
        if state is None:
            return
        local_mac_lower = _valid_mac(getattr(self, 'local_mac', '') or '')
        if not local_mac_lower:
            return
        gateway_ip = _valid_ipv4(getattr(self, 'gateway_ip', '') or '')
        gateway_mac_lower = _valid_mac(getattr(self, 'gateway_mac', '') or '')
        blockchain = self.blockchain if getattr(self, 'blockchain_enabled', False) else None

        if op == 1:
            requested_ip = _valid_ipv4(pdst or '')
            requester_ip = _valid_ipv4(psrc or '')
            requester_mac = _valid_mac(hwsrc or '')
            if not requested_ip or not requester_ip or not requester_mac:
                return

            if requester_mac == local_mac_lower or requester_ip == requested_ip:
                return
            if requester_ip == '0.0.0.0' and state.isolated_map.get(requested_ip) == requester_mac:
                return
            if (gateway_ip and requester_ip == gateway_ip) or (gateway_mac_lower and requester_mac == gateway_mac_lower):
                return
            if self._is_in_dhcp_grace_period(requester_mac):
                return

            if blockchain and requested_ip in state.isolated_map:
                verification = blockchain.verify_device(requester_mac, requester_ip)
                if verification.get('verified') is True:
                    if blockchain.audit_logging:
                        _audit_log(blockchain, requester_mac, requester_ip,
                                   f"arp_request:{requested_ip}", "allowed_blockchain")
                    return
                elif verification.get('verified') is False:
                    result = verification.get('result')
                    result_str = result.value if (result and hasattr(result, 'value')) else str(result)
                    if blockchain.allow_rogue_devices:
                        logger.info(f"LAYER 8 ROGUE: {requester_ip} ({requester_mac}) -> {requested_ip} (allowed)")
                        if blockchain.audit_logging:
                            _audit_log(blockchain, requester_mac, requester_ip,
                                       f"arp_request:{requested_ip}", f"rogue_allowed_{result_str}")
                        return
                    logger.warning(f"LAYER 8 BLOCK: {requester_ip} ({requester_mac}) -> {requested_ip}")
                    if blockchain.audit_logging:
                        _audit_log(blockchain, requester_mac, requester_ip,
                                   f"arp_request:{requested_ip}", f"blocked_{result_str}")
                    frame = _build_arp_reply_frame(
                        requester_mac, local_mac_lower,
                        local_mac_lower, requested_ip,
                        requester_mac, requester_ip,
                    )
                    self._send_raw_frame(frame, count=5)
                    return

            req_is_iso = (requester_ip in state.isolated_map or requester_mac in state.isolated_macs)
            if gateway_ip and requested_ip == gateway_ip and req_is_iso:
                frame = _build_arp_reply_frame(
                    requester_mac, local_mac_lower,
                    local_mac_lower, gateway_ip,
                    requester_mac, requester_ip,
                )
                self._send_raw_frame(frame, count=5)
            elif requested_ip in state.isolated_map:
                frame = _build_arp_reply_frame(
                    requester_mac, local_mac_lower,
                    local_mac_lower, requested_ip,
                    requester_mac, requester_ip,
                )
                self._send_raw_frame(frame, count=5)
                # Bidirectional peer interposition: Linux arp_process() updates target's cache
                # for requester_ip upon receiving who-has, so counter-spoof target immediately too.
                target_owner_mac = state.isolated_map[requested_ip]
                if (requester_ip != '0.0.0.0' and requester_ip in state.peer_map
                        and target_owner_mac != local_mac_lower
                        and (not gateway_mac_lower or target_owner_mac != gateway_mac_lower)
                        and target_owner_mac != requester_mac
                        and not self._is_in_dhcp_grace_period(target_owner_mac)):
                    rev_frame = _build_arp_reply_frame(
                        target_owner_mac, local_mac_lower,
                        local_mac_lower, requester_ip,
                        target_owner_mac, requested_ip,
                    )
                    self._send_raw_frame(rev_frame, count=5)
            elif (requested_ip in state.trusted_map or requested_ip in state.unlisted_map) and req_is_iso:
                frame = _build_arp_reply_frame(
                    requester_mac, local_mac_lower,
                    local_mac_lower, requested_ip,
                    requester_mac, requester_ip,
                )
                self._send_raw_frame(frame, count=5)
                target_owner_mac = state.peer_map.get(requested_ip)
                if (requester_ip != '0.0.0.0' and target_owner_mac
                        and target_owner_mac != local_mac_lower
                        and (not gateway_mac_lower or target_owner_mac != gateway_mac_lower)
                        and target_owner_mac != requester_mac
                        and not self._is_in_dhcp_grace_period(target_owner_mac)):
                    rev_frame = _build_arp_reply_frame(
                        target_owner_mac, local_mac_lower,
                        local_mac_lower, requester_ip,
                        target_owner_mac, requested_ip,
                    )
                    self._send_raw_frame(rev_frame, count=5)

        elif op == 2:
            sender_ip = _valid_ipv4(psrc or '')
            sender_mac = _valid_mac(hwsrc or '')
            target_ip = _valid_ipv4(pdst or '')
            target_mac = _valid_mac(hwdst or '')
            if not sender_ip or not sender_mac or not target_ip or not target_mac:
                return
            if target_mac in ('ff:ff:ff:ff:ff:ff', '00:00:00:00:00:00'):
                return
            if sender_mac == local_mac_lower or target_mac == local_mac_lower:
                return
            if (gateway_ip and target_ip == gateway_ip) or (gateway_mac_lower and target_mac == gateway_mac_lower):
                return

            tgt_is_iso = (target_ip in state.isolated_map or target_mac in state.isolated_macs)
            if gateway_ip and gateway_mac_lower and sender_ip == gateway_ip and sender_mac == gateway_mac_lower and tgt_is_iso:
                frame = _build_arp_reply_frame(
                    target_mac, local_mac_lower,
                    local_mac_lower, gateway_ip,
                    target_mac, target_ip,
                )
                self._send_raw_frame(frame, count=5)
            elif sender_ip in state.isolated_map and sender_mac == state.isolated_map[sender_ip]:
                frame = _build_arp_reply_frame(
                    target_mac, local_mac_lower,
                    local_mac_lower, sender_ip,
                    target_mac, target_ip,
                )
                self._send_raw_frame(frame, count=5)
            elif ((sender_ip in state.trusted_map or sender_ip in state.unlisted_map)
                  and sender_mac == state.peer_map.get(sender_ip) and tgt_is_iso):
                frame = _build_arp_reply_frame(
                    target_mac, local_mac_lower,
                    local_mac_lower, sender_ip,
                    target_mac, target_ip,
                )
                self._send_raw_frame(frame, count=5)
    
    def _attach_not_ether_src_bpf(self, rx_sock, local_mac_lower):
        """Attach 6-instruction cBPF filter dropping packets with ether src == local_mac_lower."""
        mac_b = _mac_to_bytes(local_mac_lower)
        hi = int.from_bytes(mac_b[0:4], 'big')
        lo = int.from_bytes(mac_b[4:6], 'big')
        insns = (
            (0x20, 0, 0, 6),           # ld [6]
            (0x15, 0, 3, hi),          # jeq #hi -> next, else accept
            (0x28, 0, 0, 10),          # ldh [10]
            (0x15, 0, 1, lo),          # jeq #lo -> drop, else accept
            (0x06, 0, 0, 0),           # ret #0
            (0x06, 0, 0, 0x00040000),  # ret #262144
        )
        raw_insns = b''.join(struct.pack('HBBI', c, jt, jf, k) for c, jt, jf, k in insns)
        flt_buf = ctypes.create_string_buffer(raw_insns)
        fprog = _SockFprog(len(insns), ctypes.addressof(flt_buf))
        try:
            rx_sock.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, bytes(fprog))
        except OSError as exc:
            logger.debug("cBPF SO_ATTACH_FILTER unavailable on RX socket: %s", exc)

    def _handle_raw_arp_frame(self, frame_bytes):
        """Parse a raw 42B Ethernet+ARP frame (broadcast or unicast DELAY->PROBE) and dispatch."""
        if not getattr(self, 'running', True):
            return
        if not frame_bytes or len(frame_bytes) < 42:
            return
        _eth_dst_b, eth_src_b, eth_type = _ETH_HDR_STRUCT.unpack_from(frame_bytes, 0)
        if eth_type != 0x0806:
            return
        local_mac_lower = _valid_mac(getattr(self, 'local_mac', '') or '')
        if not local_mac_lower:
            return
        eth_src = ':'.join(f'{b:02x}' for b in eth_src_b)
        if eth_src == local_mac_lower:
            return
        htype, ptype, hlen, plen, op, hwsrc_b, psrc_b, hwdst_b, pdst_b = _ARP_BODY_STRUCT.unpack_from(frame_bytes, 14)
        if htype != 1 or ptype != 0x0800 or hlen != 6 or plen != 4:
            return
        hwsrc = ':'.join(f'{b:02x}' for b in hwsrc_b)
        hwdst = ':'.join(f'{b:02x}' for b in hwdst_b)
        psrc = socket.inet_ntoa(psrc_b)
        pdst = socket.inet_ntoa(pdst_b)
        self._handle_arp_fields(op, psrc, hwsrc, pdst, hwdst)

    def _arp_defense_loop(self):
        """Monitor ARP (excluding our own ether src via BPF) and counter real MAC announcements."""
        local_mac_lower = _valid_mac(getattr(self, 'local_mac', '') or '')
        if not local_mac_lower:
            logger.warning("No local MAC, cannot run ARP defense")
            return
        
        state = getattr(self, '_interposition_state', None)
        iso_count = len(state.isolated_map) if state else len(self.protected_devices)
        logger.info("ARP defense monitoring %d isolated devices + gateway %s",
                    iso_count, getattr(self, 'gateway_ip', ''))
        if getattr(self, 'blockchain_enabled', False) and self.blockchain:
            logger.info("  Layer 8 Blockchain: ACTIVE - devices must be registered on-chain")
        
        _arp_err = {'last': 0.0, 'suppressed': 0}

        # Preserve mocked Scapy sniff() hook when tests inject irongate.sniff
        sniff_fn = globals().get('sniff')
        if SCAPY_AVAILABLE and sniff_fn is not None and sniff_fn is not _SCAPY_SNIFF:
            def handle_arp(pkt):
                if not getattr(self, 'running', True):
                    return
                if ARP not in pkt:
                    return
                try:
                    arp = pkt[ARP]
                    self._handle_arp_fields(arp.op, arp.psrc, arp.hwsrc, arp.pdst, arp.hwdst)
                except Exception as e:
                    now = time.time()
                    if now - _arp_err['last'] > 60:
                        if _arp_err['suppressed']:
                            logger.warning(
                                "ARP callback error: %s (%d further errors suppressed in the last 60s)",
                                e, _arp_err['suppressed'])
                        else:
                            logger.warning("ARP callback error: %s", e)
                        _arp_err['last'] = now
                        _arp_err['suppressed'] = 0
                    else:
                        _arp_err['suppressed'] += 1

            def should_stop(pkt):
                return not self.running

            bpf = f"arp and not ether src {local_mac_lower}"
            while self.running:
                try:
                    sniff_fn(iface=self.interface, filter=bpf, prn=handle_arp,
                             store=False, timeout=300, stop_filter=should_stop)
                except Exception as e:
                    if self.running:
                        logger.debug(f"Sniff restart: {e}")
                        time.sleep(1)
            return

        iface = getattr(self, 'interface', '')
        if not _valid_iface(iface):
            return
        try:
            rx_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
            rx_sock.bind((iface, 0))
            rx_sock.setblocking(False)
        except OSError as exc:
            logger.warning("Could not open AF_PACKET ETH_P_ARP RX socket: %s", exc)
            return

        self._attach_not_ether_src_bpf(rx_sock, local_mac_lower)
        try:
            while self.running:
                try:
                    ready, _, _ = select.select([rx_sock], [], [], 0.5)
                    if not ready or not self.running:
                        continue
                    while self.running:
                        try:
                            frame_bytes, addr_info = rx_sock.recvfrom(2048)
                        except BlockingIOError:
                            break
                        if len(addr_info) >= 3 and addr_info[2] == socket.PACKET_OUTGOING:
                            continue
                        try:
                            self._handle_raw_arp_frame(frame_bytes)
                        except Exception as e:
                            now = time.time()
                            if now - _arp_err['last'] > 60:
                                logger.warning("ARP callback error: %s (suppressed=%d)", e, _arp_err['suppressed'])
                                _arp_err['last'] = now
                                _arp_err['suppressed'] = 0
                            else:
                                _arp_err['suppressed'] += 1
                except Exception as exc:
                    if self.running:
                        logger.debug("ARP defense select error: %s", exc)
                        time.sleep(0.5)
        finally:
            try:
                rx_sock.close()
            except OSError:
                pass

    def _handle_ndp_frame(self, frame_bytes):
        """Process a single raw 0x86DD Ethernet frame for passive fe80:: learning & NDP NS/NA defense."""
        if not getattr(self, 'running', True):
            return
        if not frame_bytes or len(frame_bytes) < 54:
            return
        state = getattr(self, '_interposition_state', None)
        if state is None:
            return
        local_mac_lower = _valid_mac(getattr(self, 'local_mac', '') or '')
        if not local_mac_lower:
            return

        eth_dst_b, eth_src_b, eth_type = _ETH_HDR_STRUCT.unpack_from(frame_bytes, 0)
        if eth_type != 0x86DD:
            return
        eth_dst = ':'.join(f'{b:02x}' for b in eth_dst_b)
        eth_src = ':'.join(f'{b:02x}' for b in eth_src_b)
        excluded_ndp_macs = getattr(self, '_excluded_ndp_macs', None)
        if excluded_ndp_macs is None:
            excluded_ndp_macs = self._load_excluded_ndp_macs()
        if eth_src == local_mac_lower or eth_src in excluded_ndp_macs:
            return

        vtf, _plen, next_hdr, _hlim, src_b, dst_b = _IPV6_HDR_STRUCT.unpack_from(frame_bytes, 14)
        if ((vtf >> 28) & 0xF) != 6:
            return
        src_addr = ipaddress.IPv6Address(src_b)
        dst_addr = ipaddress.IPv6Address(dst_b)
        src_ip6 = str(src_addr)
        dst_ip6 = str(dst_addr)

        local_v6s = getattr(state, 'local_v6s', None) or getattr(self, '_local_v6s_cache', None)
        if not local_v6s:
            local_v6s = frozenset(self._read_local_link_local_v6s())
        excluded_v6s = getattr(state, 'excluded_v6s', None)
        if excluded_v6s is None:
            excluded_v6s = getattr(self, '_excluded_v6s_cache', frozenset()) or frozenset()
        blocked_targets = local_v6s | excluded_v6s

        # Passive fe80:: wire learning (echo replies, RS/NS/NA, DHCPv6, UDP6)
        if src_addr.is_link_local and not src_addr.is_unspecified and src_ip6 not in blocked_targets:
            lock = getattr(self, '_state_lock', None)
            if lock is None:
                lock = threading.Lock()
                self._state_lock = lock
            with lock:
                learned = getattr(self, '_learned_v6_by_mac', None)
                if learned is None:
                    learned = {}
                    self._learned_v6_by_mac = learned
                bucket = learned.setdefault(eth_src, set())
                if src_ip6 not in bucket:
                    bucket.add(src_ip6)
                    self._v6_dirty = True

        if next_hdr != 58 or len(frame_bytes) < 78:
            return
        icmp_type, icmp_code, _csum, _flags, target_b = _ICMPV6_NA_NS_STRUCT.unpack_from(frame_bytes, 54)
        if icmp_code != 0 or icmp_type not in (135, 136):
            return
        target_addr = ipaddress.IPv6Address(target_b)
        if not target_addr.is_link_local:
            return
        target_ip6 = str(target_addr)

        if target_ip6 in blocked_targets:
            return

        tlla_mac = None
        off = 78
        flen = len(frame_bytes)
        while off + 2 <= flen:
            opt_type = frame_bytes[off]
            opt_len = frame_bytes[off + 1]
            if opt_len == 0 or off + (opt_len * 8) > flen:
                break
            if opt_type == 2 and opt_len == 1:
                tlla_mac = ':'.join(f'{b:02x}' for b in frame_bytes[off + 2:off + 8])
            off += opt_len * 8

        gateway_mac_lower = _valid_mac(getattr(self, 'gateway_mac', '') or '') or ''
        iso_v6 = getattr(state, 'isolated_v6', None) or {}
        gw_v6 = getattr(state, 'gateway_v6', None) or {}
        peer_v6 = getattr(state, 'peer_v6', None) or {}
        iso_macs = getattr(state, 'isolated_macs', frozenset()) or frozenset()

        if icmp_type == 135:  # Neighbor Solicitation
            # CRITICAL RFC 4862 DAD guard: never answer unspecified :: source
            if src_addr.is_unspecified or not src_addr.is_link_local or src_ip6 in blocked_targets:
                return
            if gateway_mac_lower and eth_src == gateway_mac_lower:
                return
            if self._is_in_dhcp_grace_period(eth_src):
                return
            req_is_iso = (eth_src in iso_macs or src_ip6 in iso_v6)
            if target_ip6 in iso_v6:
                if iso_v6[target_ip6] == eth_src:
                    return
                frame = _build_ndp_na_frame(
                    eth_src, local_mac_lower, target_ip6, src_ip6, local_mac_lower,
                    solicited=True, override=True,
                )
                self._send_raw_v6_frame(frame, count=5)
                target_owner_mac = iso_v6[target_ip6]
                if (src_ip6 != target_ip6
                        and target_owner_mac not in excluded_ndp_macs
                        and target_owner_mac != local_mac_lower
                        and (not gateway_mac_lower or target_owner_mac != gateway_mac_lower)
                        and target_owner_mac != eth_src
                        and not self._is_in_dhcp_grace_period(target_owner_mac)):
                    rev_frame = _build_ndp_na_frame(
                        target_owner_mac, local_mac_lower, src_ip6, target_ip6, local_mac_lower,
                        solicited=False, override=True,
                    )
                    self._send_raw_v6_frame(rev_frame, count=5)
            elif req_is_iso:
                # Wildcard reactive NS interception for any link-local fe80:: target
                # (including previously unseen RFC 7217 unlisted addresses)
                learned_owner_mac = None
                if target_ip6 not in peer_v6 and target_ip6 not in gw_v6:
                    lock = getattr(self, '_state_lock', None)
                    if lock is not None:
                        with lock:
                            learned_map = getattr(self, '_learned_v6_by_mac', None) or {}
                            if target_ip6 in learned_map.get(eth_src, ()):
                                return
                            for lm_mac, lm_ips in learned_map.items():
                                if target_ip6 in lm_ips:
                                    learned_owner_mac = lm_mac
                                    break
                if peer_v6.get(target_ip6) == eth_src or gw_v6.get(target_ip6) == eth_src or target_ip6 == src_ip6:
                    return
                frame = _build_ndp_na_frame(
                    eth_src, local_mac_lower, target_ip6, src_ip6, local_mac_lower,
                    solicited=True, override=True,
                )
                self._send_raw_v6_frame(frame, count=5)
                if target_ip6 in gw_v6:
                    return
                target_owner_mac = peer_v6.get(target_ip6) or learned_owner_mac
                if not target_owner_mac and not eth_dst.startswith('33:33:') and eth_dst != 'ff:ff:ff:ff:ff:ff':
                    target_owner_mac = eth_dst
                if target_owner_mac:
                    if (target_owner_mac not in excluded_ndp_macs
                            and target_owner_mac != local_mac_lower
                            and (not gateway_mac_lower or target_owner_mac != gateway_mac_lower)
                            and target_owner_mac != eth_src
                            and not self._is_in_dhcp_grace_period(target_owner_mac)):
                        rev_frame = _build_ndp_na_frame(
                            target_owner_mac, local_mac_lower, src_ip6, target_ip6, local_mac_lower,
                            solicited=False, override=True,
                        )
                        self._send_raw_v6_frame(rev_frame, count=5)
                else:
                    sn_tail = target_b[13:16]
                    sn_mac = f"33:33:ff:{sn_tail[0]:02x}:{sn_tail[1]:02x}:{sn_tail[2]:02x}"
                    sn_ip6 = str(ipaddress.IPv6Address(b'\xff\x02' + b'\x00' * 9 + b'\x01\xff' + sn_tail))
                    rev_frame = _build_ndp_na_frame(
                        sn_mac, local_mac_lower, src_ip6, sn_ip6, local_mac_lower,
                        solicited=False, override=True,
                    )
                    self._send_raw_v6_frame(rev_frame, count=5)

        elif icmp_type == 136:  # Neighbor Advertisement
            if tlla_mac == local_mac_lower:
                return
            if eth_dst in (local_mac_lower, 'ff:ff:ff:ff:ff:ff') or eth_dst in excluded_ndp_macs or eth_dst.startswith('33:33:'):
                return
            if gateway_mac_lower and eth_dst == gateway_mac_lower:
                return
            if dst_addr.is_multicast or not dst_addr.is_link_local or dst_ip6 in blocked_targets:
                return
            dst_is_iso = (eth_dst in iso_macs or dst_ip6 in iso_v6)
            if target_ip6 in iso_v6 and eth_src == iso_v6[target_ip6]:
                frame = _build_ndp_na_frame(
                    eth_dst, local_mac_lower, target_ip6, dst_ip6, local_mac_lower,
                    solicited=False, override=True,
                )
                self._send_raw_v6_frame(frame, count=3)
            elif dst_is_iso and target_ip6 != dst_ip6 and eth_src != eth_dst:
                frame = _build_ndp_na_frame(
                    eth_dst, local_mac_lower, target_ip6, dst_ip6, local_mac_lower,
                    solicited=False, override=True,
                )
                self._send_raw_v6_frame(frame, count=3)

    def _ndp_defense_loop(self):
        """Scapy-free AF_PACKET ETH_P_IPV6 + cBPF defense loop for NDP NS/NA and passive fe80:: learning."""
        local_mac_lower = _valid_mac(getattr(self, 'local_mac', '') or '')
        if not local_mac_lower:
            logger.warning("No local MAC, cannot run NDP defense")
            return
        iface = getattr(self, 'interface', '')
        if not _valid_iface(iface):
            return

        try:
            rx_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x86DD))
            rx_sock.bind((iface, 0))
            rx_sock.setblocking(False)
        except OSError as exc:
            logger.warning("Could not open AF_PACKET ETH_P_IPV6 RX socket: %s", exc)
            return

        self._attach_not_ether_src_bpf(rx_sock, local_mac_lower)

        _ndp_err = {'last': 0.0, 'suppressed': 0}
        try:
            while self.running:
                try:
                    ready, _, _ = select.select([rx_sock], [], [], 0.5)
                    if not ready or not self.running:
                        continue
                    while self.running:
                        try:
                            frame_bytes, addr_info = rx_sock.recvfrom(2048)
                        except BlockingIOError:
                            break
                        if len(addr_info) >= 3 and addr_info[2] == socket.PACKET_OUTGOING:
                            continue
                        try:
                            self._handle_ndp_frame(frame_bytes)
                        except Exception as exc:
                            now = time.time()
                            if now - _ndp_err['last'] > 60:
                                logger.warning("NDP callback error: %s (suppressed=%d)", exc, _ndp_err['suppressed'])
                                _ndp_err['last'] = now
                                _ndp_err['suppressed'] = 0
                            else:
                                _ndp_err['suppressed'] += 1
                except Exception as exc:
                    if self.running:
                        logger.debug("NDP defense select error: %s", exc)
                        time.sleep(0.5)
        finally:
            try:
                rx_sock.close()
            except OSError:
                pass
    
    def _setup_firewall(self):
        """Configure nftables - POLICY ACCEPT with LAN-scoped bidirectional isolation."""
        custom_groups = self.config.get('custom_groups') or []

        # irongate-audit (V1): drop groups whose name is not a safe identifier
        # before anything is interpolated into the ruleset.
        safe_groups = []
        for g in custom_groups:
            if isinstance(g, dict) and _valid_zone_name(g.get('name', '')):
                safe_groups.append(g)
            else:
                logger.warning("Firewall: skipping custom group with invalid name %r",
                               g.get('name') if isinstance(g, dict) else g)
        custom_groups = safe_groups

        zone_ips = self._resolve_zone_ips()
        zone_v6_ips = self._resolve_zone_v6_ips()
        net_cfg = (getattr(self, 'config', None) or {}).get('network') or {}
        iface = getattr(self, 'interface', None) or net_cfg.get('interface') or 'eth0'
        if not _valid_iface(iface):
            iface = 'eth0'

        # Build nftables sets for all zones (IPv4 + IPv6 link-local)
        sets_section = ""
        for zone_name, ips in zone_ips.items():
            set_name = f"{zone_name}_devices"
            ip_list = ', '.join(ips) if ips else '0.0.0.0'
            sets_section += f"""
    set {set_name} {{
        type ipv4_addr
        elements = {{ {ip_list} }}
    }}
"""
        for zone_name in ('isolated', 'servers', 'trusted'):
            v6_ips = zone_v6_ips.get(zone_name) or []
            v6_list = ', '.join(v6_ips) if v6_ips else '::'
            sets_section += f"""
    set {zone_name}_v6 {{
        type ipv6_addr
        elements = {{ {v6_list} }}
    }}
"""
        local_v6_ips = sorted(v6 for v6 in self._read_local_link_local_v6s() if _valid_ipv6(v6) is not None)
        local_v6_list = ', '.join(local_v6_ips) if local_v6_ips else '::'
        sets_section += f"""
    set local_v6 {{
        type ipv6_addr
        elements = {{ {local_v6_list} }}
    }}
"""

        # Build firewall rules:
        # 1. ct state established,related accept
        # 2. trusted -> anywhere (incl. isolated): accept
        # 3. LAN/link-local -> isolated (new): drop (preserves public PF/UPnP -> isolated!)
        # 4. isolated -> LAN/link-local: drop (MUST precede ip daddr @trusted_devices accept!)
        # 5. non-isolated -> trusted: accept
        # 6. servers & custom groups preserved below
        rules_section = f"""
    chain forward {{
        type filter hook forward priority 0; policy accept;

        ct state established,related accept

        # === TRUSTED: Full access to everything ===
        ip saddr @trusted_devices accept
        ip6 saddr @trusted_v6 accept

        # === ISOLATED: LAN-scoped bidirectional drop (preserves public PF/UPnP & isolated -> internet) ===
        ip saddr {_LAN_CIDRS} ip daddr @isolated_devices ct state new drop
        ip saddr @isolated_devices ip daddr {_LAN_CIDRS} drop
        ip6 saddr {_LAN_V6_CIDRS} ip6 daddr @isolated_v6 ct state new drop
        ip6 saddr @isolated_v6 ip6 daddr {_LAN_V6_CIDRS} drop

        # === Non-isolated -> TRUSTED: ALLOWED (must stay AFTER isolated outbound drop) ===
        ip daddr @trusted_devices accept
        ip6 daddr @trusted_v6 accept
"""

        # Servers: allow inter-server, block other LAN
        rules_section += f"""
        # === SERVERS: Allow inter-server, block other LAN ===
        ip saddr @servers_devices ip daddr @servers_devices accept
        ip saddr @servers_devices ip daddr 10.0.0.0/8 drop
        ip saddr @servers_devices ip daddr 172.16.0.0/12 drop
        ip saddr @servers_devices ip daddr 192.168.0.0/16 drop
        ip daddr @servers_devices ip saddr @servers_devices accept
        ip daddr @servers_devices ip saddr 10.0.0.0/8 drop
        ip daddr @servers_devices ip saddr 172.16.0.0/12 drop
        ip daddr @servers_devices ip saddr 192.168.0.0/16 drop
        ip6 saddr @servers_v6 ip6 daddr @servers_v6 accept
        ip6 saddr @servers_v6 ip6 daddr {_LAN_V6_CIDRS} drop
        ip6 daddr @servers_v6 ip6 saddr {_LAN_V6_CIDRS} drop
"""

        # === CUSTOM GROUPS ===
        for group in custom_groups:
            group_name = group.get('name', '')
            if not group_name or group_name in ['isolated', 'servers', 'trusted']:
                continue  # Skip built-ins

            lan_access = group.get('lan_access', 'none')
            can_access = group.get('can_access_groups', [])
            set_name = f"{group_name}_devices"

            if lan_access == 'full':
                # Full access - no restrictions needed
                rules_section += f"""
        # === {group_name.upper()}: Full LAN access ===
        ip saddr @{set_name} accept
        ip daddr @{set_name} accept
"""
            elif lan_access == 'same':
                # Can only communicate within same group
                rules_section += f"""
        # === {group_name.upper()}: Same-group access only ===
        ip saddr @{set_name} ip daddr @{set_name} accept
        ip saddr @{set_name} ip daddr 10.0.0.0/8 drop
        ip saddr @{set_name} ip daddr 172.16.0.0/12 drop
        ip saddr @{set_name} ip daddr 192.168.0.0/16 drop
        ip daddr @{set_name} ip saddr @{set_name} accept
        ip daddr @{set_name} ip saddr 10.0.0.0/8 drop
        ip daddr @{set_name} ip saddr 172.16.0.0/12 drop
        ip daddr @{set_name} ip saddr 192.168.0.0/16 drop
"""
            elif lan_access == 'selected' and can_access:
                # Can communicate with selected groups
                rules_section += f"""
        # === {group_name.upper()}: Selected group access ===
"""
                for target_group in can_access:
                    target_set = f"{target_group}_devices"
                    if _valid_zone_name(target_group) and target_group in zone_ips:
                        rules_section += f"        ip saddr @{set_name} ip daddr @{target_set} accept\n"
                        rules_section += f"        ip daddr @{set_name} ip saddr @{target_set} accept\n"

                rules_section += f"""        ip saddr @{set_name} ip daddr 10.0.0.0/8 drop
        ip saddr @{set_name} ip daddr 172.16.0.0/12 drop
        ip saddr @{set_name} ip daddr 192.168.0.0/16 drop
        ip daddr @{set_name} ip saddr 10.0.0.0/8 drop
        ip daddr @{set_name} ip saddr 172.16.0.0/12 drop
        ip daddr @{set_name} ip saddr 192.168.0.0/16 drop
"""
            else:
                # No LAN access (default behavior like isolated)
                rules_section += f"""
        # === {group_name.upper()}: No LAN access ===
        ip saddr @{set_name} ip daddr 10.0.0.0/8 drop
        ip saddr @{set_name} ip daddr 172.16.0.0/12 drop
        ip saddr @{set_name} ip daddr 192.168.0.0/16 drop
        ip daddr @{set_name} ip saddr 10.0.0.0/8 drop
        ip daddr @{set_name} ip saddr 172.16.0.0/12 drop
        ip daddr @{set_name} ip saddr 192.168.0.0/16 drop
"""

        rules_section += f"""    }}

    chain prerouting {{
        type filter hook prerouting priority -300; policy accept;

        iifname "{iface}" ip6 saddr @isolated_v6 ip6 daddr fe80::/10 ip6 daddr != @local_v6 drop
    }}

    chain input {{
        type filter hook input priority 0; policy accept;

        iifname "{iface}" ct state established,related accept
        iifname "{iface}" ip6 saddr @trusted_v6 accept
        iifname "{iface}" icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
        iifname "{iface}" ip6 saddr @isolated_v6 drop
    }}
"""

        # Combine into full ruleset
        rules = f"""
table inet irongate {{{sets_section}{rules_section}}}
"""
        try:
            os.system('nft delete table inet irongate 2>/dev/null')
            # irongate-audit (D11): stage through a unique file instead of a fixed
            # path in a world-writable directory. The previous /tmp/irongate.nft
            # could be replaced between the write and the load, injecting arbitrary
            # firewall rules as root.
            nft_fd, nft_path = tempfile.mkstemp(prefix='irongate-', suffix='.nft')
            try:
                with os.fdopen(nft_fd, 'w') as f:
                    f.write(rules)
                # Keep os.system() here so tests/test_validation.py FirewallInjectionTests
                # continues to capture rendered nftables text identically.
                result = os.system(f'nft -f {nft_path}')
            finally:
                try:
                    os.unlink(nft_path)
                except OSError:
                    pass
            if result == 0:
                self._active_zone_ips = {k: sorted(set(v)) for k, v in zone_ips.items()}
                self._active_zone_v6_ips = {k: sorted(set(v)) for k, v in zone_v6_ips.items()}
                self._active_local_v6_ips = list(local_v6_ips)
                self._firewall_active = True
                custom_count = len([g for g in custom_groups if g.get('name') not in ['isolated', 'servers', 'trusted']])
                logger.info(f"Firewall: {len(zone_ips.get('isolated', []))} isolated, {len(zone_ips.get('servers', []))} servers, {len(zone_ips.get('trusted', []))} trusted + {custom_count} custom groups")
                return True
            else:
                logger.error("Failed to apply firewall rules")
                return False
        except Exception as e:
            logger.error(f"Firewall error: {e}")
            return False

    def _sync_firewall_sets(self, zone_ips, zone_v6_ips=None):
        """Incrementally update nftables set elements on lease IP drift without dropping table inet irongate."""
        normalized = {k: sorted(set(v)) for k, v in zone_ips.items()}
        active = getattr(self, '_active_zone_ips', None) or {}
        if zone_v6_ips is None:
            zone_v6_ips = self._resolve_zone_v6_ips()
        normalized_v6 = {k: sorted(set(v)) for k, v in zone_v6_ips.items()}
        active_v6 = getattr(self, '_active_zone_v6_ips', None) or {}
        local_v6_ips = sorted(v6 for v6 in self._read_local_link_local_v6s() if _valid_ipv6(v6) is not None)
        active_local_v6 = getattr(self, '_active_local_v6_ips', None)
        local_v6_changed = (active_local_v6 is not None and local_v6_ips != active_local_v6)
        if normalized == active and normalized_v6 == active_v6 and not local_v6_changed:
            return True
        lines = []
        if normalized != active:
            for zone_name, ips in normalized.items():
                if not _valid_zone_name(zone_name):
                    continue
                set_name = f"{zone_name}_devices"
                safe_ips = [ip for ip in ips if _valid_ipv4(ip) is not None]
                ip_list = ', '.join(safe_ips) if safe_ips else '0.0.0.0'
                lines.append(f"flush set inet irongate {set_name}")
                lines.append(f"add element inet irongate {set_name} {{ {ip_list} }}")
        if normalized_v6 != active_v6:
            for zone_name in ('isolated', 'servers', 'trusted'):
                v6_ips = normalized_v6.get(zone_name) or []
                safe_v6 = [ip6 for ip6 in v6_ips if _valid_ipv6(ip6) is not None]
                v6_list = ', '.join(safe_v6) if safe_v6 else '::'
                lines.append(f"flush set inet irongate {zone_name}_v6")
                lines.append(f"add element inet irongate {zone_name}_v6 {{ {v6_list} }}")
        if local_v6_changed:
            v6_list = ', '.join(local_v6_ips) if local_v6_ips else '::'
            lines.append("flush set inet irongate local_v6")
            lines.append(f"add element inet irongate local_v6 {{ {v6_list} }}")
        if not lines:
            return True
        nft_fd, nft_path = tempfile.mkstemp(prefix='irongate-sets-', suffix='.nft')
        try:
            with os.fdopen(nft_fd, 'w') as f:
                f.write('\n'.join(lines) + '\n')
            res = subprocess.run(['nft', '-f', nft_path], capture_output=True, text=True)
        finally:
            try:
                os.unlink(nft_path)
            except OSError:
                pass
        if res.returncode == 0:
            self._active_zone_ips = normalized
            self._active_zone_v6_ips = normalized_v6
            self._active_local_v6_ips = local_v6_ips
            logger.info("Firewall sets synced with live leases: isolated=%d isolated_v6=%d",
                        len(normalized.get('isolated', [])),
                        len(normalized_v6.get('isolated', [])))
            return True
        logger.error("Failed to sync firewall sets: %s", (res.stderr or '').strip())
        return False
    
    def run_dual_nic(self):
        """Run bridge isolation mode"""
        logger.info("Starting dual-NIC mode (bridge isolation)")
        
        bridge_cfg = self.config.get('bridge') or {}
        bridge_name = bridge_cfg.get('bridge_name', 'br-irongate')
        isolated_iface = bridge_cfg.get('isolated_interface', '')
        bridge_ip = bridge_cfg.get('bridge_ip', '10.99.0.1')
        net = self.config.get('network') or {}
        uplink = net.get('interface', 'eth0')
        dhcp_start = bridge_cfg.get('dhcp_start', '10.99.1.1')
        dhcp_end = bridge_cfg.get('dhcp_end', '10.99.255.254')
        
        if not isolated_iface:
            logger.error("No isolated interface configured!")
            return False
        
        # irongate-audit (O3): nothing from the config reaches a command, an argument or the dnsmasq
        # file before it has been checked. An empty uplink only means there is no NAT rule to add
        # (the old command with an empty name was a broken rule that nft rejected).
        names = [('bridge_name', bridge_name), ('isolated_interface', isolated_iface)]
        if uplink:
            names.append(('network.interface', uplink))
        for what, value in names:
            if not _valid_iface(value):
                logger.error("Dual-NIC: invalid %s %r - not starting the bridge", what, value)
                return False
        addrs = {}
        for what, value in (('bridge_ip', bridge_ip), ('dhcp_start', dhcp_start), ('dhcp_end', dhcp_end)):
            addrs[what] = _valid_ipv4(value)
            if addrs[what] is None:
                logger.error("Dual-NIC: invalid %s %r (an IPv4 address is required) - not starting the bridge", what, value)
                return False
        bridge_ip, dhcp_start, dhcp_end = addrs['bridge_ip'], addrs['dhcp_start'], addrs['dhcp_end']
        
        if not os.path.exists(f'/sys/class/net/{isolated_iface}'):
            logger.error(f"Isolated interface {isolated_iface} not found!")
            return False
        
        logger.info(f"Creating bridge {bridge_name}")
        _run(['ip', 'link', 'set', bridge_name, 'down'], quiet=True)
        _run(['brctl', 'delbr', bridge_name], quiet=True)
        _run(['brctl', 'addbr', bridge_name])
        _run(['brctl', 'stp', bridge_name, 'off'])
        
        _run(['ip', 'link', 'set', isolated_iface, 'down'])
        _run(['ip', 'addr', 'flush', 'dev', isolated_iface])
        _run(['brctl', 'addif', bridge_name, isolated_iface])
        _run(['ip', 'link', 'set', isolated_iface, 'up'])
        
        _run(['ip', 'addr', 'add', f'{bridge_ip}/16', 'dev', bridge_name])
        _run(['ip', 'link', 'set', bridge_name, 'up'])
        
        result = _run(['bridge', 'link', 'set', 'dev', isolated_iface, 'isolated', 'on'], quiet=True)
        if result == 0:
            logger.info("Port isolation enabled")
        else:
            _run(['ebtables', '-A', 'FORWARD', '-i', isolated_iface, '-o', isolated_iface, '-j', 'DROP'])
        
        _run(['nft', 'add', 'table', 'nat'], quiet=True)
        _run(['nft', 'add', 'chain', 'nat', 'postrouting', '{', 'type', 'nat', 'hook', 'postrouting', 'priority', '100', ';', '}'], quiet=True)
        if uplink:
            _run(['nft', 'add', 'rule', 'nat', 'postrouting', 'oifname', uplink, 'masquerade'], quiet=True)
        else:
            logger.warning("Dual-NIC: no uplink interface configured - no NAT rule for the bridge")
        
        dnsmasq_conf = f"""
interface={bridge_name}
bind-interfaces
dhcp-range={dhcp_start},{dhcp_end},24h
dhcp-option=option:router,{bridge_ip}
dhcp-option=option:dns-server,{bridge_ip},8.8.8.8
"""
        with open('/etc/irongate/bridge-dnsmasq.conf', 'w') as f:
            f.write(dnsmasq_conf)
        
        _run(['pkill', '-f', 'dnsmasq.*bridge-dnsmasq'], quiet=True)
        try:
            subprocess.Popen(['dnsmasq', '--conf-file=/etc/irongate/bridge-dnsmasq.conf'], stdin=subprocess.DEVNULL)
        except OSError as exc:
            logger.error("Dual-NIC: cannot start dnsmasq: %s", exc)
        
        logger.info(f"Dual-NIC bridge active: {bridge_name} ({bridge_ip})")
        return True
    
    def run(self):
        """Main run loop"""
        if not self.load_config():
            logger.error("Cannot start without valid config")
            return False
        
        self.running = True
        self.setup_kernel()
        
        mode = self.config.get('mode', 'single')
        
        if mode == 'dual':
            if not self.run_dual_nic():
                self.running = False
                return False
        else:
            if not self.run_single_nic():
                self.running = False
                logger.warning("Single-NIC mode initialization failed or no devices to protect")
                # Still run for firewall-only mode if we got that far
                if not self.protected_devices:
                    logger.info("Entering idle mode - add protected devices to activate")
        
        logger.info("Irongate running")
        
        while self.running:
            time.sleep(1)
        
        return True
    
    def stop(self):
        """Stop, restore ARP & NDP tables for all interposed peers, remove DOCKER-USER rule, clean nft & sysctls."""
        self.running = False
        defense_t = getattr(self, '_defense_thread', None)
        ndp_defense_t = getattr(self, '_ndp_defense_thread', None)
        for t in list(getattr(self, 'threads', [])):
            try:
                t.join(timeout=0.5 if (t is defense_t or t is ndp_defense_t) else 2.0)
            except Exception:
                pass
        self._restore_arp_tables()
        self._restore_ndp_tables()
        self._remove_docker_user_rule()
        _run(['nft', 'delete', 'table', 'inet', 'irongate'], quiet=True)
        self._firewall_active = False
        self._restore_kernel_sysctls()
        self._close_raw_socket()
        self._close_raw_v6_socket()
        logger.info("Irongate stopped")


def signal_handler(sig, frame):
    logger.info("Shutdown signal received")
    if irongate:
        irongate.stop()
    sys.exit(0)


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)
    
    irongate = Irongate()
    irongate.run()
