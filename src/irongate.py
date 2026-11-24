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
import signal
import socket
import struct
import logging
import tempfile
import ipaddress
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path

# Import Scapy at module level (avoids per-call import overhead in hot loops)
SCAPY_AVAILABLE = False
try:
    from scapy.all import Ether, ARP, sendp, sniff, srp, conf as scapy_conf
    scapy_conf.verb = 0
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
_LAN_CIDRS = '{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }'


def _valid_mac(mac_str):
    """Return canonical lowercase MAC string, or None if invalid."""
    if not isinstance(mac_str, str):
        return None
    cleaned = mac_str.strip()
    return cleaned.lower() if _MAC_RE.fullmatch(cleaned) else None


def _mac_to_bytes(mac_str):
    return bytes.fromhex(mac_str.replace(':', ''))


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
        self.iptables_bin = 'iptables'
        self.peer_spoof_interval = 1.8
        self._state_lock = threading.Lock()
        self._sock_lock = threading.RLock()
        self._grace_lock = threading.Lock()
        self._interposition_state = None
        self._known_peers = {}
        self._active_zone_ips = {}
        self._firewall_active = False
        self._saved_sysctls = {}
        self._docker_iptables_bin = None
        self._docker_iptables_backend = None
        self._raw_sock = None
        self._defense_thread = None
        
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

    def _load_lan_devices(self):
        """Rebuild L2 interposition target maps and pre-serialized 42B ARP frames from config + live leases."""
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

            new_state = _InterpositionState(
                isolated_map=isolated_map,
                trusted_map=trusted_map,
                unlisted_map=unlisted_map,
                peer_map=peer_map,
                isolated_macs=isolated_macs,
                gw_frames=tuple(gw_frames),
                peer_frames=tuple(peer_frames),
            )

            lock = getattr(self, '_state_lock', None)
            if lock is None:
                lock = threading.Lock()
                self._state_lock = lock
            with lock:
                self._interposition_state = new_state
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

            iface = getattr(self, 'interface', '')
            if _valid_iface(iface):
                for iso_ip, iso_mac in isolated_map.items():
                    _run(['ip', 'neigh', 'replace', iso_ip, 'lladdr', iso_mac,
                          'dev', iface, 'nud', 'permanent'], quiet=True)
                if gateway_ip and gateway_mac_lower:
                    _run(['ip', 'neigh', 'replace', gateway_ip, 'lladdr', gateway_mac_lower,
                          'dev', iface, 'nud', 'permanent'], quiet=True)

            if getattr(self, '_firewall_active', False) and getattr(self, 'layer_firewall', True):
                self._sync_firewall_sets(self._resolve_zone_ips())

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

        # Pre-build per-pass restore frames so all 3 passes complete in < 0.5s
        gw_restore = []
        peer_restore = []
        for iso_ip, iso_mac in sorted(iso_map.items()):
            gw_restore.append((
                iso_ip,
                _build_arp_reply_frame(
                    iso_mac, gateway_mac,
                    gateway_mac, gateway_ip,
                    iso_mac, iso_ip,
                ),
            ))
            for p_ip, p_mac in sorted(peer_map.items()):
                if p_ip == iso_ip:
                    continue
                peer_restore.append((
                    f"{iso_ip}->{p_ip}",
                    _build_arp_reply_frame(
                        iso_mac, p_mac,
                        p_mac, p_ip,
                        iso_mac, iso_ip,
                    ),
                ))
                if p_ip not in iso_map:
                    peer_restore.append((
                        f"{p_ip}->{iso_ip}",
                        _build_arp_reply_frame(
                            p_mac, iso_mac,
                            iso_mac, iso_ip,
                            p_mac, p_ip,
                        ),
                    ))

        # 3 passes: GW gets (2+2+1)=5 packets, every peer relation gets (1+1+1)=3 packets
        gw_pass_counts = (2, 2, 1)
        for pass_idx, gw_cnt in enumerate(gw_pass_counts):
            for iso_ip, frame in gw_restore:
                try:
                    self._send_raw_frame(frame, count=gw_cnt)
                except Exception as e:
                    logger.error(f"  ARP restore failed for {iso_ip} (gateway view): {e}")
            for label, frame in peer_restore:
                try:
                    self._send_raw_frame(frame, count=1)
                except Exception as e:
                    logger.error(f"  ARP restore failed for {label}: {e}")
            if pass_idx < len(gw_pass_counts) - 1:
                time.sleep(0.05)

        logger.info("ARP tables restored (isolated=%d, peers=%d)", len(iso_map), len(peer_map))
    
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

        # Open persistent raw AF_PACKET socket and build initial L2 interposition state
        try:
            self._open_raw_socket()
        except OSError as e:
            logger.warning(f"Could not open raw AF_PACKET socket on {self.interface}: {e}")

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
        
        # Layer: ARP Defense (counter spoofing, reply interception)
        if self.layer_arp_defense:
            t2 = threading.Thread(target=self._arp_defense_loop, daemon=True)
            t2.start()
            self._defense_thread = t2
            self.threads.append(t2)
            logger.info("Layer: ARP Defense - ACTIVE")
        else:
            logger.info("Layer: ARP Defense - DISABLED")
        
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
        while self.running:
            # Sleep in small increments to allow faster shutdown
            for _ in range(60):
                if not self.running:
                    return
                time.sleep(1)
            try:
                old_count = len(self.lan_devices)
                self._load_lan_devices()
                if len(self.lan_devices) != old_count:
                    logger.info(f"LAN devices updated: {old_count} -> {len(self.lan_devices)}")
                if self.layer_firewall and getattr(self, '_firewall_active', False):
                    self._ensure_docker_user_rule(log_restore=True)
            except Exception as e:
                logger.error(f"LAN refresh error: {e}")
    
    def _middleground_arp_spoof_loop(self):
        """
        Paced L2 ARP interposition over persistent raw AF_PACKET socket:
        - Every 0.3s tick: send gw_frames to isolated devices (gateway is Irongate).
        - Every 1.8s (6 ticks): send 1/6 slice of peer_frames per tick in 128-frame batches
          covering isolated <-> isolated, isolated <-> trusted, and isolated <-> unlisted.
        - Never spoof gateway/Firewalla itself, and never spoof gateway to trusted/unlisted.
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

        gw_interval = 0.3
        peer_interval = getattr(self, 'peer_spoof_interval', 1.8) or 1.8
        peer_ticks = max(1, round(peer_interval / gw_interval))
        tick_idx = 0
        
        logger.info(f"ARP spoof: {len(self.protected_devices)} protected, {len(self.lan_devices)} unlisted targets")
        logger.info("NOTE: Not spoofing gateway - Firewalla will see real device MACs")
        
        while self.running:
            t_start = time.monotonic()
            try:
                state = getattr(self, '_interposition_state', None)
                if state is None:
                    time.sleep(gw_interval)
                    continue

                grace_macs = {
                    mac for mac in state.peer_map.values()
                    if self._is_in_dhcp_grace_period(mac)
                }

                for target_mac, frame in state.gw_frames:
                    if not self.running:
                        return
                    if target_mac in grace_macs:
                        continue
                    self._send_raw_frame(frame, count=1)

                peer_slice = state.peer_frames[tick_idx % peer_ticks::peer_ticks]
                sent_in_batch = 0
                for target_mac, frame in peer_slice:
                    if not self.running:
                        return
                    if target_mac in grace_macs:
                        continue
                    self._send_raw_frame(frame, count=1)
                    sent_in_batch += 1
                    if sent_in_batch >= 128:
                        sent_in_batch = 0
                        time.sleep(0.002)

                tick_idx = (tick_idx + 1) % peer_ticks
                elapsed = time.monotonic() - t_start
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
            elif (requested_ip in state.trusted_map or requested_ip in state.unlisted_map) and req_is_iso:
                frame = _build_arp_reply_frame(
                    requester_mac, local_mac_lower,
                    local_mac_lower, requested_ip,
                    requester_mac, requester_ip,
                )
                self._send_raw_frame(frame, count=5)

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
    
    def _arp_defense_loop(self):
        """Monitor ARP (excluding our own ether src via BPF) and counter real MAC announcements."""
        if not SCAPY_AVAILABLE:
            logger.warning("scapy not available for ARP defense")
            return
        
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
                sniff(iface=self.interface, filter=bpf, prn=handle_arp,
                      store=False, timeout=300, stop_filter=should_stop)
            except Exception as e:
                if self.running:
                    logger.debug(f"Sniff restart: {e}")
                    time.sleep(1)
    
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

        # Build nftables sets for all zones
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

        # === ISOLATED: LAN-scoped bidirectional drop (preserves public PF/UPnP & isolated -> internet) ===
        ip saddr {_LAN_CIDRS} ip daddr @isolated_devices ct state new drop
        ip saddr @isolated_devices ip daddr {_LAN_CIDRS} drop

        # === Non-isolated -> TRUSTED: ALLOWED (must stay AFTER isolated outbound drop) ===
        ip daddr @trusted_devices accept
"""

        # Servers: allow inter-server, block other LAN
        rules_section += """
        # === SERVERS: Allow inter-server, block other LAN ===
        ip saddr @servers_devices ip daddr @servers_devices accept
        ip saddr @servers_devices ip daddr 10.0.0.0/8 drop
        ip saddr @servers_devices ip daddr 172.16.0.0/12 drop
        ip saddr @servers_devices ip daddr 192.168.0.0/16 drop
        ip daddr @servers_devices ip saddr @servers_devices accept
        ip daddr @servers_devices ip saddr 10.0.0.0/8 drop
        ip daddr @servers_devices ip saddr 172.16.0.0/12 drop
        ip daddr @servers_devices ip saddr 192.168.0.0/16 drop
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

        rules_section += "    }\n"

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

    def _sync_firewall_sets(self, zone_ips):
        """Incrementally update nftables set elements on lease IP drift without dropping table inet irongate."""
        normalized = {k: sorted(set(v)) for k, v in zone_ips.items()}
        active = getattr(self, '_active_zone_ips', None) or {}
        if normalized == active:
            return True
        lines = []
        for zone_name, ips in normalized.items():
            if not _valid_zone_name(zone_name):
                continue
            set_name = f"{zone_name}_devices"
            safe_ips = [ip for ip in ips if _valid_ipv4(ip) is not None]
            ip_list = ', '.join(safe_ips) if safe_ips else '0.0.0.0'
            lines.append(f"flush set inet irongate {set_name}")
            lines.append(f"add element inet irongate {set_name} {{ {ip_list} }}")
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
            logger.info("Firewall sets synced with live leases: isolated=%d",
                        len(normalized.get('isolated', [])))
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
        """Stop, restore ARP tables for all interposed peers, remove DOCKER-USER rule, clean nft & sysctls."""
        self.running = False
        defense_t = getattr(self, '_defense_thread', None)
        for t in list(getattr(self, 'threads', [])):
            try:
                t.join(timeout=0.5 if t is defense_t else 2.0)
            except Exception:
                pass
        self._restore_arp_tables()
        self._remove_docker_user_rule()
        _run(['nft', 'delete', 'table', 'inet', 'irongate'], quiet=True)
        self._firewall_active = False
        self._restore_kernel_sysctls()
        self._close_raw_socket()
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
