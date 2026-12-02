"""
discovery.py: fast network *device* discovery for the web dashboard.

This is the "show me the live devices on my network" engine (like Angry IP /
the CLI's `--discover`): ICMP + ARP host discovery, a proxy-ARP guard so a
router can't make every address look "up", MAC + OUI-vendor resolution, and
parallel reverse-DNS for hostnames. It streams `ScanState` snapshots so the
dashboard fills in live, and deliberately does NOT run nmap. The slow
service/vuln scan is on-demand, per device, via `/api/host/scan`.

It reuses the already-tested primitives from the CLI tool (`purple_recon.py`)
at the project root, so the ARP/proxy/vendor logic lives in exactly one place.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor


# Import the reusable discovery primitives from the CLI tool one level up.
def _ensure_on_path(root: str, path: list[str] | None = None) -> None:
    """Put `root` on the import path if absent (see security._ensure_on_path)."""
    target = sys.path if path is None else path
    if root not in target:
        target.insert(0, root)


_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ensure_on_path(_ROOT)
import risk  # noqa: E402
import scanner  # noqa: E402
import snmp  # noqa: E402
import tlsinspect  # noqa: E402
from fingerprint import guess_device_type  # noqa: E402
from mdns import discover_mdns  # noqa: E402
from models import (  # noqa: E402
    Host,
    HostStatus,
    Port,
    PortState,
    Protocol,
    ScanPhase,
    ScanState,
    TlsCert,
)
from nbns import nbns_names  # noqa: E402
from osfp import os_hint, refine_os  # noqa: E402
from ssdp import discover_ssdp  # noqa: E402

import purple_recon as pr  # noqa: E402  (path set above)

# Cache the (large) OUI vendor table once per process.
_OUI_TABLE: dict[str, str] | None = None


def _oui_table() -> dict[str, str]:
    global _OUI_TABLE
    if _OUI_TABLE is None:
        path = pr.resolve_oui_path(None)
        _OUI_TABLE = pr.load_oui_table(path) if path else {}
    return _OUI_TABLE


# --- discover-mode TCP port probe (fast, unprivileged) --------------------- #
# A short connect-scan of the common service ports so the live grid shows open
# ports immediately, without nmap or root. The full -sV/vuln enumeration stays
# on-demand per host (/api/host/scan). Tunable via env so it can be turned off
# or made more/less aggressive.
PORT_PROBE = os.environ.get("ENUMGRID_DISCOVER_PORTS", "1").lower() not in ("0", "false", "no")
PORT_PROBE_TIMEOUT = float(os.environ.get("ENUMGRID_PORT_TIMEOUT", "0.5"))
# How long to listen for mDNS/Bonjour announcements. Longer = more device names
# resolved (printers, Apple/IoT) at the cost of a slightly longer scan.
MDNS_SECS = float(os.environ.get("ENUMGRID_MDNS_SECS", "6.0"))
# How long to wait for SSDP/UPnP replies (routers, smart TVs, media, IoT).
SSDP_SECS = float(os.environ.get("ENUMGRID_SSDP_SECS", "2.5"))

# TLS certificate read: on by default, one short handshake per open TLS port.
TLS_INSPECT = os.environ.get("ENUMGRID_TLS_INSPECT", "1").lower() not in ("0", "false", "no")
TLS_TIMEOUT = float(os.environ.get("ENUMGRID_TLS_TIMEOUT", "2.0"))

# Recover MACs from the gateway's SNMP ARP table when the OS hides its own.
SNMP_ARP_RECOVERY = os.environ.get("ENUMGRID_SNMP_ARP", "1").lower() not in ("0", "false", "no")

# The common TCP ports knocked per host (reuses the CLI's curated top-ports set).
_COMMON_PORTS: tuple[int, ...] = pr.FALLBACK_PORTS
# Open ports that are inherently risky/high-signal on a LAN, flagged so the UI
# highlights them even before a full service scan.
_CRITICAL_PORTS = frozenset({21, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 6379})


def _probe_pair(pair: tuple[str, int]) -> bool:
    """True when a TCP connect to ``(ip, port)`` completes (a real open service).

    A full handshake can't be forged by a silent-drop firewall, so an ``open``
    here is trustworthy, unlike nmap's ``filtered``. Best-effort: any socket
    error is treated as not-open.
    """
    ip, port = pair
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(PORT_PROBE_TIMEOUT)
            return sock.connect_ex((ip, port)) == 0
    except OSError:
        return False


def _make_port(port: int) -> Port:
    """A discover-mode Port record (state OPEN, friendly service label)."""
    return Port(
        port=port,
        protocol=Protocol.TCP,
        service=pr.COMMON_SERVICES.get(port, "unknown"),
        state=PortState.OPEN,
        critical=port in _CRITICAL_PORTS,
    )


def _ip_key(ip: str) -> tuple[int, ...]:
    try:
        return tuple(int(o) for o in ip.split("."))
    except ValueError:
        return (0,)


def expand_target(target: str, max_hosts: int = 4096) -> list[str]:
    """Expand 'CIDR / IP / comma-list' into candidate host IPs (IPv4)."""
    out: list[str] = []
    seen: set[str] = set()
    for part in target.split(","):
        part = part.strip()
        if not part or ":" in part:
            continue
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            continue
        if net.num_addresses == 1:
            members: list = [net.network_address]
        elif net.prefixlen == net.max_prefixlen - 1:  # /31
            members = list(net)
        else:
            members = net.hosts()
        for addr in members:
            ip = str(addr)
            if ip not in seen:
                seen.add(ip)
                out.append(ip)
                if len(out) >= max_hosts:
                    return out
    return out


# Shown on the finished scan when the OS would not reveal its ARP table to us.
ARP_HIDDEN_NOTE = (
    "MAC addresses and vendors are unavailable: the scan engine could not read the OS "
    "ARP table (on macOS, Local Network privacy hides it from some unprivileged "
    "processes). Elevate with the privilege control, or start with ./start.sh, to include them."
)

# Shown when the operator's own device is the only host that answered a real
# sweep: usually client isolation (eduroam/guest WiFi block device-to-device
# traffic), or simply an otherwise-idle network. Phrased as both possibilities
# so it never overclaims.
_ISOLATION_NOTE = (
    "Only your own device answered a sweep of {n} addresses. Either every other device is "
    "offline, or this network enforces client isolation (common on eduroam, campus and guest "
    "Wi-Fi), which blocks device-to-device discovery."
)

# Only raise the isolation note for a sweep big enough that "only you" is
# genuinely surprising. A tiny deliberate range (a /30 link, a handful of IPs)
# legitimately holds just one host, so those never trigger it.
_MIN_ISOLATION_SWEEP = 16

# Shown when the default gateway sits outside the range that was scanned, which
# means the network is larger than the slice we swept (e.g. a /24 auto-suggested
# from the local IP while the real subnet is a /16). Only raised for a scan of
# the operator's *own* subnet, so a deliberate scan of a remote range is never
# second-guessed.
_SLICE_NOTE = (
    "The default gateway {gw} is outside the scanned range {net}, so your network is larger than "
    "the /{prefix} that was scanned. Devices on other parts of it are out of range; widen the "
    "target to reach them (a full sweep of a large network can be slow and may breach an "
    "acceptable-use policy)."
)


def _default_gateway() -> str | None:
    """This host's default-route gateway IPv4, read from the OS routing table.

    Linux via ``/proc/net/route`` (dependency-free), macOS/BSD via
    ``route -n get default``. Best-effort: returns None when the OS will not
    reveal it. Lets discovery explain that a scanned range is only a slice of a
    larger subnet (the gateway falls outside it).
    """
    try:
        with open("/proc/net/route", encoding="ascii") as fh:
            rows = fh.read().splitlines()
        for row in rows[1:]:
            fields = row.split()
            # Default route: destination 0.0.0.0 with the RTF_GATEWAY flag set.
            if len(fields) > 3 and fields[1] == "00000000" and int(fields[3], 16) & 0x2:
                gw = socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
                if gw != "0.0.0.0":
                    return gw
    except (OSError, ValueError):
        pass
    exe = shutil.which("route")
    if exe:
        try:
            out = subprocess.run(
                [exe, "-n", "get", "default"],
                capture_output=True, text=True, timeout=3,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            out = ""
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("gateway:"):
                return line.split(":", 1)[1].strip() or None
    return None


def _target_networks(target: str) -> list[ipaddress.IPv4Network]:
    """The IPv4 networks named by a 'CIDR / IP / comma-list' target string."""
    nets: list[ipaddress.IPv4Network] = []
    for part in target.split(","):
        part = part.strip()
        if not part or ":" in part:
            continue
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            nets.append(net)
    return nets


def _slice_here(target: str, own_addrs: set[str]) -> ipaddress.IPv4Network | None:
    """The scanned network that contains one of *our own* addresses, or None.

    Returning None for a scan that does not include our own IP means a
    deliberate scan of a remote subnet is never flagged as "only a slice".
    """
    own_ips: list[ipaddress.IPv4Address] = []
    for addr in own_addrs:
        try:
            own_ips.append(ipaddress.IPv4Address(addr))
        except ValueError:
            continue
    for net in _target_networks(target):
        if any(ip in net for ip in own_ips):
            return net
    return None


def _scope_notes(
    target: str, host_ips: set[str], own_addrs: set[str], gateway: str | None, sweep_size: int
) -> list[str]:
    """Operator-readable notes on *why* a sweep may look empty: client isolation
    (only our own device answered) and scanning a slice of a larger subnet (the
    gateway sits outside the scanned range). Pure: every OS fact is passed in, so
    it is fully unit-testable.
    """
    notes: list[str] = []
    if sweep_size >= _MIN_ISOLATION_SWEEP and len(host_ips) == 1 and host_ips <= own_addrs:
        notes.append(_ISOLATION_NOTE.format(n=sweep_size))
    here = _slice_here(target, own_addrs)
    if here is not None and gateway:
        try:
            gw = ipaddress.IPv4Address(gateway)
        except ValueError:
            gw = None
        if gw is not None and gw not in here:
            notes.append(_SLICE_NOTE.format(gw=gateway, net=here, prefix=here.prefixlen))
    return notes


def _flag_mac_anomalies(hosts: dict[str, Host], gateway: str | None) -> int:
    """Flag L2 anomalies on the discovered hosts and return how many were flagged.

    The signal: one MAC address claimed by more than one IP. On a normal LAN each
    interface has a unique MAC, so a shared MAC is either one device on several
    IPs or address spoofing. A non-gateway host sharing the *gateway's* MAC is the
    classic man-in-the-middle tell and is called out specifically. Pure: it reads
    only the hosts passed in, and a healthy LAN produces nothing.
    """
    by_mac: dict[str, list[str]] = {}
    for ip, host in hosts.items():
        if host.mac:
            by_mac.setdefault(host.mac.lower(), []).append(ip)
    flagged = 0
    for mac, ips in by_mac.items():
        if len(ips) < 2:
            continue
        ordered = sorted(ips, key=_ip_key)
        for ip in ordered:
            others = [o for o in ordered if o != ip]
            if gateway in ordered and ip != gateway:
                hosts[ip].anomalies.append(
                    f"shares its MAC ({mac}) with the gateway {gateway}: a host answering for the "
                    "gateway can intercept traffic (possible ARP spoofing / man-in-the-middle)"
                )
            else:
                hosts[ip].anomalies.append(
                    f"shares its MAC ({mac}) with {', '.join(others)}: one device on several IPs, "
                    "or address spoofing"
                )
            flagged += 1
    return flagged


_ANOMALY_NOTE = (
    "Security: {n} host(s) share a MAC address (one device on several IPs, or possible ARP "
    "spoofing). See the flagged hosts."
)


def _read_arp() -> dict[str, str]:
    """The OS ARP cache as ``{ip: mac}``, re-read under sudo when it looks hidden.

    `arp -an` can succeed yet list nothing when macOS withholds the neighbour
    table from an unprivileged process. If the engine can elevate (a password
    primed from the dashboard, or passwordless sudo), read it as root instead.
    """
    table = pr._read_arp_table()
    if table or scanner.scan_capability() != "sudo":
        return table
    out = scanner.sudo_output([shutil.which("arp") or "arp", "-an"]) or ""
    for match in pr._ARP_RE.finditer(out):
        mac = pr._normalise_mac(match.group(2))
        if pr._is_host_mac(mac):
            table[match.group(1)] = mac
    return table


def _local_identity() -> tuple[str | None, set[str]]:
    """This machine's short hostname and its own IPv4 addresses, read from the OS.

    Lets discovery name the operator's own device reliably. Its mDNS reply to
    itself is often missed, which left it unnamed and mis-typed in some scans.
    """
    try:
        name = socket.gethostname()
    except OSError:
        name = ""
    addrs: set[str] = set()
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))  # no packet is sent; the kernel just picks a route
            addrs.add(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pass
    if name:
        try:
            addrs.update(res[4][0] for res in socket.getaddrinfo(name, None, socket.AF_INET))
        except OSError:
            pass
    return (name.removesuffix(".local") or None), addrs


def _reverse_dns(ip: str) -> tuple[str, str | None]:
    socket.setdefaulttimeout(1.5)
    try:
        return ip, socket.gethostbyaddr(ip)[0]
    except OSError:
        return ip, None


def _dns_name(data: bytes, idx: int) -> tuple[str, int]:
    """Read a DNS name at ``idx``, following compression pointers.

    Returns the dotted name and the offset just past the name in the stream (the
    offset of the *pointer*, not its target, so the caller keeps reading in
    order). A step guard makes a malformed pointer loop terminate.
    """
    labels: list[str] = []
    end = idx
    jumped = False
    guard = 0
    while guard < 64:
        guard += 1
        if idx >= len(data):
            break
        length = data[idx]
        if length == 0:
            idx += 1
            if not jumped:
                end = idx
            break
        if length & 0xC0 == 0xC0:                       # compression pointer
            if idx + 1 >= len(data):
                break
            if not jumped:
                end = idx + 2
            idx = ((length & 0x3F) << 8) | data[idx + 1]
            jumped = True
            continue
        idx += 1
        labels.append(data[idx:idx + length].decode("ascii", "replace"))
        idx += length
    return ".".join(labels), end


def _ptr_query(ip: str, server: str, timeout: float = 1.0) -> str | None:
    """Reverse-DNS PTR for ``ip`` asked directly of ``server`` over UDP/53.

    Home routers answer PTR for their own DHCP clients (``iPhone.home``,
    ``Mac.home``) even when the OS resolver is pointed at public DNS that has no
    record for a private address, which is why a plain reverse-DNS pass comes
    back empty on many home LANs while the router knows every name. Pure stdlib,
    best-effort, bounded by ``timeout``; any error yields None.
    """
    try:
        rev = ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        return None
    tid = 0x4547  # "EG"
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)  # one question, RD set
    qname = b"".join(
        struct.pack("B", len(part)) + part.encode("ascii") for part in rev.split(".")
    ) + b"\x00"
    query = header + qname + struct.pack(">HH", 12, 1)  # QTYPE=PTR(12), QCLASS=IN(1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, (server, 53))
        data, _ = sock.recvfrom(2048)
    except OSError:
        return None
    finally:
        sock.close()
    if len(data) < 12:
        return None
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if rid != tid or flags & 0x000F or an == 0:         # wrong reply, error rcode, or no answer
        return None
    idx = 12
    for _ in range(qd):                                 # step over the echoed question(s)
        _, idx = _dns_name(data, idx)
        idx += 4
    for _ in range(an):
        _, idx = _dns_name(data, idx)
        if idx + 10 > len(data):
            return None
        atype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[idx:idx + 10])
        idx += 10
        if atype == 12:                                 # PTR record: RDATA is the name
            name, _ = _dns_name(data, idx)
            return name.rstrip(".") or None
        idx += rdlen
    return None


def _gateway_ptr_names(ips: list[str], server: str, timeout: float = 1.0,
                       workers: int = 32) -> dict[str, str]:
    """PTR names for ``ips`` resolved via ``server`` (the default gateway), in
    parallel. Only hosts the server actually names appear in the result."""
    out: dict[str, str] = {}
    if not ips:
        return out
    with ThreadPoolExecutor(
        max_workers=min(workers, len(ips)), thread_name_prefix="ptr"
    ) as pool:
        for ip, name in zip(ips, pool.map(lambda i: _ptr_query(i, server, timeout), ips)):
            if name:
                out[ip] = name
    return out


async def run_discovery(target: str, scan_id: str | None):
    """Async generator yielding `ScanState` snapshots as devices are found."""
    loop = asyncio.get_running_loop()
    started = time.time()
    oui = _oui_table()

    engine = pr.DiscoveryEngine(
        timeout=1.0, workers=128, use_ping=True,
        ping_timeout=3.0, use_arp=True, oui_table=oui,
    )

    candidates = expand_target(target)
    total = len(candidates) or 1
    candidate_set = set(candidates)
    hosts: dict[str, Host] = {}
    # Open ports observed during the active TCP knock, reused as seeds for the
    # common-port probe below so we never re-test a port we already confirmed.
    seed_ports: dict[str, set[int]] = {}

    def snapshot(
        phase: ScanPhase, progress: int, finished: bool = False, message: str | None = None
    ) -> ScanState:
        ordered = [hosts[ip] for ip in sorted(hosts, key=_ip_key)]
        return ScanState(
            scan_id=scan_id, target=target, phase=phase, progress=progress,
            started_at=started, finished_at=time.time() if finished else None,
            hosts=ordered, message=message,
        )

    yield snapshot(ScanPhase.PING_SWEEP, 2)

    # --- 1) active probe (ICMP + TCP), streamed as hosts respond ----------- #
    pool = ThreadPoolExecutor(max_workers=128, thread_name_prefix="discover")
    done = 0
    try:
        tasks = [
            loop.run_in_executor(pool, lambda ip=ip: (ip, engine.is_alive(ip)))
            for ip in candidates
        ]
        for future in asyncio.as_completed(tasks):
            ip, result = await future
            done += 1
            up, via, open_ports, _conf = result
            if up and ip not in hosts:
                hosts[ip] = Host(ip=ip, status=HostStatus.UP, discovered_via=via)
            if up and open_ports:
                seed_ports.setdefault(ip, set()).update(open_ports)
            if done % 12 == 0 or done == total:
                yield snapshot(ScanPhase.PING_SWEEP, min(60, 2 + int(done / total * 58)))
    finally:
        pool.shutdown(wait=False)

    # --- 2) ARP pass (+ proxy-ARP guard): catches devices that ignore ICMP  #
    arp_all = _read_arp()
    arp = {ip: mac for ip, mac in arp_all.items() if ip in candidate_set}
    # A live LAN always leaves at least the gateway in the ARP cache, so an empty
    # table after finding hosts means the OS is hiding it. Say so, don't guess.
    notice = ARP_HIDDEN_NOTE if hosts and not arp_all else None
    proxy = pr._proxy_macs(arp, max(8, len(candidates) // 10))
    for ip, mac in arp.items():
        if mac in proxy:
            continue  # router proxying, not a distinct device
        host = hosts.get(ip) or Host(ip=ip, status=HostStatus.UP, discovered_via="arp")
        host.mac = mac
        host.vendor = pr._mac_vendor(mac, oui)
        host.device_type = guess_device_type(vendor=host.vendor, hostname=host.hostname)
        hosts[ip] = host

    # --- 2c) gateway ARP via SNMP: recover MACs the OS hid from us ----------- #
    # macOS Local Network privacy blanks the ARP table for an unprivileged
    # process, so the MAC/vendor column comes back empty. The router keeps its own
    # ARP cache; if it answers SNMP (community "public") we read IP->MAC from it
    # and fill only the hosts we could not resolve locally. {} on a locked-down
    # router, so nothing is fabricated: no answer means the column stays blank.
    # The gateway is resolved once here and reused for PTR and the scope notes.
    gateway = _default_gateway()
    need_mac = [ip for ip, h in hosts.items() if not h.mac]
    if SNMP_ARP_RECOVERY and gateway and need_mac:
        try:
            gw_macs = await loop.run_in_executor(None, lambda: snmp.arp_table(gateway, timeout=1.5))
        except Exception:
            gw_macs = {}
        for ip in need_mac:
            mac = gw_macs.get(ip)
            if not mac:
                continue
            host = hosts[ip]
            host.mac = mac
            host.vendor = pr._mac_vendor(mac, oui)
            if not host.device_type:
                host.device_type = guess_device_type(vendor=host.vendor, hostname=host.hostname)

    yield snapshot(ScanPhase.NMAP_ENUMERATION, 75)

    # --- 2b) fast TCP connect-scan of the common ports (unprivileged) ------- #
    # Fills the live grid's "ports" column right away, with no nmap and no root. The
    # full -sV/vuln enumeration stays on-demand per host (/api/host/scan). Open
    # ports also feed the device-type classifier below (port signatures are its
    # strongest hint), so this sharpens DEVICE/OS for free. Probes are fanned out
    # across (ip, port) pairs so a host full of filtered ports doesn't serialize.
    if PORT_PROBE and hosts:
        targets = list(hosts)
        pairs = [(ip, port) for ip in targets for port in _COMMON_PORTS]
        found: dict[str, set[int]] = {ip: set(seed_ports.get(ip, ())) for ip in targets}
        with ThreadPoolExecutor(
            max_workers=min(256, max(16, len(pairs))), thread_name_prefix="portprobe"
        ) as pp_pool:
            for (ip, port), is_open in zip(pairs, pp_pool.map(_probe_pair, pairs)):
                if is_open:
                    found[ip].add(port)
        for ip in targets:
            if found[ip]:
                hosts[ip].ports = [_make_port(p) for p in sorted(found[ip])]
        yield snapshot(ScanPhase.NMAP_ENUMERATION, 85)

    # --- 3) reverse-DNS hostnames in parallel ------------------------------ #
    previous_timeout = socket.getdefaulttimeout()
    try:
        with ThreadPoolExecutor(max_workers=32, thread_name_prefix="dns") as dns_pool:
            for ip, name in dns_pool.map(_reverse_dns, list(hosts)):
                if name and not hosts[ip].hostname:
                    hosts[ip].hostname = name
    finally:
        socket.setdefaulttimeout(previous_timeout)

    # --- 3a) NetBIOS (NBNS) names for hosts still lacking one --------------- #
    # Catches Windows PCs, printers, NAS and IoT that have no reverse-DNS record
    # but answer a NetBIOS node-status query (the Angry IP / Fing technique).
    no_name = [ip for ip, h in hosts.items() if not h.hostname]
    if no_name:
        try:
            nb = await loop.run_in_executor(None, lambda: nbns_names(no_name, 1.0))
        except Exception:
            nb = {}
        for ip, name in nb.items():
            if name and not hosts[ip].hostname:
                hosts[ip].hostname = name

    # --- 3a2) SNMP names for still-unnamed hosts (switches/APs/printers) ---- #
    # Network gear with no DNS/mDNS often answers SNMP (default community
    # "public") with its sysName/sysDescr. Parallel + short timeout, so devices
    # that don't speak SNMP cost ~1s total, not per-host.
    unnamed = [ip for ip, h in hosts.items() if not h.hostname]
    if unnamed:
        try:
            with ThreadPoolExecutor(max_workers=32, thread_name_prefix="snmp") as snmp_pool:
                for ip, info in zip(unnamed, snmp_pool.map(lambda i: snmp.sysinfo(i, timeout=1.0), unnamed)):
                    if info.get("name") and not hosts[ip].hostname:
                        hosts[ip].hostname = info["name"]
                    if info.get("descr") and hosts[ip].os in ("", "Unknown"):
                        hosts[ip].os = info["descr"][:60]
        except Exception:
            pass

    # --- 3b) OS-family hint from ping-reply TTL (unprivileged, parallel) ---- #
    # Real `nmap -O` needs root; this gives an honest OS family without it. A
    # later nmap service scan can still refine it (CPE/banner), and the client
    # keeps the better of the two.
    with ThreadPoolExecutor(max_workers=32, thread_name_prefix="ttl") as ttl_pool:
        for ip, os_label in zip(list(hosts), ttl_pool.map(os_hint, list(hosts))):
            if os_label and hosts[ip].os in ("", "Unknown"):
                hosts[ip].os = os_label

    # --- 3c) IPv6 neighbour cache (NDP): show each device's IPv6, by MAC ----- #
    # The IPv6 analogue of the ARP pass: correlates IPv6 addresses to the same
    # device discovered over IPv4 via its MAC (dual-stack visibility).
    try:
        ndp = pr._read_ndp_table()
    except Exception:
        ndp = {}
    if ndp:
        by_mac = {h.mac: h for h in hosts.values() if h.mac}
        for mac, v6_addrs in ndp.items():
            host = by_mac.get(mac)
            if host is not None:
                host.ipv6 = v6_addrs

    # --- 4) mDNS/Bonjour enrichment: real names + authoritative device types  #
    # Run *after* the active probe so the 128-thread sweep isn't dropping the
    # multicast replies; the quiet window makes name resolution reliable.
    try:
        mdns = await loop.run_in_executor(None, lambda: discover_mdns(MDNS_SECS))
    except Exception:
        mdns = {}
    # IPs whose device type came from a *service announcement* (mDNS or SSDP).
    # These are authoritative (device-declared), so the heuristic fill below must not
    # override them.
    typed_by_service: set[str] = set()
    for ip, info in mdns.items():
        if ip not in candidate_set:
            continue  # keep results inside the requested scope
        host = hosts.get(ip)
        if host is None:
            # Announced over mDNS but missed by ICMP/ARP, but still a real device.
            host = Host(ip=ip, status=HostStatus.UP, discovered_via="mdns")
            hosts[ip] = host
        if info.get("hostname") and not host.hostname:
            host.hostname = info["hostname"]
        if info.get("device_type"):
            host.device_type = info["device_type"]  # service-based type is authoritative
            typed_by_service.add(ip)
        if info.get("os"):
            host.os = info["os"]  # device-announced model → exact OS class

    # --- 4b) SSDP/UPnP enrichment: friendly names + models for the devices ---- #
    # that don't speak mDNS/NBNS (routers, smart TVs, media renderers, consoles,
    # many IoT). The announced `friendlyName` is a real human label and the
    # `modelName`/`manufacturer` give a confident device type + vendor.
    try:
        ssdp_info = await loop.run_in_executor(None, lambda: discover_ssdp(SSDP_SECS))
    except Exception:
        ssdp_info = {}
    for ip, info in ssdp_info.items():
        if ip not in candidate_set:
            continue
        host = hosts.get(ip)
        if host is None:
            host = Host(ip=ip, status=HostStatus.UP, discovered_via="ssdp")
            hosts[ip] = host
        if info.get("hostname") and not host.hostname:
            host.hostname = info["hostname"]
        # UPnP manufacturer is a useful vendor when ARP gave us no MAC/OUI.
        if info.get("manufacturer") and not host.vendor:
            host.vendor = info["manufacturer"]
        if info.get("device_type"):
            host.device_type = info["device_type"]  # device-declared type is authoritative
            typed_by_service.add(ip)
        if info.get("os") and host.os in ("", "Unknown"):
            host.os = info["os"]

    # --- 4c) this machine itself: its name straight from the OS ------------- #
    own_name, own_addrs = _local_identity()
    for ip in own_addrs & hosts.keys():
        if own_name and not hosts[ip].hostname:
            hosts[ip].hostname = own_name

    # --- 4c2) TLS certificates: names + expiry from any TLS service ---------- #
    # A device with no DNS/mDNS/NetBIOS name is often named by its own TLS
    # certificate (subject or SAN), and an expired or self-signed cert is a real
    # finding worth surfacing. We read what the server presents (no chain
    # verification, since self-signed is normal on a LAN). Cert details attach to
    # every TLS host; the name fills only still-unnamed hosts, so a device-declared
    # name always wins over a certificate subject.
    tls_targets = [
        (h.ip, p.port)
        for h in hosts.values()
        for p in h.ports
        if p.port in tlsinspect.TLS_PORTS and p.state in (PortState.OPEN, PortState.OPEN_FILTERED)
    ] if TLS_INSPECT else []
    if tls_targets:
        def _grab_cert(pair):
            ip, port = pair
            return ip, tlsinspect.inspect(ip, port, timeout=TLS_TIMEOUT)

        try:
            with ThreadPoolExecutor(
                max_workers=min(32, len(tls_targets)), thread_name_prefix="tls"
            ) as tls_pool:
                cert_results = list(tls_pool.map(_grab_cert, tls_targets))
        except Exception:
            cert_results = []
        for ip, info in cert_results:
            if not info:
                continue
            host = hosts[ip]
            host.tls.append(TlsCert(**info))
            name = tlsinspect.preferred_name(info)
            if name and not host.hostname:
                host.hostname = name

    # --- 4d) gateway PTR: last-resort names from the router's own DNS -------- #
    # The OS resolver is often pointed at public DNS (1.1.1.1/8.8.8.8) that has
    # no record for a private address, so reverse DNS came back empty even though
    # the router knows every DHCP client's name (iPhone.home, Mac.home). Ask the
    # gateway itself (resolved once in step 2c), but only for hosts nothing richer
    # (mDNS/SSDP/NBNS/own-OS) could name, so a device-declared name always wins.
    unresolved = [ip for ip, h in hosts.items() if not h.hostname]
    if gateway and unresolved:
        try:
            ptr = await loop.run_in_executor(
                None, lambda: _gateway_ptr_names(unresolved, gateway)
            )
        except Exception:
            ptr = {}
        for ip, name in ptr.items():
            if name and not hosts[ip].hostname:
                hosts[ip].hostname = name

    # (Re)classify device type from every signal we now have, crucially the open
    # ports, whose signatures are the *strongest* hint (e.g. 9100→Printer,
    # 554→Camera, 445+139→Computer). Skip hosts already typed by a service
    # announcement (mDNS/SSDP). guess_device_type returns "" when no signal is
    # strong enough, so we never blank an existing label.
    for host in hosts.values():
        if host.ip in typed_by_service:
            continue
        open_ports = [p.port for p in host.ports if p.state in (PortState.OPEN, PortState.OPEN_FILTERED)]
        services = [p.service for p in host.ports]
        guessed = guess_device_type(
            vendor=host.vendor, hostname=host.hostname, ports=open_ports, services=services,
        )
        if guessed:
            host.device_type = guessed

    # Sharpen each host's coarse TTL family into a *specific* OS using the
    # vendor, hostname and device type we now have, e.g. the vague
    # "Linux / macOS / Unix" becomes "macOS (Apple)", "Android",
    # "Router firmware (Linux)", etc. We only touch the coarse TTL families (or
    # an empty/Unknown OS); an authoritative mDNS model label is left alone. This
    # stays honest: it's still a family unless a privileged `nmap -O` per-host
    # scan supplies the exact version (the OS column then upgrades in place).
    _coarse = {"", "Unknown", "Linux / macOS / Unix", "Windows", "Network device / IoT"}
    for host in hosts.values():
        if host.os in _coarse:
            refined = refine_os(
                host.os if host.os and host.os != "Unknown" else "",
                vendor=host.vendor,
                hostname=host.hostname,
                device_type=host.device_type,
            )
            if refined:
                host.os = refined

    # Flag L2 anomalies (a MAC shared across IPs) on the hosts, and summarize them
    # in the scan note so the banner surfaces them even before a host is opened.
    anomaly_count = _flag_mac_anomalies(hosts, gateway)

    # Combine the "why does this look empty" notes (client isolation, and
    # scanning only a slice of a larger subnet) with the anomaly summary and the
    # ARP-hidden note, in reading order, into the single operator-facing scan note.
    notes = _scope_notes(target, set(hosts), set(own_addrs), gateway, len(candidates))
    if anomaly_count:
        notes.append(_ANOMALY_NOTE.format(n=anomaly_count))
    if notice:
        notes.append(notice)
    final = snapshot(ScanPhase.COMPLETE, 100, finished=True, message=" ".join(notes) or None)
    # Score every host for prioritisation now that all findings are in.
    risk.annotate(final)
    yield final
