"""Tests for the discover-mode helpers (port probe + device-type sharpening)."""

from __future__ import annotations

import socket

import discovery as d
import pytest
from fingerprint import guess_device_type
from models import PortState, Protocol


def test_make_port_labels_service_and_state():
    p = d._make_port(443)
    assert p.port == 443
    assert p.service == "https"
    assert p.protocol == Protocol.TCP
    assert p.state == PortState.OPEN
    assert p.critical is False


def test_make_port_flags_critical_ports():
    # 3389 (RDP), 445 (SMB), 6379 (Redis) are inherently risky on a LAN.
    for port in (3389, 445, 6379, 23):
        assert d._make_port(port).critical is True
    # An ordinary web port is not flagged critical.
    assert d._make_port(8080).critical is False


def test_make_port_unknown_service_label():
    # A port with no curated label still produces a valid record.
    p = d._make_port(12345)
    assert p.port == 12345
    assert p.service == "unknown"


def test_probe_pair_closed_port_is_false():
    # A connect to a port nothing listens on must not be reported open. We grab a
    # free port from the OS, close it, then probe it, which guarantees closed/refused.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    free_port = s.getsockname()[1]
    s.close()
    assert d._probe_pair(("127.0.0.1", free_port)) is False


def test_probe_pair_open_port_is_true():
    # A real listening socket must be reported open (a completed handshake).
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        assert d._probe_pair(("127.0.0.1", port)) is True
    finally:
        srv.close()


def test_open_ports_drive_device_type():
    # The wiring that the discovery step relies on: open ports are the strongest
    # device-type signal, so they win over a generic vendor hint.
    services = [d._make_port(p).service for p in (53, 80)]
    assert guess_device_type(ports=[53, 80], services=services) == "Router / Gateway"
    assert guess_device_type(ports=[9100], services=["jetdirect"]) == "Printer"


# --- pure helpers ----------------------------------------------------------- #
def test_ensure_on_path_inserts_once():
    path = ["/x"]
    d._ensure_on_path("/root", path)
    assert path == ["/root", "/x"]
    d._ensure_on_path("/root", path)
    assert path == ["/root", "/x"]                       # already present → no dup


def test_expand_target_variants():
    assert d.expand_target("10.0.0.5") == ["10.0.0.5"]                    # single host
    assert d.expand_target("10.0.0.0/31") == ["10.0.0.0", "10.0.0.1"]     # /31 (both addrs)
    assert d.expand_target("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]     # usable hosts
    assert d.expand_target("bad, ::1, 10.0.0.1") == ["10.0.0.1"]          # junk + IPv6 skipped
    assert len(d.expand_target("10.0.0.0/24", max_hosts=5)) == 5          # capped


def test_ip_key_and_reverse_dns(monkeypatch):
    assert d._ip_key("10.0.0.5") == (10, 0, 0, 5)
    assert d._ip_key("bad") == (0,)
    monkeypatch.setattr(d.socket, "gethostbyaddr", lambda ip: ("host.local", [], []))
    assert d._reverse_dns("10.0.0.1") == ("10.0.0.1", "host.local")
    monkeypatch.setattr(d.socket, "gethostbyaddr", lambda ip: (_ for _ in ()).throw(OSError()))
    assert d._reverse_dns("10.0.0.1") == ("10.0.0.1", None)


def test_oui_table_caches_and_handles_missing_path(monkeypatch):
    d._OUI_TABLE = None
    monkeypatch.setattr(d.pr, "resolve_oui_path", lambda x: "/some/path")
    monkeypatch.setattr(d.pr, "load_oui_table", lambda p: {"AABBCC": "Acme"})
    assert d._oui_table() == {"AABBCC": "Acme"}
    monkeypatch.setattr(d.pr, "load_oui_table", lambda p: {"z": "y"})
    assert d._oui_table() == {"AABBCC": "Acme"}           # cached, not reloaded
    d._OUI_TABLE = None
    monkeypatch.setattr(d.pr, "resolve_oui_path", lambda x: None)
    assert d._oui_table() == {}                           # no OUI file → empty table
    d._OUI_TABLE = None


# --- run_discovery pipeline (every signal source stubbed; no network) ------- #
import asyncio  # noqa: E402


def _install_stubs(monkeypatch, *, is_alive=None, arp=None, proxy=None, ndp=None,
                   probe_open=(), nbns=None, snmp_info=None, ttl="", mdns=None, ssdp=None,
                   local=(None, set()), gateway=None, ptr=None, tls=None, snmp_arp=None,
                   rev_mdns=None, sys_mdns=None):
    monkeypatch.setattr(d, "_oui_table", lambda: {})
    # Hermetic by default: no gateway read from the host OS routing table, no real
    # PTR query or SNMP walk sent to it, and no real TLS handshake. ptr maps
    # ip -> name, tls maps (ip, port) -> cert, snmp_arp maps ip -> mac.
    monkeypatch.setattr(d, "_default_gateway", lambda: gateway)
    monkeypatch.setattr(d, "_gateway_ptr_names", lambda ips, server, timeout=1.0: dict(ptr or {}))
    monkeypatch.setattr(d, "_mdns_reverse_names", lambda ips, timeout=2.0: dict(rev_mdns or {}))
    monkeypatch.setattr(d, "_system_mdns_names", lambda timeout=2.0: dict(sys_mdns or {}))
    monkeypatch.setattr(d.tlsinspect, "inspect",
                        lambda ip, port, timeout=2.0: (tls or {}).get((ip, port)))
    monkeypatch.setattr(d.snmp, "arp_table", lambda ip, timeout=1.5: dict(snmp_arp or {}))

    class _Engine:
        def __init__(self, **kw): pass
        def is_alive(self, ip): return (is_alive or {}).get(ip, (False, "", [], 0))

    monkeypatch.setattr(d.pr, "DiscoveryEngine", _Engine)
    monkeypatch.setattr(d.pr, "_read_arp_table", lambda: dict(arp or {}))
    monkeypatch.setattr(d.pr, "_proxy_macs", lambda a, n: set(proxy or ()))
    monkeypatch.setattr(d.pr, "_mac_vendor", lambda mac, oui: "VendorX")
    monkeypatch.setattr(d.pr, "_read_ndp_table", lambda: dict(ndp or {}))
    monkeypatch.setattr(d, "_probe_pair", lambda pair: pair in set(probe_open))
    monkeypatch.setattr(d, "_reverse_dns", lambda ip: (ip, None))          # default: no DNS name
    monkeypatch.setattr(d, "nbns_names", lambda ips, t=1.0: dict(nbns or {}))
    monkeypatch.setattr(d.snmp, "sysinfo", lambda ip, timeout=1.0: (snmp_info or {}).get(ip, {}))
    monkeypatch.setattr(d, "os_hint", lambda ip: ttl)
    monkeypatch.setattr(d, "discover_mdns", lambda secs: dict(mdns or {}))
    monkeypatch.setattr(d, "discover_ssdp", lambda secs: dict(ssdp or {}))
    monkeypatch.setattr(d, "_local_identity", lambda: local)
    monkeypatch.setattr(d.scanner, "scan_capability", lambda: "unprivileged")


def _run(target):
    async def _go():
        return [s async for s in d.run_discovery(target, "sid")]
    return asyncio.run(_go())


def test_run_discovery_fuses_all_signals(monkeypatch):
    _install_stubs(
        monkeypatch,
        is_alive={"10.0.0.1": (True, "ping", [80], 7), "10.0.0.2": (True, "ping", [], 5)},
        arp={"10.0.0.1": "aa:bb:cc:dd:ee:01"},
        ndp={"aa:bb:cc:dd:ee:01": ["fe80::1"]},
        probe_open=[("10.0.0.2", 445)],
        nbns={"10.0.0.2": "WINPC"},
        snmp_info={},          # .1 stays unnamed → the SNMP block runs (and finds nothing)
        ttl="Linux / macOS / Unix",
    )
    final = _run("10.0.0.0/30")[-1]
    assert final.phase == d.ScanPhase.COMPLETE and final.progress == 100
    by_ip = {h.ip: h for h in final.hosts}
    assert set(by_ip) == {"10.0.0.1", "10.0.0.2"}
    assert by_ip["10.0.0.1"].mac == "aa:bb:cc:dd:ee:01" and by_ip["10.0.0.1"].vendor == "VendorX"
    assert by_ip["10.0.0.1"].ipv6 == ["fe80::1"]                # NDP correlation by MAC
    assert 80 in [p.port for p in by_ip["10.0.0.1"].ports]      # seed port from is_alive
    assert 445 in [p.port for p in by_ip["10.0.0.2"].ports]     # port-probe hit
    assert by_ip["10.0.0.2"].hostname == "WINPC"                # NBNS name
    assert final.message is None                                # ARP readable → no notice


def test_run_discovery_proxy_arp_skipped(monkeypatch):
    # A MAC flagged as proxy-ARP (a router answering for many IPs) is not a device.
    _install_stubs(
        monkeypatch,
        is_alive={"10.0.0.1": (False, "", [], 0)},
        arp={"10.0.0.2": "ff:ff:ff:00:00:01"},          # in-scope for /30, but proxied
        proxy={"ff:ff:ff:00:00:01"},
    )
    final = _run("10.0.0.0/30")[-1]
    assert all(h.ip != "10.0.0.2" for h in final.hosts)         # proxied entry dropped


def test_run_discovery_names_from_dns_and_snmp(monkeypatch):
    _install_stubs(
        monkeypatch,
        is_alive={"10.0.0.1": (True, "ping", [], 7), "10.0.0.2": (True, "ping", [], 7)},
        snmp_info={"10.0.0.2": {"name": "switch01", "descr": "Cisco IOS Software"}},
    )
    # .1 resolves via reverse-DNS; .2 has no DNS/NBNS name → SNMP names it.
    monkeypatch.setattr(d, "_reverse_dns",
                        lambda ip: (ip, "host1.local") if ip == "10.0.0.1" else (ip, None))
    by_ip = {h.ip: h for h in _run("10.0.0.0/30")[-1].hosts}
    assert by_ip["10.0.0.1"].hostname == "host1.local"          # reverse DNS
    assert by_ip["10.0.0.2"].hostname == "switch01"             # SNMP sysName
    assert by_ip["10.0.0.2"].os.startswith("Cisco")            # SNMP sysDescr → OS


def test_probe_pair_socket_error_is_false(monkeypatch):
    def _boom(*a, **k):
        raise OSError("no socket")

    monkeypatch.setattr(d.socket, "socket", _boom)
    assert d._probe_pair(("10.0.0.1", 80)) is False


def test_run_discovery_mdns_and_ssdp_enrichment(monkeypatch):
    _install_stubs(
        monkeypatch,
        is_alive={"10.0.0.1": (True, "ping", [], 7)},
        mdns={"10.0.0.1": {"hostname": "TV", "device_type": "Media / TV", "os": "tvOS"},
              "10.0.0.2": {"hostname": "Printer", "device_type": "Printer", "os": ""},  # new host
              "10.0.0.99": {"hostname": "outside", "device_type": "x"}},                # out of scope
        ssdp={"10.0.0.3": {"hostname": "Router", "manufacturer": "Acme",
                           "device_type": "Router / Gateway", "os": "Linux"},            # new host
              "10.0.0.99": {"hostname": "outside"}},                                     # out of scope
    )
    by_ip = {h.ip: h for h in _run("10.0.0.0/29")[-1].hosts}
    assert by_ip["10.0.0.1"].device_type == "Media / TV" and by_ip["10.0.0.1"].os == "tvOS"
    assert "10.0.0.2" in by_ip and by_ip["10.0.0.2"].device_type == "Printer"    # created via mDNS
    assert "10.0.0.3" in by_ip and by_ip["10.0.0.3"].vendor == "Acme"            # created via SSDP
    assert "10.0.0.99" not in by_ip                                              # out-of-scope skipped


def test_run_discovery_survives_enricher_exceptions(monkeypatch):
    _install_stubs(monkeypatch, is_alive={"10.0.0.1": (True, "ping", [80], 7)},
                   arp={"10.0.0.1": "aa:bb:cc:dd:ee:01"})

    def _boom(*a, **k):
        raise RuntimeError("feed down")

    monkeypatch.setattr(d, "nbns_names", _boom)
    monkeypatch.setattr(d.pr, "_read_ndp_table", _boom)
    monkeypatch.setattr(d, "discover_mdns", _boom)
    monkeypatch.setattr(d, "discover_ssdp", _boom)
    monkeypatch.setattr(d.snmp, "sysinfo", lambda i, timeout=1.0: (_ for _ in ()).throw(RuntimeError()))
    final = _run("10.0.0.0/30")[-1]
    assert final.phase == d.ScanPhase.COMPLETE                  # every failure swallowed


def test_run_discovery_port_probe_disabled(monkeypatch):
    _install_stubs(monkeypatch, is_alive={"10.0.0.1": (True, "ping", [80], 7)})
    monkeypatch.setattr(d, "PORT_PROBE", False)
    final = _run("10.0.0.0/30")[-1]
    assert final.phase == d.ScanPhase.COMPLETE
    assert next(h for h in final.hosts if h.ip == "10.0.0.1").ports == []   # probe skipped


# --- ARP visibility + the operator's own machine ---------------------------- #
_ARP_OUT = (
    "? (10.0.0.1) at 0:1b:2c:3:4:5 on en0 ifscope [ethernet]\n"
    "? (10.0.0.2) at (incomplete) on en0 ifscope [ethernet]\n"
    "? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n"
)


def test_read_arp_uses_plain_table_when_visible(monkeypatch):
    monkeypatch.setattr(d.pr, "_read_arp_table", lambda: {"10.0.0.1": "aa:bb:cc:dd:ee:01"})
    monkeypatch.setattr(d.scanner, "sudo_output", lambda argv: pytest.fail("sudo not needed"))
    assert d._read_arp() == {"10.0.0.1": "aa:bb:cc:dd:ee:01"}


def test_read_arp_rereads_hidden_table_under_sudo(monkeypatch):
    seen = {}
    monkeypatch.setattr(d.pr, "_read_arp_table", lambda: {})
    monkeypatch.setattr(d.scanner, "scan_capability", lambda: "sudo")
    monkeypatch.setattr(d.scanner, "sudo_output", lambda argv: seen.update(argv=argv) or _ARP_OUT)
    # Incomplete + multicast entries are skipped; short octets are zero-padded.
    assert d._read_arp() == {"10.0.0.1": "00:1b:2c:03:04:05"}
    assert seen["argv"][-1] == "-an"


def test_read_arp_hidden_without_elevation_stays_empty(monkeypatch):
    monkeypatch.setattr(d.pr, "_read_arp_table", lambda: {})
    monkeypatch.setattr(d.scanner, "scan_capability", lambda: "unprivileged")
    monkeypatch.setattr(d.scanner, "sudo_output", lambda argv: pytest.fail("cannot elevate"))
    assert d._read_arp() == {}
    monkeypatch.setattr(d.scanner, "scan_capability", lambda: "sudo")
    monkeypatch.setattr(d.scanner, "sudo_output", lambda argv: None)     # sudo refused
    assert d._read_arp() == {}


class _UdpProbe:
    def __init__(self, *a):
        self.closed = False

    def connect(self, addr):
        assert addr == ("8.8.8.8", 80)

    def getsockname(self):
        return ("10.0.0.7", 50000)

    def close(self):
        self.closed = True


def test_local_identity_reads_hostname_and_addresses(monkeypatch):
    monkeypatch.setattr(d.socket, "gethostname", lambda: "my-MacBook-Air.local")
    monkeypatch.setattr(d.socket, "socket", _UdpProbe)
    monkeypatch.setattr(d.socket, "getaddrinfo",
                        lambda name, port, fam: [(fam, 2, 17, "", ("10.0.0.9", 0))])
    assert d._local_identity() == ("my-MacBook-Air", {"10.0.0.7", "10.0.0.9"})


def test_local_identity_tolerates_os_errors(monkeypatch):
    def _oserror(*a, **k):
        raise OSError("unavailable")

    monkeypatch.setattr(d.socket, "gethostname", _oserror)
    monkeypatch.setattr(d.socket, "socket", _oserror)
    monkeypatch.setattr(d.socket, "getaddrinfo", lambda *a: pytest.fail("no name to resolve"))
    assert d._local_identity() == (None, set())

    monkeypatch.setattr(d.socket, "gethostname", lambda: "box")
    monkeypatch.setattr(d.socket, "getaddrinfo", _oserror)
    assert d._local_identity() == ("box", set())


def test_run_discovery_names_own_machine_and_flags_hidden_arp(monkeypatch):
    _install_stubs(
        monkeypatch,
        is_alive={"10.0.0.1": (True, "ping", [], 64), "10.0.0.2": (True, "ping", [], 64)},
        arp={},                                           # the OS hid the ARP table
        nbns={"10.0.0.1": "NASBOX"},
        ttl="Linux / macOS / Unix",
        local=("my-MacBook-Air", {"10.0.0.1", "10.0.0.2", "192.168.9.9"}),
    )
    final = _run("10.0.0.0/30")[-1]
    by_ip = {h.ip: h for h in final.hosts}
    assert by_ip["10.0.0.2"].hostname == "my-MacBook-Air"    # named from the OS
    assert by_ip["10.0.0.2"].os == "macOS (Apple)"           # which sharpens its OS family
    assert by_ip["10.0.0.1"].hostname == "NASBOX"            # an existing name is kept
    assert "192.168.9.9" not in by_ip                        # own addresses never add hosts
    assert final.message == d.ARP_HIDDEN_NOTE                # honest notice, not silent blanks


def test_run_discovery_own_machine_without_hostname(monkeypatch):
    _install_stubs(
        monkeypatch,
        is_alive={"10.0.0.2": (True, "ping", [], 64)},
        arp={"10.0.0.2": "aa:bb:cc:dd:ee:02"},
        local=(None, {"10.0.0.2"}),
    )
    final = _run("10.0.0.0/30")[-1]
    assert final.hosts[0].hostname is None and final.message is None


# --- scope notes: client isolation + scanning only a slice of a subnet ------ #

def test_default_gateway_linux_proc_route(monkeypatch):
    # Linux /proc/net/route: default route (dest 00000000, RTF_GATEWAY flag),
    # gateway stored little-endian hex -> 0102A8C0 is 192.168.2.1.
    table = (
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n"
        "eth0\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\n"
    )

    class _FH:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return table

    monkeypatch.setattr("builtins.open", lambda *a, **k: _FH())
    assert d._default_gateway() == "192.168.2.1"


def test_default_gateway_macos_route_command(monkeypatch):
    # No /proc on macOS -> fall back to parsing `route -n get default`.
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(d.shutil, "which", lambda name: "/sbin/route")

    class _CP:
        stdout = "   route to: default\n   gateway: 10.195.0.1\n   interface: en0\n"

    monkeypatch.setattr(d.subprocess, "run", lambda *a, **k: _CP())
    assert d._default_gateway() == "10.195.0.1"


def test_default_gateway_route_command_fails(monkeypatch):
    # /proc missing and the route subprocess errors -> empty output -> None.
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(d.shutil, "which", lambda name: "/sbin/route")
    monkeypatch.setattr(d.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("boom")))
    assert d._default_gateway() is None


def test_default_gateway_no_route_binary(monkeypatch):
    # /proc missing and no `route` binary at all -> None.
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(OSError()))
    monkeypatch.setattr(d.shutil, "which", lambda name: None)
    assert d._default_gateway() is None


def test_scope_note_helpers():
    # _target_networks keeps valid IPv4 CIDRs; skips blanks, IPv6 and junk.
    nets = d._target_networks("10.0.0.0/24, , ::1, nonsense, 192.168.5.7")
    assert [str(n) for n in nets] == ["10.0.0.0/24", "192.168.5.7/32"]
    # _slice_here returns the scanned net holding our own IP (bad addrs ignored),
    # and None when we are not scanning our own subnet.
    assert str(d._slice_here("10.0.0.0/24", {"10.0.0.9", "bad-ip"})) == "10.0.0.0/24"
    assert d._slice_here("10.0.0.0/24", {"192.168.1.9"}) is None
    # Nothing unusual -> no notes.
    assert d._scope_notes("10.0.0.0/24", {"10.0.0.9", "10.0.0.10"},
                          {"192.168.1.5"}, None, 254) == []
    # A malformed gateway string is ignored (no slice note, no crash).
    assert d._scope_notes("10.0.0.0/24", {"10.0.0.9", "10.0.0.10"},
                          {"10.0.0.9"}, "not-an-ip", 254) == []


def test_run_discovery_flags_client_isolation(monkeypatch):
    # A full /24 sweep where only our own device answers -> isolation note.
    _install_stubs(
        monkeypatch,
        is_alive={"10.0.0.50": (True, "ping", [], 64)},
        arp={"10.0.0.50": "aa:bb:cc:dd:ee:50"},        # ARP readable -> no ARP note
        local=("my-Mac", {"10.0.0.50"}),
        gateway=None,                                  # gateway unknown -> no slice note
    )
    final = _run("10.0.0.0/24")[-1]
    assert [h.ip for h in final.hosts] == ["10.0.0.50"]
    assert final.message == d._ISOLATION_NOTE.format(n=254)


def test_run_discovery_flags_subnet_slice(monkeypatch):
    # Our own IP is inside the scanned /24 but the gateway is outside it: the real
    # network is larger than the slice that was swept. A second host suppresses
    # the isolation note, isolating the slice note.
    _install_stubs(
        monkeypatch,
        is_alive={"10.195.94.142": (True, "ping", [], 64),
                  "10.195.94.7": (True, "ping", [], 64)},
        arp={"10.195.94.142": "aa:bb:cc:dd:ee:01"},    # ARP readable -> no ARP note
        local=("my-Mac", {"10.195.94.142"}),
        gateway="10.195.0.1",
    )
    final = _run("10.195.94.0/24")[-1]
    assert final.message == d._SLICE_NOTE.format(
        gw="10.195.0.1", net="10.195.94.0/24", prefix=24)


def test_run_discovery_eduroam_all_three_notes(monkeypatch):
    # The real eduroam case: only our own device answers, the gateway is outside
    # the scanned /24, and macOS hid the ARP table. All three notes, in order.
    _install_stubs(
        monkeypatch,
        is_alive={"10.195.94.142": (True, "ping", [], 64)},
        arp={},                                        # OS hid the ARP table
        local=("my-Mac", {"10.195.94.142"}),
        gateway="10.195.0.1",
    )
    final = _run("10.195.94.0/24")[-1]
    expected = " ".join([
        d._ISOLATION_NOTE.format(n=254),
        d._SLICE_NOTE.format(gw="10.195.0.1", net="10.195.94.0/24", prefix=24),
        d.ARP_HIDDEN_NOTE,
    ])
    assert final.message == expected


# --- gateway PTR: reverse names from the router's own DNS -------------------- #
import ipaddress as _ip  # noqa: E402
import struct as _struct  # noqa: E402


def _dns_encode(name):
    return b"".join(_struct.pack("B", len(p)) + p.encode() for p in name.split(".")) + b"\x00"


def _dns_ptr_response(qip, answer_name, *, tid=0x4547, an=1, rcode=0, atype=12):
    """Craft a DNS response to a PTR query for qip (answer NAME uses a 0xC00C
    compression pointer back to the question, like dnsmasq does)."""
    rev = _ip.ip_address(qip).reverse_pointer
    header = _struct.pack(">HHHHHH", tid, 0x8180 | rcode, 1, an, 0, 0)
    body = header + _dns_encode(rev) + _struct.pack(">HH", 12, 1)
    for _ in range(an):
        rdata = _dns_encode(answer_name)
        body += b"\xc0\x0c" + _struct.pack(">HHIH", atype, 1, 0, len(rdata)) + rdata
    return body


class _FakeSock:
    def __init__(self, resp=None, boom=False):
        self._resp, self._boom = resp, boom

    def settimeout(self, t): pass
    def sendto(self, data, addr): self.sent = (data, addr)

    def recvfrom(self, n):
        if self._boom:
            raise OSError("network down")
        return self._resp, ("10.0.0.1", 53)

    def close(self): self.closed = True


def _use_sock(monkeypatch, resp=None, boom=False):
    monkeypatch.setattr(d.socket, "socket", lambda *a, **k: _FakeSock(resp, boom))


def test_dns_name_parsing():
    # Inline labels ending in a zero octet.
    name, end = d._dns_name(_dns_encode("host.home"), 0)
    assert name == "host.home" and end == len(_dns_encode("host.home"))
    # A compression pointer (0xC0 0x05) jumps to an inline name later in the packet.
    buf = b"\xc0\x05" + b"\x00\x00\x00" + _dns_encode("x.y")
    name, end = d._dns_name(buf, 0)
    assert name == "x.y" and end == 2                    # end is just past the 2-byte pointer
    # Defensive: truncated pointer, truncated buffer, and a self-referential loop.
    assert d._dns_name(b"\xc0", 0) == ("", 0)            # pointer cut off
    assert d._dns_name(b"", 0) == ("", 0)                # nothing to read
    assert d._dns_name(b"\xc0\x00", 0)[0] == ""          # points at itself -> guard stops it


def test_ptr_query_success(monkeypatch):
    _use_sock(monkeypatch, resp=_dns_ptr_response("192.168.1.90", "iPhone.home"))
    assert d._ptr_query("192.168.1.90", "192.168.1.1", 0.5) == "iPhone.home"


def test_ptr_query_rejects_bad_ip():
    assert d._ptr_query("not-an-ip", "192.168.1.1") is None


def test_ptr_query_socket_error(monkeypatch):
    _use_sock(monkeypatch, boom=True)
    assert d._ptr_query("192.168.1.90", "192.168.1.1", 0.1) is None


def test_ptr_query_short_and_error_responses(monkeypatch):
    _use_sock(monkeypatch, resp=b"\x00\x00\x00")                       # < 12 bytes
    assert d._ptr_query("192.168.1.90", "192.168.1.1") is None
    _use_sock(monkeypatch, resp=_dns_ptr_response("192.168.1.90", "x.home", rcode=3))
    assert d._ptr_query("192.168.1.90", "192.168.1.1") is None        # NXDOMAIN
    _use_sock(monkeypatch, resp=_dns_ptr_response("192.168.1.90", "x", tid=0x1111))
    assert d._ptr_query("192.168.1.90", "192.168.1.1") is None        # wrong transaction id
    _use_sock(monkeypatch, resp=_dns_ptr_response("192.168.1.90", "x", an=0))
    assert d._ptr_query("192.168.1.90", "192.168.1.1") is None        # no answers


def test_ptr_query_non_ptr_answer_and_truncation(monkeypatch):
    # A non-PTR answer (e.g. type 5) is stepped over, yielding no name.
    _use_sock(monkeypatch, resp=_dns_ptr_response("192.168.1.90", "x.home", atype=5))
    assert d._ptr_query("192.168.1.90", "192.168.1.1") is None
    # Header claims an answer but the answer bytes are missing -> bail, not crash.
    rev = _ip.ip_address("192.168.1.90").reverse_pointer
    truncated = _struct.pack(">HHHHHH", 0x4547, 0x8180, 1, 1, 0, 0) \
        + _dns_encode(rev) + _struct.pack(">HH", 12, 1)
    _use_sock(monkeypatch, resp=truncated)
    assert d._ptr_query("192.168.1.90", "192.168.1.1") is None


def test_gateway_ptr_names(monkeypatch):
    assert d._gateway_ptr_names([], "10.0.0.1") == {}                 # nothing to resolve
    table = {"10.0.0.9": "nas.home", "10.0.0.10": None}
    monkeypatch.setattr(d, "_ptr_query", lambda ip, server, timeout=1.0: table.get(ip))
    assert d._gateway_ptr_names(["10.0.0.9", "10.0.0.10"], "10.0.0.1") == {"10.0.0.9": "nas.home"}


def test_run_discovery_gateway_ptr_fills_names(monkeypatch):
    # Reverse DNS finds nothing (public resolver), but the gateway's own DNS names
    # the DHCP clients. Those names land on the hosts.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.90": (True, "ping", [], 64),
                  "192.168.1.116": (True, "ping", [], 64)},
        arp={"192.168.1.90": "aa:bb:cc:dd:ee:90"},         # ARP readable -> no ARP note
        gateway="192.168.1.1",
        ptr={"192.168.1.90": "iPhone.home", "192.168.1.116": "wiz_4a06ba.home"},
    )
    by_ip = {h.ip: h for h in _run("192.168.1.0/24")[-1].hosts}
    assert by_ip["192.168.1.90"].hostname == "iPhone.home"
    assert by_ip["192.168.1.116"].hostname == "wiz_4a06ba.home"


def test_run_discovery_service_name_beats_gateway_ptr(monkeypatch):
    # A device-declared name (mDNS) must win over the router's bare DHCP label.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.90": (True, "ping", [], 64)},
        arp={"192.168.1.90": "aa:bb:cc:dd:ee:90"},
        mdns={"192.168.1.90": {"hostname": "santhas-iphone.local", "device_type": "Phone"}},
        gateway="192.168.1.1",
        ptr={"192.168.1.90": "iPhone.home"},               # would apply only if still unnamed
    )
    host = _run("192.168.1.0/24")[-1].hosts[0]
    assert host.hostname == "santhas-iphone.local"         # mDNS name kept, PTR skipped


def test_run_discovery_survives_gateway_ptr_failure(monkeypatch):
    # A failing gateway PTR lookup must not sink the scan; the host stays unnamed.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.90": (True, "ping", [], 64)},
        arp={"192.168.1.90": "aa:bb:cc:dd:ee:90"},
        gateway="192.168.1.1",
    )

    def _boom(*a, **k):
        raise RuntimeError("dns down")

    monkeypatch.setattr(d, "_gateway_ptr_names", _boom)
    final = _run("192.168.1.0/24")[-1]
    assert final.phase == d.ScanPhase.COMPLETE
    assert final.hosts[0].hostname is None


# --- reverse mDNS (.local device names, the Angry IP / Fing technique) ------- #

def test_strip_local():
    assert d._strip_local(None) is None
    assert d._strip_local("") is None
    assert d._strip_local(".local") is None                      # nothing left after the suffix
    assert d._strip_local("firestick.local.") == "firestick"     # trailing dot + suffix stripped
    assert d._strip_local("Vigneshs-MacBook-Air.local") == "Vigneshs-MacBook-Air"
    assert d._strip_local("printer") == "printer"                # no suffix -> unchanged


def test_mdns_ptr_query_bytes():
    rev = _ip.ip_address("192.168.1.181").reverse_pointer
    pkt = d._mdns_ptr_query(rev)
    tid, flags, qd, an, ns, ar = _struct.unpack(">HHHHHH", pkt[:12])
    assert (tid, flags, qd, an) == (0x4547, 0x0000, 1, 0)        # one question, no RD
    qtype, qclass = _struct.unpack(">HH", pkt[-4:])
    assert qtype == 12 and qclass == 0x8001                      # PTR, QU (unicast-response) bit set
    assert _dns_encode(rev) in pkt                               # the reverse pointer is the question


def test_parse_mdns_ptrs():
    # A well-formed PTR answer yields (owner, target).
    resp = _dns_ptr_response("192.168.1.181", "Vigneshs-MacBook-Air.local")
    rev = _ip.ip_address("192.168.1.181").reverse_pointer
    assert d._parse_mdns_ptrs(resp) == [(rev, "Vigneshs-MacBook-Air.local")]
    # A short packet and a non-PTR answer both yield nothing.
    assert d._parse_mdns_ptrs(b"\x00\x00\x00") == []
    assert d._parse_mdns_ptrs(_dns_ptr_response("192.168.1.181", "x.local", atype=5)) == []
    # Header claims an answer but the bytes are missing -> bail, not crash.
    truncated = _struct.pack(">HHHHHH", 0x4547, 0x8400, 1, 1, 0, 0) \
        + _dns_encode(rev) + _struct.pack(">HH", 12, 1)
    assert d._parse_mdns_ptrs(truncated) == []


class _FakeMDNSSock:
    """A UDP socket stand-in that records sends and replays canned responses."""

    def __init__(self, responses, send_boom=False):
        self._responses = list(responses)
        self._send_boom = send_boom
        self.sent, self.closed = [], False

    def setsockopt(self, *a): pass
    def settimeout(self, t): pass

    def sendto(self, data, addr):
        if self._send_boom:
            raise OSError("no route to multicast group")
        self.sent.append((data, addr))

    def recvfrom(self, n):
        if self._responses:
            return self._responses.pop(0), (d._MDNS_ADDR, d._MDNS_PORT)
        raise socket.timeout("done")                             # drains the listen loop

    def close(self): self.closed = True


def test_mdns_reverse_names_empty_and_bad_ip():
    assert d._mdns_reverse_names([]) == {}                       # nothing to ask
    assert d._mdns_reverse_names(["not-an-ip"]) == {}            # unparseable -> no query


def test_mdns_reverse_names_resolves(monkeypatch):
    sock = _FakeMDNSSock([
        _dns_ptr_response("192.168.1.181", "Vigneshs-MacBook-Air.local"),
        _dns_ptr_response("192.168.1.90", "iPhone.local"),
    ])
    monkeypatch.setattr(d.socket, "socket", lambda *a, **k: sock)
    out = d._mdns_reverse_names(["192.168.1.181", "192.168.1.90", "192.168.1.5"], timeout=0.2)
    assert out == {"192.168.1.181": "Vigneshs-MacBook-Air", "192.168.1.90": "iPhone"}
    assert len(sock.sent) == 3 and sock.closed                   # one query per address, cleaned up


def test_mdns_reverse_names_socket_error(monkeypatch):
    def _boom(*a, **k):
        raise OSError("local network blocked")

    monkeypatch.setattr(d.socket, "socket", _boom)
    assert d._mdns_reverse_names(["192.168.1.181"]) == {}        # degrades silently


def test_mdns_reverse_names_times_out_quietly(monkeypatch):
    sock = _FakeMDNSSock([])                                     # device never answers
    monkeypatch.setattr(d.socket, "socket", lambda *a, **k: sock)
    assert d._mdns_reverse_names(["192.168.1.181"], timeout=0.05) == {}
    assert sock.closed


def test_mdns_reverse_names_send_error_is_swallowed(monkeypatch):
    # A multicast send blocked by the OS (e.g. Local Network privacy) is ignored.
    sock = _FakeMDNSSock([], send_boom=True)
    monkeypatch.setattr(d.socket, "socket", lambda *a, **k: sock)
    assert d._mdns_reverse_names(["192.168.1.181"], timeout=0.05) == {}
    assert sock.sent == [] and sock.closed                       # send raised, nothing recorded


def test_mdns_reverse_names_deadline_passed(monkeypatch):
    # With no time budget the listen loop exits immediately, before reading a reply.
    sock = _FakeMDNSSock([_dns_ptr_response("192.168.1.181", "x.local")])
    monkeypatch.setattr(d.socket, "socket", lambda *a, **k: sock)
    assert d._mdns_reverse_names(["192.168.1.181"], timeout=0.0) == {}
    assert len(sock.sent) == 1 and sock.closed                   # queried, but never listened


def test_run_discovery_reverse_mdns_beats_gateway_ptr(monkeypatch):
    # The real fix: a quiet host that only the router labels ("MAC-82A038") gets
    # its authoritative `.local` name from reverse mDNS, which wins over the PTR.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.181": (True, "ping", [], 64)},
        arp={"192.168.1.181": "aa:bb:cc:dd:ee:81"},
        gateway="192.168.1.1",
        rev_mdns={"192.168.1.181": "Vigneshs-MacBook-Air"},
        ptr={"192.168.1.181": "MAC-82A038"},                    # router's bare DHCP label
    )
    host = _run("192.168.1.0/24")[-1].hosts[0]
    assert host.hostname == "Vigneshs-MacBook-Air"              # mDNS name kept, PTR skipped


def test_run_discovery_survives_reverse_mdns_failure(monkeypatch):
    # A failing reverse-mDNS pass must not sink the scan; gateway PTR still fills in.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.181": (True, "ping", [], 64)},
        arp={"192.168.1.181": "aa:bb:cc:dd:ee:81"},
        gateway="192.168.1.1",
        ptr={"192.168.1.181": "MAC-82A038"},
    )

    def _boom(*a, **k):
        raise RuntimeError("multicast down")

    monkeypatch.setattr(d, "_mdns_reverse_names", _boom)
    host = _run("192.168.1.0/24")[-1].hosts[0]
    assert host.hostname == "MAC-82A038"                        # fell through to gateway PTR, no crash


# --- system mDNS daemon fallback (macOS Local Network privacy work-around) --- #

# A trimmed `dns-sd -Z _airplay._tcp local.` dump: the SRV line carries the host.
_DNS_SD_Z = (
    "_airplay._tcp                                   PTR     "
    "Vignesh\\226\\128\\153s\\032MacBook\\032Air._airplay._tcp\n"
    "Vignesh's\\032MacBook\\032Air._airplay._tcp     SRV     0 0 7000 "
    "Vigneshs-MacBook-Air.local. ; Replace with unicast FQDN of target host\n"
)
_DNS_SD_G = (
    "Timestamp     A/R  Flags         IF  Hostname                     Address        TTL\n"
    " 1:40:16.578  Add  40000002      11  Vigneshs-MacBook-Air.local.  192.168.1.181  4500\n"
)


def test_parse_dns_sd_hosts():
    assert d._parse_dns_sd_hosts(_DNS_SD_Z) == {"Vigneshs-MacBook-Air.local"}
    assert d._parse_dns_sd_hosts("") == set()                   # nothing to parse
    assert d._parse_dns_sd_hosts("no srv records here") == set()


def test_parse_dns_sd_ipv4():
    assert d._parse_dns_sd_ipv4(_DNS_SD_G) == "192.168.1.181"
    assert d._parse_dns_sd_ipv4("nothing numeric") is None
    assert d._parse_dns_sd_ipv4("addr 0.0.0.0 No Such Record") is None   # unspecified skipped
    # The regex can match an out-of-range dotted quad; ip_address rejects it, so skip to the real one.
    assert d._parse_dns_sd_ipv4("bogus 999.1.1.1 real 192.168.1.5") == "192.168.1.5"


def test_as_text():
    assert d._as_text(None) == ""
    assert d._as_text(b"bytes\xff") == "bytes�"            # undecodable byte replaced, not raised
    assert d._as_text("already str") == "already str"


class _FakeProc:
    def __init__(self, stdout): self.stdout = stdout


def test_run_dns_sd_success(monkeypatch):
    monkeypatch.setattr(d.subprocess, "run", lambda *a, **k: _FakeProc("ok output"))
    assert d._run_dns_sd("/usr/bin/dns-sd", ["-Z", "_x._tcp", "local."], 1.0) == "ok output"
    monkeypatch.setattr(d.subprocess, "run", lambda *a, **k: _FakeProc(None))
    assert d._run_dns_sd("/usr/bin/dns-sd", ["-Z"], 1.0) == ""   # None stdout -> empty


def test_run_dns_sd_timeout_returns_partial(monkeypatch):
    # dns-sd never exits, so a timeout is normal; its partial output is the result,
    # and on the kill path it can arrive as bytes even under text=True.
    def _timeout(*a, **k):
        raise d.subprocess.TimeoutExpired(cmd="dns-sd", timeout=1.0, output=b"partial\xffdump")

    monkeypatch.setattr(d.subprocess, "run", _timeout)
    assert d._run_dns_sd("/usr/bin/dns-sd", ["-Z"], 1.0) == "partial�dump"


def test_system_mdns_names_non_darwin(monkeypatch):
    monkeypatch.setattr(d.sys, "platform", "linux")
    assert d._system_mdns_names() == {}                         # Linux uses the in-process browse


def test_system_mdns_names_no_tool(monkeypatch):
    monkeypatch.setattr(d.sys, "platform", "darwin")
    monkeypatch.setattr(d.shutil, "which", lambda _: None)      # dns-sd not installed
    assert d._system_mdns_names() == {}


def test_system_mdns_names_resolves(monkeypatch):
    monkeypatch.setattr(d.sys, "platform", "darwin")
    monkeypatch.setattr(d.shutil, "which", lambda _: "/usr/bin/dns-sd")

    def _fake(binary, args, timeout):
        if args[0] == "-Z":                                     # browse: only airplay has our host
            return _DNS_SD_Z if args[1] == "_airplay._tcp" else ""
        return _DNS_SD_G                                        # -Gv4 resolve -> the address

    monkeypatch.setattr(d, "_run_dns_sd", _fake)
    assert d._system_mdns_names(timeout=0.2) == {"192.168.1.181": "Vigneshs-MacBook-Air"}


def test_system_mdns_names_nothing_found(monkeypatch):
    monkeypatch.setattr(d.sys, "platform", "darwin")
    monkeypatch.setattr(d.shutil, "which", lambda _: "/usr/bin/dns-sd")
    monkeypatch.setattr(d, "_run_dns_sd", lambda *a, **k: "")   # no browse hits -> empty, no resolve
    assert d._system_mdns_names() == {}


def test_run_discovery_system_mdns_beats_gateway_ptr(monkeypatch):
    # The macOS fix end to end: the daemon names the quiet host, the router's
    # placeholder label never applies.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.181": (True, "ping", [], 64)},
        arp={"192.168.1.181": "aa:bb:cc:dd:ee:81"},
        gateway="192.168.1.1",
        ptr={"192.168.1.181": "MAC-82A038"},
    )
    monkeypatch.setattr(d, "_system_mdns_names", lambda: {"192.168.1.181": "Vigneshs-MacBook-Air",
                                                          "127.0.0.1": "self"})  # self ignored (not in scope)
    host = _run("192.168.1.0/24")[-1].hosts[0]
    assert host.hostname == "Vigneshs-MacBook-Air"


def test_run_discovery_survives_system_mdns_failure(monkeypatch):
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.181": (True, "ping", [], 64)},
        arp={"192.168.1.181": "aa:bb:cc:dd:ee:81"},
        gateway="192.168.1.1",
        ptr={"192.168.1.181": "MAC-82A038"},
    )

    def _boom(*a, **k):
        raise RuntimeError("dns-sd crashed")

    monkeypatch.setattr(d, "_system_mdns_names", _boom)
    host = _run("192.168.1.0/24")[-1].hosts[0]
    assert host.hostname == "MAC-82A038"                        # failure swallowed, PTR still fills


# --- TLS certificate inspection (names + expiry from TLS services) ---------- #

def _cert(**over):
    base = {"port": 443, "subject": "nas.home", "issuer": "nas.home", "sans": ["nas.home"],
            "not_before": "2026-01-01", "not_after": "2027-01-01",
            "self_signed": True, "issues": ["self-signed"]}
    base.update(over)
    return base


def test_run_discovery_tls_cert_fills_name_and_attaches(monkeypatch):
    # .50 presents a cert (names it + attaches details); .51 has 443 open but no
    # cert (covers the "no cert" skip) and stays unnamed.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.50": (True, "ping", [], 64),
                  "192.168.1.51": (True, "ping", [], 64)},
        arp={"192.168.1.50": "aa:bb:cc:dd:ee:50"},
        probe_open=[("192.168.1.50", 443), ("192.168.1.51", 443)],
        tls={("192.168.1.50", 443): _cert()},          # .51 absent -> inspect returns None
    )
    by_ip = {h.ip: h for h in _run("192.168.1.0/24")[-1].hosts}
    assert by_ip["192.168.1.50"].hostname == "nas.home"
    cert = by_ip["192.168.1.50"].tls[0]
    assert cert.self_signed and cert.issues == ["self-signed"] and cert.port == 443
    assert by_ip["192.168.1.51"].tls == [] and by_ip["192.168.1.51"].hostname is None


def test_run_discovery_mdns_name_beats_tls_cert(monkeypatch):
    # A device-declared mDNS name wins, but the cert is still attached.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.50": (True, "ping", [], 64)},
        arp={"192.168.1.50": "aa:bb:cc:dd:ee:50"},
        probe_open=[("192.168.1.50", 443)],
        mdns={"192.168.1.50": {"hostname": "living-room-tv.local", "device_type": "Media / TV"}},
        tls={("192.168.1.50", 443): _cert(subject="generic")},
    )
    host = _run("192.168.1.0/24")[-1].hosts[0]
    assert host.hostname == "living-room-tv.local"     # mDNS kept
    assert host.tls[0].subject == "generic"            # cert still attached


def test_run_discovery_survives_tls_failure(monkeypatch):
    # A crashing cert reader must not sink the scan.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.50": (True, "ping", [], 64)},
        arp={"192.168.1.50": "aa:bb:cc:dd:ee:50"},
        probe_open=[("192.168.1.50", 443)],
    )

    def _boom(ip, port, timeout=2.0):
        raise RuntimeError("tls down")

    monkeypatch.setattr(d.tlsinspect, "inspect", _boom)
    final = _run("192.168.1.0/24")[-1]
    assert final.phase == d.ScanPhase.COMPLETE
    assert final.hosts[0].tls == []


# --- MAC/vendor recovery from the gateway's SNMP ARP table ------------------ #

def test_run_discovery_recovers_mac_from_gateway_snmp(monkeypatch):
    # The OS hid the ARP table (no local MAC); the gateway's SNMP ARP cache has it.
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.90": (True, "ping", [], 64)},
        arp={},                                            # OS hid the ARP table
        gateway="192.168.1.1",
        snmp_arp={"192.168.1.90": "aa:bb:cc:dd:ee:90"},
    )
    host = _run("192.168.1.0/24")[-1].hosts[0]
    assert host.mac == "aa:bb:cc:dd:ee:90"
    assert host.vendor == "VendorX"                        # OUI-resolved from the recovered MAC


def test_run_discovery_survives_snmp_arp_failure(monkeypatch):
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.90": (True, "ping", [], 64)},
        arp={},
        gateway="192.168.1.1",
    )

    def _boom(ip, timeout=1.5):
        raise RuntimeError("snmp down")

    monkeypatch.setattr(d.snmp, "arp_table", _boom)
    final = _run("192.168.1.0/24")[-1]
    assert final.phase == d.ScanPhase.COMPLETE and final.hosts[0].mac is None


# --- rogue / spoof detection (a MAC shared across IPs) ---------------------- #

def _host(ip, mac):
    return d.Host(ip=ip, status=d.HostStatus.UP, mac=mac)


def test_flag_mac_anomalies_shared_and_unique():
    hosts = {
        "192.168.1.5": _host("192.168.1.5", "AA:BB:CC:DD:EE:FF"),
        "192.168.1.9": _host("192.168.1.9", "aa:bb:cc:dd:ee:ff"),   # same MAC (case-insensitive)
        "192.168.1.1": _host("192.168.1.1", "11:22:33:44:55:66"),   # unique -> not flagged
        "192.168.1.7": _host("192.168.1.7", None),                  # no MAC -> ignored
    }
    n = d._flag_mac_anomalies(hosts, gateway="192.168.1.1")
    assert n == 2
    assert "shares its MAC" in hosts["192.168.1.5"].anomalies[0]
    assert hosts["192.168.1.1"].anomalies == [] and hosts["192.168.1.7"].anomalies == []


def test_flag_mac_anomalies_gateway_impersonation():
    hosts = {
        "192.168.1.1": _host("192.168.1.1", "aa:bb:cc:00:00:01"),
        "192.168.1.50": _host("192.168.1.50", "aa:bb:cc:00:00:01"),  # same MAC as the gateway
    }
    assert d._flag_mac_anomalies(hosts, gateway="192.168.1.1") == 2
    impersonator = hosts["192.168.1.50"].anomalies[0]
    assert "gateway" in impersonator and "ARP spoofing" in impersonator
    assert "gateway" not in hosts["192.168.1.1"].anomalies[0]       # the gateway gets the generic note


def test_run_discovery_flags_shared_mac(monkeypatch):
    _install_stubs(
        monkeypatch,
        is_alive={"192.168.1.5": (True, "ping", [], 64), "192.168.1.9": (True, "ping", [], 64)},
        arp={"192.168.1.5": "aa:bb:cc:dd:ee:ff", "192.168.1.9": "aa:bb:cc:dd:ee:ff"},
    )
    final = _run("192.168.1.0/24")[-1]
    by_ip = {h.ip: h for h in final.hosts}
    assert by_ip["192.168.1.5"].anomalies and by_ip["192.168.1.9"].anomalies
    assert "share a MAC" in (final.message or "")
