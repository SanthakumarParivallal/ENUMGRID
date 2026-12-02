"""
models.py: Pydantic models for the Two-Tiered Scan Pipeline.

These are the canonical server-side definitions. The frontend's
`src/lib/schema.js` mirrors them field-for-field, so a serialized `ScanState`
drops straight into the React reducer with no translation layer.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field


class ScanPhase(str, Enum):
    """Phases of the pipeline (Ping Sweep -> Nmap Service Scan)."""

    IDLE = "Idle"
    PING_SWEEP = "Ping Sweep"
    NMAP_ENUMERATION = "Nmap Enumeration"
    COMPLETE = "Complete"
    HALTED = "Halted"
    ERROR = "Error"


class HostStatus(str, Enum):
    UP = "up"
    DOWN = "down"
    UNKNOWN = "unknown"


class PortState(str, Enum):
    OPEN = "open"
    FILTERED = "filtered"
    CLOSED = "closed"
    OPEN_FILTERED = "open|filtered"


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Vuln(BaseModel):
    """A finding from an NSE vuln script (or the offline mock).

    `confidence` records *how* the finding was established, so the UI can be
    honest about false-positive risk:
      * "confirmed": an NSE script actively tested the host and reported it
        VULNERABLE (high confidence);
      * "version":   inferred from the detected product/version or CPE
        (vulners / offline reference / a referenced CVE). Accurate in general
        but can be a false positive when a vendor backported the fix without
        bumping the version, so it's flagged "verify".
    """

    id: str  # CVE id when available, else the script name
    title: str = ""
    severity: Severity = Severity.INFO
    cvss: float | None = None  # CVSS base score (from the `vulners` script)
    output: str = ""  # trimmed raw script output
    url: str = ""  # authoritative reference (NVD CVE page), clickable in the UI
    confidence: str = ""  # "confirmed" | "version"  (basis of the finding)
    # Real-world prioritization signals (so "which of 40 CVEs matters first?"):
    kev: bool = False           # in CISA's Known Exploited Vulnerabilities catalog
    epss: float | None = None   # FIRST EPSS exploit-in-the-wild probability (0..1)


class Port(BaseModel):
    port: int
    protocol: Protocol = Protocol.TCP
    service: str = "unknown"
    version: str = ""
    # nmap's service/version-detection confidence, 1 (low) to 10 (high). 10 means
    # the service was confirmed by an active probe; a low value means it was
    # guessed from the port-number table. Surfaced so accuracy can be reported
    # *by confidence* (a high-confidence detection is far more trustworthy than a
    # port-table guess) and so the UI can flag "verify" on low-confidence hits.
    # None when nmap reported no confidence (e.g. a bare port-state scan).
    conf: int | None = None
    state: PortState = PortState.OPEN
    critical: bool = False
    vulns: list[Vuln] = Field(default_factory=list)


class TlsCert(BaseModel):
    """The X.509 certificate a TLS service presents, read as-is (the chain is not
    verified, since a self-signed cert is normal on a LAN). A device with no DNS
    name is often named by its own cert; an expired or self-signed cert is a real,
    reportable fact. Every field is read from the certificate, never inferred."""

    port: int
    subject: str = ""                              # subject common name
    issuer: str = ""                               # issuer common name
    sans: list[str] = Field(default_factory=list)  # subjectAltName entries
    not_before: str = ""                           # validity start (ISO date)
    not_after: str = ""                            # validity end (ISO date)
    self_signed: bool = False
    issues: list[str] = Field(default_factory=list)  # e.g. "expired", "self-signed"


class RiskScore(BaseModel):
    """A prioritisation score for one host, derived only from facts the scan
    already established (CVEs with their KEV/EPSS signals, TLS problems, L2
    anomalies, exposed sensitive services). The rubric is documented in
    ``docs/RISK_SCORING.md`` and computed by ``backend/risk.py``; nothing here is
    probed or inferred beyond re-weighting existing findings."""

    score: int = 0                                   # composite risk, 0 to 100
    band: str = "minimal"                            # minimal|low|medium|high|critical
    factors: list[str] = Field(default_factory=list)  # top contributors, worst first


class Host(BaseModel):
    ip: str
    hostname: str | None = None
    status: HostStatus = HostStatus.UNKNOWN
    os: str = "Unknown"
    mac: str | None = None          # L2 address (local subnet, from ARP)
    vendor: str | None = None       # OUI vendor or "(private/random)"
    ipv6: list[str] = Field(default_factory=list)  # IPv6 addrs (NDP cache, same MAC)
    device_type: str = ""           # heuristic type (Router/Phone/Printer/...), not nmap -O
    discovered_via: str = ""        # "icmp" / "arp" / "tcp/<port>" / "mdns" / "ssdp"
    scanning: bool = False
    # When the backend lacks root (and no passwordless sudo), root-only scan flags
    # (-sS/-sU/-O) are auto-rewritten to unprivileged equivalents so the scan still
    # runs; this records what was adapted, e.g. "UDP scan needs root, so TCP
    # connect ran instead". Empty when the scan ran exactly as requested.
    scan_note: str = ""
    # Set when the port results are incomplete: nmap gave up on a slow host at its
    # --host-timeout (so "no ports" would be a false claim), or the results come
    # from the faster timeout retry. Empty when the scan completed normally.
    scan_warning: str = ""
    ports: list[Port] = Field(default_factory=list)
    vulns: list[Vuln] = Field(default_factory=list)  # host-level NSE findings
    tls: list[TlsCert] = Field(default_factory=list)  # certs read from TLS ports
    anomalies: list[str] = Field(default_factory=list)  # L2 security flags (e.g. a shared MAC)
    # Composite prioritisation score, set on the final snapshot by `risk.annotate`.
    # None until scored (e.g. mid-scan snapshots), so the UI can tell "not yet
    # scored" apart from "scored zero".
    risk: RiskScore | None = None


class ScanState(BaseModel):
    """A single streamed snapshot of the whole scan: the SSE frame payload."""

    scan_id: str | None = None
    target: str = ""
    progress: int = 0  # 0..100
    phase: ScanPhase = ScanPhase.IDLE
    hosts: list[Host] = Field(default_factory=list)
    started_at: float | None = None
    finished_at: float | None = None
    message: str | None = None  # operator-readable note (e.g. why a scan was refused)
