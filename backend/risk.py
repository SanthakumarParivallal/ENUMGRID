"""
risk.py: a transparent, per-host risk score for prioritisation.

A scan can surface forty findings across a dozen hosts. The operator's real
question is "which host do I fix first?". This module answers it with a single
0 to 100 score per host, derived only from facts the scan already established:
confirmed or version-matched CVEs (with their KEV and EPSS prioritisation
signals), TLS certificate problems, layer-2 anomalies, and exposed sensitive
services. Nothing here probes the network or infers a finding; it re-weights
what discovery and the service scan already found.

The rubric is deliberately simple and additive so every point is explainable.
The score is the capped sum of four components, each itself capped so no single
dimension can run away:

  * vulnerabilities: the dominant term. Each CVE contributes a severity base,
    multiplied when it is in CISA's KEV catalogue (actively exploited) and
    increased by its EPSS exploit probability. A version-matched (not actively
    confirmed) finding is discounted, mirroring the tool's honesty about
    backport false positives. The strongest finding counts in full and the rest
    add with diminishing weight, so both "one terrible bug" and "many bugs"
    raise the score without either dominating unfairly.
  * layer-2 anomalies: a shared or impersonated MAC is a strong, high-signal
    indicator of spoofing, so each one adds a large fixed amount.
  * TLS: an expired or self-signed certificate is a real hygiene fact (common on
    a LAN, so weighted modestly).
  * exposure: cleartext, remote-administration and datastore services on the
    wire are attack surface even with no known CVE, plus a small term for raw
    open-port breadth.

The bands (minimal, low, medium, high, critical) are the thresholds the
dashboard colours by. The weights are named constants below and the methodology
is documented in ``docs/RISK_SCORING.md``; the same rubric is implemented in the
frontend (``frontend/src/lib/risk.js``) and both are checked against the shared
conformance corpus ``docs/risk_scoring_corpus.json``, so the two tiers cannot
silently drift. See [[shared-validator-asymmetry]] for why that matters.

Pure and dependency-free: ``score_host`` is a total function of one ``Host`` and
``annotate`` sets ``host.risk`` on every host in a ``ScanState``.
"""

from __future__ import annotations

import math

from models import Host, Port, RiskScore, ScanState, Vuln

# --------------------------------------------------------------------------- #
# Weights (the rubric). Tunable, documented, and mirrored in risk.js.
# --------------------------------------------------------------------------- #
# Vulnerability term.
SEVERITY_BASE = {
    "critical": 55.0,
    "high": 35.0,
    "medium": 15.0,
    "low": 5.0,
    "info": 0.0,
}
KEV_MULTIPLIER = 1.4          # actively exploited (CISA KEV)
EPSS_WEIGHT = 25.0            # added as epss * EPSS_WEIGHT (exploit-in-the-wild probability)
VERSION_DISCOUNT = 0.75       # version-matched finding (not actively confirmed)
BREADTH_WEIGHT = 0.35         # weight on every finding after the strongest
VULN_CAP = 75.0

# Layer-2 anomaly term (spoofing / shared MAC).
ANOMALY_EACH = 22.0
ANOMALY_CAP = 30.0

# TLS certificate term.
TLS_EXPIRED = 9.0
TLS_SELF_SIGNED = 4.0
TLS_OTHER = 3.0
TLS_CAP = 14.0

# Exposure term (sensitive services + raw open-port breadth).
SENSITIVE_EACH = 6.0
SENSITIVE_CAP = 18.0
OPEN_PORT_WEIGHT = 0.5
OPEN_PORT_CAP = 8.0
EXPOSURE_CAP = 22.0

# Band thresholds (lower bound, inclusive), worst first.
BANDS = (
    (75, "critical"),
    (50, "high"),
    (30, "medium"),
    (12, "low"),
    (0, "minimal"),
)

# Sensitive services keyed by well-known port: cleartext protocols, remote
# administration and datastores that are high-value on the wire with or without
# a known CVE. The label is what the factor string names.
SENSITIVE_PORTS = {
    21: "FTP",
    23: "Telnet",
    512: "rexec",
    513: "rlogin",
    514: "rsh",
    135: "MS-RPC",
    139: "NetBIOS",
    445: "SMB",
    3389: "RDP",
    5900: "VNC",
    5901: "VNC",
    1433: "MSSQL",
    3306: "MySQL",
    5432: "PostgreSQL",
    1521: "Oracle DB",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "memcached",
    2375: "Docker API",
    161: "SNMP",
}

_OPEN_STATES = {"open", "open|filtered"}


def band_for(score: float) -> str:
    """The band label for a numeric score (worst matching threshold wins)."""
    for threshold, label in BANDS:
        if score >= threshold:
            return label
    return "minimal"


def _sev_str(vuln: Vuln) -> str:
    sev = getattr(vuln, "severity", "info")
    return str(getattr(sev, "value", sev)).lower()


def _vuln_weight(vuln: Vuln) -> float:
    """Raw weight of a single finding, before breadth discounting."""
    weight = SEVERITY_BASE.get(_sev_str(vuln), 0.0)
    if getattr(vuln, "kev", False):
        weight *= KEV_MULTIPLIER
    epss = getattr(vuln, "epss", None)
    if isinstance(epss, (int, float)) and epss > 0:
        weight += float(epss) * EPSS_WEIGHT
    if getattr(vuln, "confidence", "") == "version":
        weight *= VERSION_DISCOUNT
    return weight


def _vuln_label(vuln: Vuln) -> str:
    bits = [str(getattr(vuln, "id", "") or "finding"), _sev_str(vuln)]
    tags = []
    if getattr(vuln, "kev", False):
        tags.append("KEV")
    epss = getattr(vuln, "epss", None)
    if isinstance(epss, (int, float)) and epss > 0:
        tags.append(f"EPSS {float(epss):.2f}")
    if getattr(vuln, "confidence", "") == "version":
        tags.append("version-matched")
    suffix = f" ({', '.join(tags)})" if tags else ""
    return f"{bits[0]} [{bits[1]}]{suffix}"


def _all_vulns(host: Host) -> list[Vuln]:
    out: list[Vuln] = list(getattr(host, "vulns", []) or [])
    for port in getattr(host, "ports", []) or []:
        out.extend(getattr(port, "vulns", []) or [])
    return out


def _is_open(port: Port) -> bool:
    state = getattr(port, "state", "")
    return str(getattr(state, "value", state)) in _OPEN_STATES


def score_host(host: Host) -> RiskScore:
    """Compute the composite risk score, band and top factors for one host.

    Total function: a host with no findings scores 0 ("minimal"). The returned
    ``factors`` are the contributing reasons, worst first, capped to the few that
    matter so the UI can show "why" without a wall of text.
    """
    factors: list[tuple[float, str]] = []

    # --- Vulnerabilities (strongest in full, rest with diminishing weight) ---
    weighted = sorted(
        ((_vuln_weight(v), v) for v in _all_vulns(host)),
        key=lambda pair: pair[0],
        reverse=True,
    )
    vuln_component = 0.0
    for idx, (weight, vuln) in enumerate(weighted):
        if weight <= 0.0:
            continue
        contribution = weight if idx == 0 else weight * BREADTH_WEIGHT
        vuln_component += contribution
        factors.append((contribution, _vuln_label(vuln)))
    vuln_component = min(vuln_component, VULN_CAP)

    # --- Layer-2 anomalies (spoofing / shared MAC) ---
    anomalies = [a for a in (getattr(host, "anomalies", []) or []) if a]
    anomaly_component = min(len(anomalies) * ANOMALY_EACH, ANOMALY_CAP)
    for anomaly in anomalies:
        factors.append((ANOMALY_EACH, f"L2 anomaly: {anomaly}"))

    # --- TLS certificate problems ---
    tls_component = 0.0
    for cert in getattr(host, "tls", []) or []:
        issues = [str(i).lower() for i in (getattr(cert, "issues", []) or [])]
        port = getattr(cert, "port", 0)
        for issue in issues:
            if "expired" in issue:
                value = TLS_EXPIRED
            elif "self-signed" in issue or "self signed" in issue:
                value = TLS_SELF_SIGNED
            else:
                value = TLS_OTHER
            tls_component += value
            factors.append((value, f"TLS {issue} on :{port}"))
    tls_component = min(tls_component, TLS_CAP)

    # --- Exposure (sensitive services + open-port breadth) ---
    open_ports = [p for p in (getattr(host, "ports", []) or []) if _is_open(p)]
    sensitive = 0.0
    for port in open_ports:
        num = getattr(port, "port", 0)
        label = SENSITIVE_PORTS.get(num)
        if label is None and getattr(port, "critical", False):
            label = getattr(port, "service", "") or "service"
        if label is not None:
            sensitive += SENSITIVE_EACH
            factors.append((SENSITIVE_EACH, f"exposed {label} (:{num})"))
    sensitive = min(sensitive, SENSITIVE_CAP)
    breadth = min(len(open_ports) * OPEN_PORT_WEIGHT, OPEN_PORT_CAP)
    exposure_component = min(sensitive + breadth, EXPOSURE_CAP)

    total = vuln_component + anomaly_component + tls_component + exposure_component
    score = int(math.floor(min(total, 100.0)))

    factors.sort(key=lambda pair: pair[0], reverse=True)
    top = [text for _, text in factors[:6]]
    return RiskScore(score=score, band=band_for(score), factors=top)


def annotate(state: ScanState) -> None:
    """Set ``host.risk`` on every host in a completed scan (mutates in place)."""
    for host in state.hosts:
        host.risk = score_host(host)
