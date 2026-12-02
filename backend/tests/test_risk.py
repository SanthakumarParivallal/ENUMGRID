"""test_risk.py: the host risk rubric (pure, no network).

Two layers of assurance:
  * the shared conformance corpus (`docs/risk_scoring_corpus.json`) is run
    through `score_host`, so these scores and the frontend's (`risk.test.js`,
    same corpus) cannot drift apart;
  * targeted cases cover the cap edges and the band boundaries the corpus does
    not sit exactly on.
"""

from __future__ import annotations

import json
import os

import pytest
import risk
from models import Host, Port, PortState, RiskScore, ScanState, Severity, TlsCert, Vuln

_CORPUS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "docs",
    "risk_scoring_corpus.json",
)


def _load_corpus() -> list[dict]:
    with open(_CORPUS, encoding="utf-8") as fh:
        return json.load(fh)["cases"]


@pytest.mark.parametrize("case", _load_corpus(), ids=lambda c: c["name"])
def test_corpus_scores_match(case):
    """Every shared-corpus case scores exactly as recorded (cross-tier contract)."""
    result = risk.score_host(Host(**case["host"]))
    assert result.score == case["expect"]["score"]
    assert result.band == case["expect"]["band"]


def test_corpus_is_nonempty_and_covers_every_band():
    cases = _load_corpus()
    assert len(cases) >= 10
    bands = {c["expect"]["band"] for c in cases}
    assert bands == {"minimal", "low", "medium", "high", "critical"}


# --------------------------------------------------------------------------- #
# Bands
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "score,band",
    [
        (100, "critical"),
        (75, "critical"),
        (74, "high"),
        (50, "high"),
        (49, "medium"),
        (30, "medium"),
        (29, "low"),
        (12, "low"),
        (11, "minimal"),
        (0, "minimal"),
    ],
)
def test_band_for_boundaries(score, band):
    assert risk.band_for(score) == band


def test_band_for_negative_falls_back_to_minimal():
    # Not reachable from score_host (min 0), but band_for stays total.
    assert risk.band_for(-5) == "minimal"


# --------------------------------------------------------------------------- #
# Vulnerability term
# --------------------------------------------------------------------------- #
def test_severity_string_or_enum_both_work():
    as_enum = risk.score_host(Host(ip="1", vulns=[Vuln(id="a", severity=Severity.HIGH)]))
    as_str = risk.score_host(Host(ip="1", vulns=[Vuln(id="a", severity="high")]))
    assert as_enum.score == as_str.score == 35


def test_kev_and_epss_raise_a_confirmed_critical_to_the_cap():
    base = risk.score_host(Host(ip="1", vulns=[Vuln(id="c", severity=Severity.CRITICAL)]))
    hot = risk.score_host(
        Host(ip="1", vulns=[Vuln(id="c", severity=Severity.CRITICAL, kev=True, epss=0.9)])
    )
    assert base.score == 55
    assert hot.score == 75  # vuln term is capped at VULN_CAP
    assert "KEV" in hot.factors[0]
    assert "EPSS 0.90" in hot.factors[0]


def test_version_matched_is_discounted_and_labelled():
    r = risk.score_host(
        Host(ip="1", vulns=[Vuln(id="v", severity=Severity.CRITICAL, confidence="version")])
    )
    assert r.score == int(55 * risk.VERSION_DISCOUNT)
    assert "version-matched" in r.factors[0]


def test_info_findings_contribute_nothing():
    r = risk.score_host(Host(ip="1", vulns=[Vuln(id="i", severity=Severity.INFO)]))
    assert r.score == 0
    assert r.factors == []


def test_epss_zero_or_missing_adds_nothing():
    zero = risk.score_host(Host(ip="1", vulns=[Vuln(id="z", severity=Severity.LOW, epss=0.0)]))
    missing = risk.score_host(Host(ip="1", vulns=[Vuln(id="z", severity=Severity.LOW)]))
    assert zero.score == missing.score == 5


def test_port_level_and_host_level_vulns_both_count():
    host = Host(
        ip="1",
        vulns=[Vuln(id="host", severity=Severity.LOW)],
        ports=[Port(port=80, vulns=[Vuln(id="port", severity=Severity.HIGH)])],
    )
    r = risk.score_host(host)
    # strongest (high=35) in full + low (5) * breadth weight, plus the one open
    # port's exposure breadth term.
    assert r.score == int(35 + 5 * risk.BREADTH_WEIGHT + risk.OPEN_PORT_WEIGHT)


# --------------------------------------------------------------------------- #
# L2 anomaly term
# --------------------------------------------------------------------------- #
def test_anomalies_are_capped():
    many = Host(ip="1", anomalies=[f"dup {i}" for i in range(5)])
    r = risk.score_host(many)
    assert r.score == int(risk.ANOMALY_CAP)


def test_blank_anomalies_are_ignored():
    r = risk.score_host(Host(ip="1", anomalies=["", ""]))
    assert r.score == 0


# --------------------------------------------------------------------------- #
# TLS term
# --------------------------------------------------------------------------- #
def test_tls_issue_types_and_cap():
    # expired (9) + self-signed (4) + three "other" (3 each) = 22, capped at 14.
    cert = TlsCert(port=443, issues=["expired", "self-signed", "weak", "sha1", "short key"])
    r = risk.score_host(Host(ip="1", tls=[cert]))
    assert r.score == int(risk.TLS_CAP)


def test_tls_self_signed_spelling_variant():
    r = risk.score_host(Host(ip="1", tls=[TlsCert(port=443, issues=["self signed cert"])]))
    assert r.score == int(risk.TLS_SELF_SIGNED)


# --------------------------------------------------------------------------- #
# Exposure term
# --------------------------------------------------------------------------- #
def test_closed_ports_do_not_add_exposure():
    r = risk.score_host(
        Host(ip="1", ports=[Port(port=23, service="telnet", state=PortState.CLOSED)])
    )
    assert r.score == 0


def test_open_filtered_is_exposure():
    r = risk.score_host(
        Host(ip="1", ports=[Port(port=445, service="smb", state=PortState.OPEN_FILTERED)])
    )
    assert r.score > 0


def test_critical_flag_on_unknown_port_is_exposure():
    r = risk.score_host(
        Host(ip="1", ports=[Port(port=4444, service="shell", state=PortState.OPEN, critical=True)])
    )
    assert any("exposed shell" in f for f in r.factors)


def test_critical_flag_without_service_name_still_labels():
    r = risk.score_host(
        Host(ip="1", ports=[Port(port=4444, service="", state=PortState.OPEN, critical=True)])
    )
    assert any("exposed service" in f for f in r.factors)


def test_sensitive_service_cap():
    datastores = [3306, 5432, 1433, 27017, 6379, 9200]  # 6 * 6 = 36, capped at 18
    host = Host(ip="1", ports=[Port(port=p, state=PortState.OPEN) for p in datastores])
    r = risk.score_host(host)
    sensitive = risk.SENSITIVE_CAP
    breadth = min(len(datastores) * risk.OPEN_PORT_WEIGHT, risk.OPEN_PORT_CAP)
    assert r.score == int(min(sensitive + breadth, risk.EXPOSURE_CAP))


def test_open_port_breadth_is_capped():
    # 40 innocuous open ports: breadth caps at OPEN_PORT_CAP, no sensitive hits.
    host = Host(ip="1", ports=[Port(port=10000 + i, state=PortState.OPEN) for i in range(40)])
    r = risk.score_host(host)
    assert r.score == int(risk.OPEN_PORT_CAP)


def test_exposure_total_is_capped():
    # Many sensitive + many extra open ports: exposure cannot exceed EXPOSURE_CAP.
    sensitive = [21, 23, 445, 3389, 5900, 3306, 6379, 27017]
    extra = [20000 + i for i in range(30)]
    host = Host(
        ip="1",
        ports=[Port(port=p, state=PortState.OPEN) for p in sensitive + extra],
    )
    r = risk.score_host(host)
    assert r.score == int(risk.EXPOSURE_CAP)


# --------------------------------------------------------------------------- #
# Factors + annotate
# --------------------------------------------------------------------------- #
def test_factors_are_sorted_worst_first_and_capped_to_six():
    host = Host(
        ip="1",
        vulns=[Vuln(id=f"CVE-{i}", severity=Severity.HIGH) for i in range(10)],
        anomalies=["dup MAC"],
        tls=[TlsCert(port=443, issues=["expired"])],
        ports=[Port(port=23, service="telnet", state=PortState.OPEN)],
    )
    r = risk.score_host(host)
    assert len(r.factors) == 6
    # The in-full strongest vuln outranks a breadth-weighted one.
    assert r.factors[0].startswith("CVE-")


def test_annotate_scores_every_host_in_place():
    state = ScanState(
        target="t",
        hosts=[
            Host(ip="1", vulns=[Vuln(id="c", severity=Severity.CRITICAL, kev=True, epss=0.9)]),
            Host(ip="2"),
        ],
    )
    assert all(h.risk is None for h in state.hosts)
    risk.annotate(state)
    assert isinstance(state.hosts[0].risk, RiskScore)
    assert state.hosts[0].risk.band == "critical"
    assert state.hosts[1].risk.score == 0
    assert state.hosts[1].risk.band == "minimal"
