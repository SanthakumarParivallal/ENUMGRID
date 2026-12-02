# Host risk scoring

ENUMGRID assigns every discovered host a single composite risk score from 0 to
100, with a band (minimal, low, medium, high, critical) and the list of factors
that produced it. The score answers the operator's real question after a scan of
a busy subnet: not "what did you find" but "which host do I look at first".

This document is the methodology of record. The score is computed by
[`backend/risk.py`](../backend/risk.py) for persisted scans, the CLI and reports,
and mirrored in [`frontend/src/lib/risk.js`](../frontend/src/lib/risk.js) for the
live dashboard. Both are checked against the shared conformance corpus
[`risk_scoring_corpus.json`](risk_scoring_corpus.json), so the two
implementations cannot drift (see [Conformance](#conformance)).

## Principle: re-weight, never invent

The score is a function of facts the scan already established. Nothing in the
rubric probes the network, and nothing is inferred beyond combining existing
findings. A host with no findings scores 0. This keeps the number honest: it can
never be higher than the evidence under it, and every point traces to a factor
the operator can inspect.

## The rubric

The score is the sum of four components, each capped so no single dimension can
run away, then capped again at 100:

```
score = floor( min(100, vulnerabilities + anomalies + tls + exposure) )
```

### Vulnerabilities (the dominant term, capped at 75)

Each finding (host-level or port-level) contributes a weight:

```
weight = severity_base x kev_multiplier + epss x epss_weight
         (then x version_discount if the finding is version-matched, not confirmed)
```

| Factor | Value |
|---|---|
| severity base: critical / high / medium / low / info | 55 / 35 / 15 / 5 / 0 |
| KEV multiplier (finding is in CISA's Known Exploited Vulnerabilities catalogue) | x1.4 |
| EPSS weight (added as `epss x weight`, where EPSS is the exploit-in-the-wild probability) | 25 |
| version-matched discount (inferred from a product or version, not actively confirmed) | x0.75 |

The findings are then combined so that both "one terrible bug" and "many bugs"
raise the score, without either dominating unfairly: the strongest finding counts
in full, and every other finding adds with a breadth weight of 0.35.

```
vulnerabilities = min(75, strongest_weight + 0.35 x sum(remaining_weights))
```

The version-matched discount mirrors the tool's honesty elsewhere about
false-positive risk: a CVE inferred from a banner can be a false positive when a
vendor backported the fix without bumping the version, so it is weighted below an
actively confirmed finding.

### Layer-2 anomalies (capped at 30)

A MAC that is shared across addresses, or that impersonates the gateway, is a
strong, high-signal indicator of spoofing. Each flagged anomaly adds 22, capped
at 30.

### TLS certificate problems (capped at 14)

An expired or self-signed certificate is a real hygiene fact (common on a LAN, so
weighted modestly). Expired adds 9, self-signed adds 4, any other recorded issue
adds 3, capped at 14.

### Exposure (capped at 22)

Cleartext, remote-administration and datastore services on the wire are attack
surface even with no known CVE. Each exposed sensitive service adds 6 (capped at
18), plus a small term for raw open-port breadth of 0.5 per open port (capped at
8), with the total capped at 22.

The sensitive-service list is in `risk.py` (`SENSITIVE_PORTS`): FTP, Telnet, the
r-services, SMB and MS-RPC, RDP, VNC, the common databases (MySQL, PostgreSQL,
MSSQL, Oracle, MongoDB, Redis, Elasticsearch, memcached), the Docker API and
SNMP. A port the scanner independently flagged as critical also counts, under its
own service name.

## Bands

| Score | Band |
|---:|---|
| 75 to 100 | critical |
| 50 to 74 | high |
| 30 to 49 | medium |
| 12 to 29 | low |
| 0 to 11 | minimal |

Worked examples (all from the conformance corpus):

| Host | Score | Band |
|---|---:|---|
| Clean host (SSH, HTTP, HTTPS, no findings) | 1 | minimal |
| Exposed Telnet and FTP, no CVE | 13 | low |
| One confirmed critical CVE | 55 | high |
| Critical CVE in KEV with EPSS 0.94 | 75 | critical |
| A single L2 spoofing anomaly | 22 | low |

## Conformance

The rubric is implemented twice (Python for the server, CLI and reports; the same
rubric in JavaScript for the live dashboard, so the badge stays correct after an
in-browser per-host deep scan). To stop the two from drifting, both test suites
assert against the same corpus:

- [`backend/tests/test_risk.py`](../backend/tests/test_risk.py) runs each case
  through `risk.score_host`.
- [`frontend/src/lib/risk.test.js`](../frontend/src/lib/risk.test.js) runs each
  case through `scoreHost`.

A weight changed in one tier but not the other fails that tier's build. The
expected scores in the corpus are produced by `backend/risk.py`, which is
authoritative. To regenerate them after an intentional weight change (run from
the repository root):

```bash
.venv/bin/python - <<'PY'
import json, sys
sys.path.insert(0, "backend")
import risk
from models import Host
path = "docs/risk_scoring_corpus.json"
data = json.load(open(path))
for case in data["cases"]:
    r = risk.score_host(Host(**case["host"]))
    case["expect"] = {"score": r.score, "band": r.band}
json.dump(data, open(path, "w"), indent=2)
print("regenerated", len(data["cases"]), "cases")
PY
```

## Threats to validity

- **The weights are a defensible default, not a measured ground truth.** They are
  named constants in `risk.py`, chosen so the bands match how a practitioner would
  triage (a confirmed critical lands at least "high"; a KEV-exploited critical
  lands "critical"; exposure alone, without a confirmed vulnerability, stays low
  so the tool does not cry wolf). They are meant to be tuned for a deployment, and
  tuning them only changes the corpus expectations, not the code's correctness.
- **Exposure is attack surface, not confirmed weakness.** An exposed datastore
  raises the score because it is reachable, not because the tool proved it is
  unauthenticated. This is deliberately capped low (22) so it informs ordering
  without overstating certainty.
- **The score inherits its inputs' limits.** A version-matched CVE carries the
  same false-positive risk here as anywhere else in the tool; the discount
  reduces but does not remove it. The score is a prioritisation aid, not a verdict.
