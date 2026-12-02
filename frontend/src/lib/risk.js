/**
 * risk.js: the per-host risk rubric, mirrored from the backend.
 * ---------------------------------------------------------------------------
 * A scan can surface dozens of findings. This turns each host into a single
 * 0 to 100 score so the dashboard can answer "which host first?". The score is
 * the capped sum of four explainable terms: vulnerabilities (CVE severity, with
 * KEV and EPSS prioritisation and a version-match discount), layer-2 anomalies
 * (spoofing), TLS certificate problems, and exposed sensitive services.
 *
 * This is a faithful port of `backend/risk.py`. The backend is authoritative for
 * persisted scans, the CLI and reports; this copy scores live in the UI so the
 * badge stays correct after an in-browser per-host deep scan and so the offline
 * mock engine has scores too. BOTH implementations are checked against the same
 * conformance corpus (`docs/risk_scoring_corpus.json`) by their test suites, so
 * they cannot silently drift. Keep the two in lockstep: a weight changed here
 * must change there, and vice versa.
 */

/* ----------------------------------------------------------------- weights -- */
export const SEVERITY_BASE = Object.freeze({
  critical: 55,
  high: 35,
  medium: 15,
  low: 5,
  info: 0,
});
export const KEV_MULTIPLIER = 1.4;
export const EPSS_WEIGHT = 25;
export const VERSION_DISCOUNT = 0.75;
export const BREADTH_WEIGHT = 0.35;
export const VULN_CAP = 75;

export const ANOMALY_EACH = 22;
export const ANOMALY_CAP = 30;

export const TLS_EXPIRED = 9;
export const TLS_SELF_SIGNED = 4;
export const TLS_OTHER = 3;
export const TLS_CAP = 14;

export const SENSITIVE_EACH = 6;
export const SENSITIVE_CAP = 18;
export const OPEN_PORT_WEIGHT = 0.5;
export const OPEN_PORT_CAP = 8;
export const EXPOSURE_CAP = 22;

/** Band thresholds (lower bound, inclusive), worst first. */
export const BANDS = Object.freeze([
  [75, 'critical'],
  [50, 'high'],
  [30, 'medium'],
  [12, 'low'],
  [0, 'minimal'],
]);

/** Sensitive services keyed by well-known port (mirrors risk.py). */
export const SENSITIVE_PORTS = Object.freeze({
  21: 'FTP',
  23: 'Telnet',
  512: 'rexec',
  513: 'rlogin',
  514: 'rsh',
  135: 'MS-RPC',
  139: 'NetBIOS',
  445: 'SMB',
  3389: 'RDP',
  5900: 'VNC',
  5901: 'VNC',
  1433: 'MSSQL',
  3306: 'MySQL',
  5432: 'PostgreSQL',
  1521: 'Oracle DB',
  27017: 'MongoDB',
  6379: 'Redis',
  9200: 'Elasticsearch',
  11211: 'memcached',
  2375: 'Docker API',
  161: 'SNMP',
});

const OPEN_STATES = new Set(['open', 'open|filtered']);

/** Colour/label metadata for each band, highest first (for the UI). */
export const BAND_META = Object.freeze({
  critical: { label: 'Critical', order: 0 },
  high: { label: 'High', order: 1 },
  medium: { label: 'Medium', order: 2 },
  low: { label: 'Low', order: 3 },
  minimal: { label: 'Minimal', order: 4 },
});

/* --------------------------------------------------------------- internals -- */

/** The band label for a numeric score (worst matching threshold wins). */
export function bandFor(score) {
  for (const [threshold, label] of BANDS) {
    if (score >= threshold) return label;
  }
  return 'minimal';
}

function sevStr(vuln) {
  return String(vuln?.severity ?? 'info').toLowerCase();
}

function vulnWeight(vuln) {
  let weight = SEVERITY_BASE[sevStr(vuln)] ?? 0;
  if (vuln?.kev) weight *= KEV_MULTIPLIER;
  const epss = vuln?.epss;
  if (typeof epss === 'number' && epss > 0) weight += epss * EPSS_WEIGHT;
  if (vuln?.confidence === 'version') weight *= VERSION_DISCOUNT;
  return weight;
}

function vulnLabel(vuln) {
  const id = String(vuln?.id ?? '') || 'finding';
  const sev = sevStr(vuln);
  const tags = [];
  if (vuln?.kev) tags.push('KEV');
  const epss = vuln?.epss;
  if (typeof epss === 'number' && epss > 0) tags.push(`EPSS ${epss.toFixed(2)}`);
  if (vuln?.confidence === 'version') tags.push('version-matched');
  const suffix = tags.length ? ` (${tags.join(', ')})` : '';
  return `${id} [${sev}]${suffix}`;
}

function allVulns(host) {
  const out = [...(host?.vulns ?? [])];
  for (const port of host?.ports ?? []) out.push(...(port?.vulns ?? []));
  return out;
}

function isOpen(port) {
  return OPEN_STATES.has(String(port?.state ?? ''));
}

/* ----------------------------------------------------------------- scoring -- */

/**
 * Compute the composite risk score, band and top factors for one host.
 * @returns {{score:number, band:string, factors:string[]}}
 */
export function scoreHost(host) {
  const factors = []; // [weight, text]

  // Vulnerabilities: strongest in full, the rest with diminishing weight.
  const weighted = allVulns(host)
    .map((v) => [vulnWeight(v), v])
    .filter(([w]) => w > 0)
    .sort((a, b) => b[0] - a[0]);
  let vulnComponent = 0;
  weighted.forEach(([weight, vuln], idx) => {
    const contribution = idx === 0 ? weight : weight * BREADTH_WEIGHT;
    vulnComponent += contribution;
    factors.push([contribution, vulnLabel(vuln)]);
  });
  vulnComponent = Math.min(vulnComponent, VULN_CAP);

  // Layer-2 anomalies (spoofing / shared MAC).
  const anomalies = (host?.anomalies ?? []).filter(Boolean);
  const anomalyComponent = Math.min(anomalies.length * ANOMALY_EACH, ANOMALY_CAP);
  for (const anomaly of anomalies) factors.push([ANOMALY_EACH, `L2 anomaly: ${anomaly}`]);

  // TLS certificate problems.
  let tlsComponent = 0;
  for (const cert of host?.tls ?? []) {
    const port = cert?.port ?? 0;
    for (const raw of cert?.issues ?? []) {
      const issue = String(raw).toLowerCase();
      let value;
      if (issue.includes('expired')) value = TLS_EXPIRED;
      else if (issue.includes('self-signed') || issue.includes('self signed')) value = TLS_SELF_SIGNED;
      else value = TLS_OTHER;
      tlsComponent += value;
      factors.push([value, `TLS ${issue} on :${port}`]);
    }
  }
  tlsComponent = Math.min(tlsComponent, TLS_CAP);

  // Exposure (sensitive services + open-port breadth).
  const openPorts = (host?.ports ?? []).filter(isOpen);
  let sensitive = 0;
  for (const port of openPorts) {
    const num = port?.port ?? 0;
    let label = SENSITIVE_PORTS[num];
    if (label == null && port?.critical) label = port?.service || 'service';
    if (label != null) {
      sensitive += SENSITIVE_EACH;
      factors.push([SENSITIVE_EACH, `exposed ${label} (:${num})`]);
    }
  }
  sensitive = Math.min(sensitive, SENSITIVE_CAP);
  const breadth = Math.min(openPorts.length * OPEN_PORT_WEIGHT, OPEN_PORT_CAP);
  const exposureComponent = Math.min(sensitive + breadth, EXPOSURE_CAP);

  const total = vulnComponent + anomalyComponent + tlsComponent + exposureComponent;
  const score = Math.floor(Math.min(total, 100));

  factors.sort((a, b) => b[0] - a[0]);
  return { score, band: bandFor(score), factors: factors.slice(0, 6).map(([, text]) => text) };
}

/**
 * The risk to show for a host: the backend-provided score when present and
 * fresh, else computed live from the host's current findings. Computing live
 * keeps the badge correct after an in-browser per-host deep scan.
 */
export function hostRisk(host) {
  return scoreHost(host);
}
