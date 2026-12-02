import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { scoreHost, hostRisk, bandFor, BANDS, BAND_META } from './risk.js';

// The SAME conformance corpus the backend asserts against
// (backend/tests/test_risk.py). Loading it here makes the two implementations a
// shared contract: a weight that drifts in one tier fails the other tier's build.
// Vitest runs from the frontend/ directory, so the repo-root corpus is one up.
const corpus = JSON.parse(
  readFileSync(resolve(process.cwd(), '../docs/risk_scoring_corpus.json'), 'utf-8'),
);

describe('scoreHost: shared conformance corpus (cross-tier contract)', () => {
  it.each(corpus.cases)('$name', (c) => {
    const r = scoreHost(c.host);
    expect(r.score).toBe(c.expect.score);
    expect(r.band).toBe(c.expect.band);
  });

  it('the corpus covers every band', () => {
    const bands = new Set(corpus.cases.map((c) => c.expect.band));
    expect(bands).toEqual(new Set(['minimal', 'low', 'medium', 'high', 'critical']));
  });
});

describe('bandFor', () => {
  it.each([
    [100, 'critical'],
    [75, 'critical'],
    [74, 'high'],
    [50, 'high'],
    [49, 'medium'],
    [30, 'medium'],
    [29, 'low'],
    [12, 'low'],
    [11, 'minimal'],
    [0, 'minimal'],
  ])('%i -> %s', (score, band) => {
    expect(bandFor(score)).toBe(band);
  });

  it('falls back to minimal for a negative score', () => {
    expect(bandFor(-5)).toBe('minimal');
  });

  it('BANDS and BAND_META agree on the five bands', () => {
    const fromBands = new Set(BANDS.map(([, label]) => label));
    expect(fromBands).toEqual(new Set(Object.keys(BAND_META)));
  });
});

describe('scoreHost: structure and factors', () => {
  it('an empty host scores zero with no factors', () => {
    const r = scoreHost({});
    expect(r).toEqual({ score: 0, band: 'minimal', factors: [] });
  });

  it('tolerates a missing host object', () => {
    expect(scoreHost(undefined).score).toBe(0);
  });

  it('labels a KEV + EPSS critical as the top factor', () => {
    const r = scoreHost({
      ip: '1',
      vulns: [{ id: 'CVE-2021-41773', severity: 'critical', kev: true, epss: 0.94, confidence: 'confirmed' }],
    });
    expect(r.band).toBe('critical');
    expect(r.factors[0]).toContain('KEV');
    expect(r.factors[0]).toContain('EPSS 0.94');
  });

  it('marks a version-matched finding in its factor', () => {
    const r = scoreHost({ ip: '1', vulns: [{ id: 'v', severity: 'critical', confidence: 'version' }] });
    expect(r.factors[0]).toContain('version-matched');
  });

  it('names an exposed sensitive service', () => {
    const r = scoreHost({ ip: '1', ports: [{ port: 23, service: 'telnet', state: 'open' }] });
    expect(r.factors.some((f) => f.includes('exposed Telnet'))).toBe(true);
  });

  it('uses the service name for a critical-flagged non-standard port', () => {
    const r = scoreHost({ ip: '1', ports: [{ port: 4444, service: 'shell', state: 'open', critical: true }] });
    expect(r.factors.some((f) => f.includes('exposed shell'))).toBe(true);
  });

  it('falls back to a generic label when a critical port has no service name', () => {
    const r = scoreHost({ ip: '1', ports: [{ port: 4444, service: '', state: 'open', critical: true }] });
    expect(r.factors.some((f) => f.includes('exposed service'))).toBe(true);
  });

  it('gives a finding with no id a readable label', () => {
    const r = scoreHost({ ip: '1', vulns: [{ severity: 'high' }] });
    expect(r.factors[0]).toContain('finding');
  });

  it('caps the factor list at six', () => {
    const r = scoreHost({
      ip: '1',
      vulns: Array.from({ length: 10 }, (_, i) => ({ id: `CVE-${i}`, severity: 'high' })),
      anomalies: ['dup MAC'],
      tls: [{ port: 443, issues: ['expired'] }],
      ports: [{ port: 23, service: 'telnet', state: 'open' }],
    });
    expect(r.factors.length).toBe(6);
  });
});

describe('hostRisk', () => {
  it('scores the host live from its current findings', () => {
    const host = { ip: '1', vulns: [{ id: 'c', severity: 'critical', kev: true, epss: 0.9 }] };
    expect(hostRisk(host)).toEqual(scoreHost(host));
    expect(hostRisk(host).band).toBe('critical');
  });
});
