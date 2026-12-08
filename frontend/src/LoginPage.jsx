/**
 * LoginPage.jsx: the operator sign-in screen (shown by AuthGate when the backend
 * requires authentication).
 * ---------------------------------------------------------------------------
 * Two credential channels, driven by what the server reports in /api/auth/status:
 *
 *   • password:  username + password -> POST /api/auth/login, which mints a
 *                short-lived session token. On success the token is stored (via
 *                lib/auth) and sent as a bearer on every later request.
 *   • token:     paste a pre-shared API token (ENUMGRID_ADMIN_TOKEN / viewer),
 *                verified by calling /api/auth/status with it attached.
 *
 * When both are enabled the operator can switch between them. The page styles
 * itself with the same themeable utility classes as the cockpit, so it follows
 * the light/paper and dark surfaces without a second stylesheet.
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { authFetch, setToken } from './lib/auth.js';
import { usePreferences } from './lib/preferences.js';

/* Small self-contained icon set (the cockpit's Icon map is private to the
 * dashboard, and the login screen mounts before any of it). */
const S = ({ children, className = 'h-4 w-4', sw = 2 }) => (
  <svg
    className={className}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth={sw}
    strokeLinecap="round"
    strokeLinejoin="round"
    aria-hidden="true"
  >
    {children}
  </svg>
);
const Ico = {
  Shield: (p) => <S {...p}><path d="M12 2 3 7v6c0 5 4 8 9 9 5-1 9-4 9-9V7l-9-5z" /></S>,
  User: (p) => <S {...p}><path d="M20 21a8 8 0 0 0-16 0" /><circle cx="12" cy="7" r="4" /></S>,
  Lock: (p) => <S {...p}><rect x="3" y="11" width="18" height="11" rx="2" /><path d="M7 11V7a5 5 0 0 1 10 0v4" /></S>,
  Key: (p) => <S {...p}><circle cx="8" cy="8" r="4" /><path d="M11 11l9 9M17 17l2-2M14 14l2.5 2.5" /></S>,
  Eye: (p) => <S {...p}><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z" /><circle cx="12" cy="12" r="3" /></S>,
  EyeOff: (p) => <S {...p}><path d="M3 3l18 18M10.6 10.6a3 3 0 0 0 4.2 4.2M9.9 4.6A10.9 10.9 0 0 1 12 5c6.5 0 10 7 10 7a18 18 0 0 1-4 4.6M6.1 6.1A18 18 0 0 0 2 12s3.5 7 10 7a10.9 10.9 0 0 0 4-.7" /></S>,
  Enter: (p) => <S {...p} sw={2.2}><path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4M10 17l5-5-5-5M15 12H3" /></S>,
  Check: (p) => <S {...p} sw={2.5}><path d="M20 6 9 17l-5-5" /></S>,
  Alert: (p) => <S {...p}><circle cx="12" cy="12" r="10" /><path d="M12 8v4M12 16h.01" /></S>,
  Caps: (p) => <S {...p}><path d="m12 4 8 8h-5v6H9v-6H4z" /></S>,
  Sun: (p) => <S {...p}><circle cx="12" cy="12" r="4" /><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" /></S>,
  Moon: (p) => <S {...p}><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" /></S>,
};

/** The animated radar motif on the brand side (decorative). */
function RadarMotif() {
  return (
    <div className="relative grid h-48 w-48 place-items-center rounded-full border border-matrix/30">
      <div className="absolute h-32 w-32 rounded-full border border-matrix/20" />
      <div className="absolute h-16 w-16 rounded-full border border-matrix/20" />
      {/* rotating sweep line */}
      <svg
        className="absolute h-48 w-48 animate-radar text-matrix"
        viewBox="0 0 100 100"
        fill="none"
        aria-hidden="true"
        style={{ transformOrigin: '50% 50%' }}
      >
        <line x1="50" y1="50" x2="50" y2="4" stroke="currentColor" strokeWidth="1.5" opacity="0.7" />
        <line x1="50" y1="50" x2="82" y2="22" stroke="currentColor" strokeWidth="1.5" opacity="0.3" />
      </svg>
      <span className="absolute left-[30%] top-[34%] h-2 w-2 rounded-full bg-matrix animate-pulse-glow" />
      <span className="absolute left-[64%] top-[56%] h-2 w-2 rounded-full bg-amber animate-pulse-glow" style={{ animationDelay: '0.6s' }} />
      <span className="absolute left-[52%] top-[24%] h-1.5 w-1.5 rounded-full bg-crimson animate-pulse-glow" style={{ animationDelay: '1.2s' }} />
      <span className="relative h-2.5 w-2.5 rounded-full bg-matrix/80" />
    </div>
  );
}

/** Layered "radar scope" backdrop behind the sign-in card (decorative only).
 *  It reuses the cockpit's own ambient aurora so the login matches the app,
 *  then stacks a masked blueprint grid, concentric range rings and a slow sweep
 *  for depth. Every colour is a themed CSS variable, so it adapts to light and
 *  dark without a second definition. */
function LoginBackdrop() {
  const RINGS = [1280, 940, 640, 380];
  return (
    <div aria-hidden="true" className="pointer-events-none absolute inset-0 z-0 overflow-hidden">
      {/* cockpit ambient aurora (amber / matrix / blue glows, themed) */}
      <div className="eg-aurora" />

      {/* concentric range rings + a slow sweep, centred behind the card */}
      <div className="absolute left-1/2 top-[46%] -translate-x-1/2 -translate-y-1/2">
        {RINGS.map((d) => (
          <div
            key={d}
            className="absolute rounded-full border"
            style={{
              width: d,
              height: d,
              left: -d / 2,
              top: -d / 2,
              borderColor: 'rgb(var(--accent-matrix) / 0.09)',
            }}
          />
        ))}
        <div
          className="absolute animate-radar rounded-full motion-reduce:animate-none"
          style={{
            width: 1280,
            height: 1280,
            left: -640,
            top: -640,
            background:
              'conic-gradient(from 0deg, transparent 0deg, transparent 296deg, rgb(var(--accent-matrix) / 0.16) 350deg, transparent 360deg)',
            maskImage: 'radial-gradient(circle, #000 0%, #000 50%, transparent 60%)',
            WebkitMaskImage: 'radial-gradient(circle, #000 0%, #000 50%, transparent 60%)',
          }}
        />
      </div>

      {/* warm spotlight lifting the card off the field */}
      <div
        className="absolute left-1/2 top-[46%] h-[620px] w-[1040px] -translate-x-1/2 -translate-y-1/2"
        style={{
          background:
            'radial-gradient(58% 58% at 50% 50%, rgb(var(--accent-amber) / 0.07), transparent 70%)',
        }}
      />

      {/* edge vignette tinted with the app background, so it darkens on dark and
          stays gentle on paper */}
      <div
        className="absolute inset-0"
        style={{
          background:
            'radial-gradient(125% 125% at 50% 44%, transparent 54%, rgb(var(--steel-950) / 0.88) 100%)',
        }}
      />
    </div>
  );
}

const FEATURES = [
  'Angry-IP-style discovery with nmap depth',
  'Live CVE intelligence and risk scoring',
  'One platform for the CLI and the web cockpit',
];

export default function LoginPage({ status, onAuthenticated }) {
  const { theme, toggleTheme } = usePreferences();
  // `status` is the normalized shape published by AuthGate (camelCase).
  const passwordLogin = !!status?.passwordLogin;
  const tokenLogin = !!status?.tokenLogin;
  const canToggle = passwordLogin && tokenLogin;

  // Prefer the password channel when it is available; fall back to token.
  const [mode, setMode] = useState(passwordLogin ? 'password' : 'token');
  const [username, setUsername] = useState(status?.username || 'admin');
  const [password, setPassword] = useState('');
  const [apiToken, setApiToken] = useState('');
  const [remember, setRemember] = useState(false);
  const [showPass, setShowPass] = useState(false);
  const [capsOn, setCapsOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [ok, setOk] = useState(false);
  const [error, setError] = useState('');
  const firstField = useRef(null);

  useEffect(() => {
    firstField.current?.focus();
  }, [mode]);

  const onCaps = useCallback((e) => {
    if (typeof e.getModifierState === 'function') setCapsOn(e.getModifierState('CapsLock'));
  }, []);

  async function submit(e) {
    e.preventDefault();
    if (busy) return;
    setError('');
    setBusy(true);
    try {
      if (mode === 'token') {
        const t = apiToken.trim();
        if (!t) {
          setError('Enter an access token.');
          return;
        }
        setToken(t);
        const r = await authFetch('/api/auth/status');
        const s = r.ok ? await r.json() : null;
        if (s && s.authenticated) {
          setOk(true);
          onAuthenticated(s);
        } else {
          setToken('');
          setError('Token rejected. Check the value and try again.');
        }
        return;
      }
      // password mode
      const r = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, remember }),
      });
      if (r.ok) {
        const body = await r.json();
        setToken(body.token);
        setOk(true);
        onAuthenticated(body);
      } else if (r.status === 401) {
        setError('Invalid username or password.');
      } else if (r.status === 429) {
        const secs = Number(r.headers.get('Retry-After'));
        setError(
          secs > 0
            ? `Too many failed attempts. Try again in ${secs} seconds.`
            : 'Too many failed attempts. Try again shortly.',
        );
      } else if (r.status === 400) {
        setError('Password sign-in is not enabled on this server.');
      } else if (r.status === 422) {
        setError('Enter both a username and a password.');
      } else {
        setError(`Sign-in failed (HTTP ${r.status}).`);
      }
    } catch {
      setError('Cannot reach the server. Is the backend running?');
    } finally {
      setBusy(false);
    }
  }

  const field =
    'w-full rounded-xl border border-slate-700 bg-steel-850 py-2.5 pl-10 pr-3 text-sm text-slate-100 outline-none transition placeholder:text-slate-500 focus:border-amber/60';

  return (
    <div className="relative grid min-h-screen place-items-center overflow-hidden bg-steel-950 px-4 py-10">
      <LoginBackdrop />
      {/* theme toggle, mirrors the cockpit's settings control */}
      <button
        onClick={toggleTheme}
        aria-label="Toggle light or dark theme"
        title="Toggle light / dark"
        className="fixed right-4 top-4 z-30 grid h-9 w-9 place-items-center rounded-xl border border-slate-700 bg-steel-900/80 text-slate-400 backdrop-blur transition hover:border-slate-500 hover:text-slate-200"
      >
        {theme === 'light' ? <Ico.Moon /> : <Ico.Sun />}
      </button>

      <div className="eg-card relative z-10 w-full max-w-[940px] overflow-hidden md:grid md:grid-cols-2">
        {/* BRAND SIDE */}
        <section className="relative hidden overflow-hidden border-r border-slate-700/60 bg-steel-850 p-8 md:flex md:flex-col">
          <div className="pointer-events-none absolute -right-20 -top-24 h-72 w-72 rounded-full bg-amber/10 blur-3xl" />
          <div className="relative flex items-center gap-2.5">
            <span className="grid h-10 w-10 place-items-center rounded-xl bg-amber text-steel-950 shadow-glow-amber">
              <Ico.Shield className="h-5 w-5" />
            </span>
            <span className="leading-tight">
              <span className="block font-mono text-lg font-bold tracking-[0.14em] text-slate-100">
                ENUM<span className="eg-brand-gradient">GRID</span>
              </span>
              <span className="block text-[10px] uppercase tracking-[0.2em] text-slate-500">
                the Enumeration Platform
              </span>
            </span>
          </div>

          <div className="relative my-8 grid flex-1 place-items-center">
            <RadarMotif />
          </div>

          <ul className="relative space-y-2.5 text-xs text-slate-300">
            {FEATURES.map((f) => (
              <li key={f} className="flex items-center gap-2">
                <Ico.Check className="h-4 w-4 shrink-0 text-matrix" />
                {f}
              </li>
            ))}
          </ul>
        </section>

        {/* FORM SIDE */}
        <section className="p-7 sm:p-9">
          {/* compact brand for mobile */}
          <div className="mb-6 flex items-center gap-2 md:hidden">
            <span className="grid h-9 w-9 place-items-center rounded-xl bg-amber text-steel-950">
              <Ico.Shield className="h-4 w-4" />
            </span>
            <span className="font-mono text-base font-bold tracking-[0.14em] text-slate-100">
              ENUM<span className="eg-brand-gradient">GRID</span>
            </span>
          </div>

          <h1 className="text-xl font-bold tracking-tight text-slate-100">Sign in to the cockpit</h1>
          <p className="mt-1 text-sm text-slate-400">Authenticate to run and review scans.</p>

          {error && (
            <div
              role="alert"
              className="mt-4 flex items-start gap-2 rounded-xl border border-crimson/40 bg-crimson/10 px-3 py-2.5 text-xs text-crimson-glow"
            >
              <Ico.Alert className="mt-px h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
          {ok && (
            <div
              role="status"
              className="mt-4 flex items-center gap-2 rounded-xl border border-matrix/40 bg-matrix/10 px-3 py-2.5 text-xs font-semibold text-matrix"
            >
              <Ico.Check className="h-4 w-4 shrink-0" />
              Access granted. Opening cockpit.
            </div>
          )}

          <form className="mt-5 space-y-4" onSubmit={submit} autoComplete="off">
            {mode === 'password' ? (
              <>
                <div>
                  <label htmlFor="eg-user" className="mb-1.5 block text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                    Username
                  </label>
                  <div className="relative">
                    <Ico.User className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                    <input
                      id="eg-user"
                      ref={firstField}
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      spellCheck={false}
                      autoComplete="username"
                      className={field}
                    />
                  </div>
                </div>
                <div>
                  <div className="mb-1.5 flex items-center justify-between">
                    <label htmlFor="eg-pass" className="text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                      Password
                    </label>
                    {capsOn && (
                      <span className="flex items-center gap-1 text-[10px] font-semibold text-amber">
                        <Ico.Caps className="h-3 w-3" /> Caps Lock on
                      </span>
                    )}
                  </div>
                  <div className="relative">
                    <Ico.Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                    <input
                      id="eg-pass"
                      type={showPass ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      onKeyUp={onCaps}
                      onKeyDown={onCaps}
                      placeholder="Enter password"
                      spellCheck={false}
                      autoComplete="current-password"
                      className={`${field} pr-11 font-mono`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPass((v) => !v)}
                      aria-label={showPass ? 'Hide password' : 'Show password'}
                      className="absolute right-2 top-1/2 grid h-7 w-7 -translate-y-1/2 place-items-center rounded-md text-slate-500 transition hover:text-slate-200"
                    >
                      {showPass ? <Ico.EyeOff /> : <Ico.Eye />}
                    </button>
                  </div>
                </div>
              </>
            ) : (
              <div>
                <label htmlFor="eg-token" className="mb-1.5 block text-[10px] font-semibold uppercase tracking-widest text-slate-500">
                  Access token
                </label>
                <div className="relative">
                  <Ico.Key className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                  <input
                    id="eg-token"
                    ref={firstField}
                    type="password"
                    value={apiToken}
                    onChange={(e) => setApiToken(e.target.value)}
                    placeholder="Paste your ENUMGRID token"
                    spellCheck={false}
                    className={`${field} font-mono`}
                  />
                </div>
              </div>
            )}

            <div className="flex items-center justify-between">
              {mode === 'password' ? (
                <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={remember}
                    onChange={(e) => setRemember(e.target.checked)}
                    className="h-4 w-4 rounded border-slate-700 bg-steel-850 accent-amber"
                  />
                  Trust this device for 7 days
                </label>
              ) : (
                <span />
              )}
              {canToggle && (
                <button
                  type="button"
                  onClick={() => { setMode((m) => (m === 'password' ? 'token' : 'password')); setError(''); }}
                  className="text-xs font-semibold text-sky-400 transition hover:underline"
                >
                  {mode === 'password' ? 'Use access token' : 'Use username and password'}
                </button>
              )}
            </div>

            <button
              type="submit"
              disabled={busy || ok}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-amber px-6 py-3 text-sm font-bold text-steel-950 shadow-glow-amber transition hover:bg-amber-glow active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-60"
            >
              <Ico.Enter className="h-4 w-4" />
              {busy ? 'Signing in...' : 'Sign in'}
            </button>
          </form>

          <div className="mt-6 flex items-center gap-2 border-t border-slate-700/60 pt-4 text-[11px] text-slate-500">
            <Ico.Lock className="h-3.5 w-3.5 shrink-0 text-matrix" />
            <span>Authorized use only. Scan networks you own or are permitted to test.</span>
            <span className="ml-auto font-mono">v2.1.0</span>
          </div>
        </section>
      </div>
    </div>
  );
}
