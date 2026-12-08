/**
 * AuthGate.jsx: gate the cockpit behind authentication when the backend asks for it.
 * ---------------------------------------------------------------------------
 * On mount it calls GET /api/auth/status (a public probe) and branches:
 *
 *   • open mode (no password or token configured) -> render the dashboard
 *     immediately, exactly like the zero-config localhost dev experience;
 *   • protected, already authenticated (a stored session/API token still works)
 *     -> render the dashboard;
 *   • protected, not authenticated -> render <LoginPage/>.
 *
 * Gating here (above ScanProvider) means the dashboard's data fetches and the SSE
 * stream do not fire until the operator is in, so a locked deployment never shows
 * a wall of 401s behind the form. The resolved auth facts and a logout() action
 * are published through a context so the cockpit's settings menu can show who is
 * signed in and offer a sign-out. Logging out is also wired to a global
 * `eg:logout` event so any control can trigger it without prop-drilling.
 */

import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import LoginPage from './LoginPage.jsx';
import { authFetch, setToken } from './lib/auth.js';

const DEFAULT_AUTH = Object.freeze({
  authRequired: false,
  authenticated: true,
  username: null,
  role: 'admin',
  passwordLogin: false,
  tokenLogin: false,
  passwordSource: 'none',
  logout: () => {},
});

const AuthContext = createContext(DEFAULT_AUTH);

/** Current auth facts + logout(), for any component under <AuthGate/>. */
export function useAuth() {
  return useContext(AuthContext);
}

function normalize(status) {
  return {
    authRequired: !!status.auth_required,
    authenticated: !!status.authenticated,
    username: status.username || null,
    role: status.role || null,
    passwordLogin: !!status.password_login,
    tokenLogin: !!status.token_login,
    passwordSource: status.password_source || 'none',
  };
}

function Splash({ children, busy }) {
  return (
    <div className="grid min-h-screen place-items-center bg-steel-950 px-4" aria-busy={busy || undefined}>
      <div className="flex flex-col items-center gap-4 text-center">
        <span className="grid h-12 w-12 place-items-center rounded-xl bg-amber text-steel-950 shadow-glow-amber">
          <svg className="h-6 w-6" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M12 2 3 7v6c0 5 4 8 9 9 5-1 9-4 9-9V7l-9-5z" />
          </svg>
        </span>
        <span className="font-mono text-lg font-bold tracking-[0.14em] text-slate-100">
          ENUM<span className="eg-brand-gradient">GRID</span>
        </span>
        {children}
      </div>
    </div>
  );
}

export default function AuthGate({ children }) {
  // phase: 'loading' | 'login' | 'ready' | 'offline'
  const [phase, setPhase] = useState('loading');
  const [auth, setAuth] = useState(null);

  const loadStatus = useCallback(async () => {
    setPhase('loading');
    try {
      const r = await authFetch('/api/auth/status');
      if (!r.ok) {
        setPhase('offline');
        return;
      }
      const status = normalize(await r.json());
      setAuth(status);
      // Render the cockpit in open mode, or once a valid credential is present.
      setPhase(!status.authRequired || status.authenticated ? 'ready' : 'login');
    } catch {
      // Backend unreachable: fail closed with a retry, rather than flashing an
      // empty dashboard that would only 401 on every call.
      setPhase('offline');
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await authFetch('/api/auth/logout', { method: 'POST' });
    } catch {
      /* best effort: clear the local token regardless */
    }
    setToken('');
    await loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    const onLogout = () => logout();
    window.addEventListener('eg:logout', onLogout);
    return () => window.removeEventListener('eg:logout', onLogout);
  }, [logout]);

  if (phase === 'loading') {
    return (
      <Splash busy>
        <span className="text-xs uppercase tracking-widest text-slate-500">Connecting...</span>
      </Splash>
    );
  }

  if (phase === 'offline') {
    return (
      <Splash>
        <span className="text-sm text-slate-400">Cannot reach the backend.</span>
        <button
          onClick={loadStatus}
          className="rounded-lg border border-amber/50 bg-amber/10 px-4 py-2 text-sm font-semibold text-amber transition hover:bg-amber hover:text-steel-950"
        >
          Retry
        </button>
      </Splash>
    );
  }

  if (phase === 'login') {
    return <LoginPage status={auth} onAuthenticated={loadStatus} />;
  }

  // ready
  return <AuthContext.Provider value={{ ...auth, logout }}>{children}</AuthContext.Provider>;
}
