import { ScanProvider } from './context/ScanContext.jsx';
import { ToastProvider } from './lib/toast.jsx';
import IndustrialDashboard from './IndustrialDashboard.jsx';
import ErrorBoundary from './ErrorBoundary.jsx';
import AuthGate from './AuthGate.jsx';

/**
 * App shell. AuthGate sits above ScanProvider: when the backend requires
 * authentication it shows the sign-in screen and holds back the dashboard, so
 * the scan state and SSE stream (owned by ScanProvider) only start once the
 * operator is in. In zero-config localhost mode the gate is transparent and the
 * cockpit loads straight away. ScanProvider then owns all scan state and exposes
 * it via the `useScan` hook; ToastProvider wraps everything so any component (and
 * the <ScanToasts/> watcher) can raise action feedback. An outer ErrorBoundary
 * turns any unexpected UI error into a recoverable screen rather than a blank page.
 */
export default function App() {
  return (
    <ErrorBoundary>
      <ToastProvider>
        <AuthGate>
          <ScanProvider>
            <IndustrialDashboard />
          </ScanProvider>
        </AuthGate>
      </ToastProvider>
    </ErrorBoundary>
  );
}
