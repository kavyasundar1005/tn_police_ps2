import { useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthUser, getStoredUser } from "./api/client";
import { I18nProvider } from "./i18n";
import { AuditLogPage } from "./pages/AuditLogPage";
import { ComplaintsPage } from "./pages/ComplaintsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { IndicatorsPage } from "./pages/IndicatorsPage";
import { LoginPage } from "./pages/LoginPage";
import { AdminPage, GraphPage, MonitoringPage, NoticesPage } from "./pages/OperationsPages";
import { ReviewQueuePage } from "./pages/ReviewQueuePage";
import { UploadPage } from "./pages/UploadPage";
import { DomainsListPage, WebsiteRecordPage } from "./pages/WebsiteRecordPage";

export function App() {
  const [user, setUser] = useState<AuthUser | null>(() => getStoredUser());

  const handleLogout = () => setUser(null);

  return (
    <I18nProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage onLogin={setUser} />} />
          <Route
            path="/"
            element={user ? <DashboardPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/upload"
            element={user ? <UploadPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/complaints"
            element={user ? <ComplaintsPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/indicators"
            element={user ? <IndicatorsPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/domains"
            element={user ? <DomainsListPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/review-queue"
            element={user ? <ReviewQueuePage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/graph"
            element={user ? <GraphPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/monitoring"
            element={user ? <MonitoringPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/notices"
            element={user ? <NoticesPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/admin"
            element={user ? <AdminPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/websites/:domainId"
            element={user ? <WebsiteRecordPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route
            path="/audit-log"
            element={user ? <AuditLogPage user={user} onLogout={handleLogout} /> : <Navigate to="/login" replace />}
          />
          <Route path="*" element={<Navigate to={user ? "/" : "/login"} replace />} />
        </Routes>
      </BrowserRouter>
    </I18nProvider>
  );
}
