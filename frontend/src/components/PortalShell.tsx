import React, { useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import {
  Bell,
  ClipboardCheck,
  FileText,
  FileWarning,
  Globe,
  LayoutDashboard,
  LogOut,
  Network,
  ScrollText,
  SearchCode,
  Settings,
  Shield,
  Upload,
} from "lucide-react";
import { AuthUser, clearAuth } from "../api/client";
import { useI18n } from "../i18n";

interface PortalShellProps {
  user: AuthUser | null;
  onLogout?: () => void;
  breadcrumbs?: string[];
  title?: string;
  headerAction?: React.ReactNode;
  children: React.ReactNode;
}

export function PlaceholderEmblem() {
  return (
    <svg
      width="38"
      height="38"
      viewBox="0 0 38 38"
      role="img"
      aria-label="Placeholder department emblem"
    >
      <rect x="2" y="2" width="34" height="34" rx="4" fill="#4E121A" stroke="#B8860B" strokeWidth="2" />
      <path d="M19 8 L28 13 V21 C28 26 23.5 29.5 19 31 C14.5 29.5 10 26 10 21 V13 Z" fill="none" stroke="#FAF7F2" strokeWidth="1.8" />
      <circle cx="19" cy="19" r="3.5" fill="#B8860B" />
    </svg>
  );
}

export function PortalShell({
  user,
  onLogout,
  breadcrumbs = [],
  title,
  headerAction,
  children,
}: PortalShellProps) {
  const { lang, setLang, t } = useI18n();
  const navigate = useNavigate();
  const [highContrast, setHighContrast] = useState(false);

  const toggleContrast = () => {
    const next = !highContrast;
    setHighContrast(next);
    document.body.classList.toggle("high-contrast", next);
  };

  const setTextSize = (size: "text-sm" | "text-md" | "text-lg") => {
    document.body.classList.remove("text-sm", "text-md", "text-lg");
    document.body.classList.add(size);
  };

  const handleLogout = () => {
    clearAuth();
    onLogout?.();
    navigate("/login");
  };

  const canViewAudit =
    user && ["Admin", "Reviewer", "Authorised Signatory"].includes(user.role);

  return (
    <>
      <a className="skip-link" href="#main-content">
        {t.skipToContent}
      </a>

      <div className="utility-bar">
        <a href="#main-content">{t.skipToContent}</a>
        <div className="utility-controls">
          <button type="button" onClick={() => setTextSize("text-sm")} aria-label="Smaller text">
            A-
          </button>
          <button type="button" onClick={() => setTextSize("text-md")} aria-label="Default text">
            A
          </button>
          <button type="button" onClick={() => setTextSize("text-lg")} aria-label="Larger text">
            A+
          </button>
          <button type="button" onClick={toggleContrast} aria-pressed={highContrast}>
            {t.highContrast}
          </button>
          <button
            type="button"
            onClick={() => setLang(lang === "en" ? "ta" : "en")}
            aria-label="Switch language"
          >
            {lang === "en" ? "தமிழ்" : "English"}
          </button>
        </div>
      </div>

      <header className="portal-header">
        <div className="brand-group">
          <PlaceholderEmblem />
          <div>
            <p className="brand-title">{t.appTitle}</p>
            <p className="brand-subtitle">{t.appSubtitle}</p>
          </div>
        </div>
        {user && (
          <div className="user-bar">
            <Shield size={16} aria-hidden="true" />
            <span>
              {user.full_name} ({user.role})
            </span>
            <button type="button" className="btn btn-header" onClick={handleLogout}>
              <LogOut size={15} aria-hidden="true" />
              {t.signOut}
            </button>
          </div>
        )}
      </header>

      <div className="portal-body" style={!user ? { gridTemplateColumns: "1fr" } : undefined}>
        {user && (
          <nav className="portal-sidebar" aria-label="Primary navigation">
            <ul className="nav-list">
              <li>
                <NavLink to="/" end className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                  <LayoutDashboard size={16} aria-hidden="true" />
                  {t.nav.dashboard}
                </NavLink>
              </li>
              {(user.role === "Admin" || user.role === "Analyst") && (
                <li>
                  <NavLink to="/upload" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                    <Upload size={16} aria-hidden="true" />
                    {t.nav.upload}
                  </NavLink>
                </li>
              )}
              <li>
                <NavLink to="/complaints" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                  <FileText size={16} aria-hidden="true" />
                  {t.nav.complaints}
                </NavLink>
              </li>
              <li>
                <NavLink to="/indicators" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                  <SearchCode size={16} aria-hidden="true" />
                  {t.nav.indicators}
                </NavLink>
              </li>
              <li>
                <NavLink to="/domains" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                  <Globe size={16} aria-hidden="true" />
                  {t.nav.domains}
                </NavLink>
              </li>
              <li>
                <NavLink to="/review-queue" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                  <ClipboardCheck size={16} aria-hidden="true" />
                  Review Queue
                </NavLink>
              </li>
              <li>
                <NavLink to="/graph" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                  <Network size={16} aria-hidden="true" />
                  Relationship Graph
                </NavLink>
              </li>
              <li>
                <NavLink to="/monitoring" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                  <Bell size={16} aria-hidden="true" />
                  Monitoring
                </NavLink>
              </li>
              <li>
                <NavLink to="/notices" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                  <FileWarning size={16} aria-hidden="true" />
                  Notices &amp; Reports
                </NavLink>
              </li>
              {canViewAudit && (
                <li>
                  <NavLink to="/admin" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                    <Settings size={16} aria-hidden="true" />
                    Admin
                  </NavLink>
                </li>
              )}
              {canViewAudit && (
                <li>
                  <NavLink to="/audit-log" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
                    <ScrollText size={16} aria-hidden="true" />
                    {t.nav.audit}
                  </NavLink>
                </li>
              )}
            </ul>
          </nav>
        )}

        <main id="main-content" className="portal-main">
          {user && breadcrumbs.length > 0 && (
            <div className="breadcrumbs" aria-label="Breadcrumb">
              {breadcrumbs.join(" / ")}
            </div>
          )}
          {user && title && (
            <div className="page-header">
              <h1 className="page-title">{title}</h1>
              {headerAction}
            </div>
          )}
          {children}
        </main>
      </div>

      <footer className="portal-footer">
        <span>{t.footerPrototype}</span>
        <span>
          {t.footerVersion} | {t.footerAccess} | {t.footerHelp}
        </span>
      </footer>
    </>
  );
}
