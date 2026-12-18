import { Navigate, Route, Routes } from "react-router-dom";
import type { ReactElement } from "react";
import Layout from "./components/Layout";
import { useAuth } from "./lib/auth";
import Login from "./pages/Login";
import Dashboard from "./pages/Dashboard";
import Pentest from "./pages/Pentest";
import ScanDetail from "./pages/ScanDetail";
import Findings from "./pages/Findings";
import NetworkTools from "./pages/NetworkTools";
import WebApi from "./pages/WebApi";
import Android from "./pages/Android";
import Forensics from "./pages/Forensics";
import Malware from "./pages/Malware";
import Vulns from "./pages/Vulns";
import TestData from "./pages/TestData";
import Tenants from "./pages/Tenants";
import Reports from "./pages/Reports";
import Audit from "./pages/Audit";
import Settings from "./pages/Settings";

function Protected({ children }: { children: ReactElement }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="grid min-h-screen place-items-center">
        <div className="mono text-xs text-muted">INITIALISING SECURE SESSION…</div>
      </div>
    );
  }
  return user ? children : <Navigate to="/login" replace />;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route
        element={
          <Protected>
            <Layout />
          </Protected>
        }
      >
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/pentest" element={<Pentest />} />
        <Route path="/scans/:id" element={<ScanDetail />} />
        <Route path="/findings" element={<Findings />} />
        <Route path="/network" element={<NetworkTools />} />
        <Route path="/web" element={<WebApi />} />
        <Route path="/android" element={<Android />} />
        <Route path="/forensics" element={<Forensics />} />
        <Route path="/malware" element={<Malware />} />
        <Route path="/vulns" element={<Vulns />} />
        <Route path="/test-data" element={<TestData />} />
        <Route path="/tenants" element={<Tenants />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/audit" element={<Audit />} />
        <Route path="/settings" element={<Settings />} />
      </Route>
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}
