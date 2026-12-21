import { Navigate, Route, Routes } from "react-router-dom";

import { AuthProvider, useAuth } from "./auth.jsx";
import Layout from "./components/Layout.jsx";
import DashboardPage from "./pages/DashboardPage.jsx";
import FindingDetailPage from "./pages/FindingDetailPage.jsx";
import FindingsPage from "./pages/FindingsPage.jsx";
import HistoryPage from "./pages/HistoryPage.jsx";
import LoginPage from "./pages/LoginPage.jsx";
import MigratePage from "./pages/MigratePage.jsx";
import MlkemPage from "./pages/MlkemPage.jsx";
import NewScanPage from "./pages/NewScanPage.jsx";
import ProjectsPage from "./pages/ProjectsPage.jsx";
import StegoComparePage from "./pages/StegoComparePage.jsx";
import StegoDecryptPage from "./pages/StegoDecryptPage.jsx";
import StegoHidePage from "./pages/StegoHidePage.jsx";
import StegoOverviewPage from "./pages/StegoOverviewPage.jsx";
import ReportsPage from "./pages/ReportsPage.jsx";
import RoadmapPage from "./pages/RoadmapPage.jsx";

// Pages that need a login. While we are still checking a saved token we show nothing that could flash the login page.
function RequireAuth({ children }) {
  const { user, ready } = useAuth();
  if (!ready) return <p className="p-8 text-slate-500">Loading...</p>;
  return user ? children : <Navigate to="/login" replace />;
}

export default function App() {
  return (
    <AuthProvider>
      <Routes>
        <Route path="/login" element={<LoginPage mode="login" />} />
        <Route path="/signup" element={<LoginPage mode="signup" />} />
        <Route
          path="/projects/:projectId/scan"
          element={
            <RequireAuth>
              <Layout>
                <NewScanPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/scans/:scanId/findings"
          element={
            <RequireAuth>
              <Layout>
                <FindingsPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/findings/:findingId"
          element={
            <RequireAuth>
              <Layout>
                <FindingDetailPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/scans/:scanId/migrate"
          element={
            <RequireAuth>
              <Layout>
                <MigratePage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/projects/:projectId/history"
          element={
            <RequireAuth>
              <Layout>
                <HistoryPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/scans/:scanId/roadmap"
          element={
            <RequireAuth>
              <Layout>
                <RoadmapPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/scans/:scanId/reports"
          element={
            <RequireAuth>
              <Layout>
                <ReportsPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/mlkem"
          element={
            <RequireAuth>
              <Layout>
                <MlkemPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/"
          element={
            <RequireAuth>
              <Layout>
                <DashboardPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/stego"
          element={
            <RequireAuth>
              <Layout>
                <StegoOverviewPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/stego/hide"
          element={
            <RequireAuth>
              <Layout>
                <StegoHidePage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/stego/decrypt"
          element={
            <RequireAuth>
              <Layout>
                <StegoDecryptPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/stego/compare"
          element={
            <RequireAuth>
              <Layout>
                <StegoComparePage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route
          path="/projects"
          element={
            <RequireAuth>
              <Layout>
                <ProjectsPage />
              </Layout>
            </RequireAuth>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AuthProvider>
  );
}
