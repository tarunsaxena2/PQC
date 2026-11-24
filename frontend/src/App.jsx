import { Navigate, Route, Routes } from "react-router-dom";

import { AuthProvider, useAuth } from "./auth.jsx";
import Layout from "./components/Layout.jsx";
import LoginPage from "./pages/LoginPage.jsx";
import ProjectsPage from "./pages/ProjectsPage.jsx";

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
          path="/"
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
