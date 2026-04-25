import { BrowserRouter as Router, Routes, Route } from 'react-router-dom';
import StartPage from './pages/StartPage';
import LoginPage from './pages/LoginPage';
import AdminLogin from './pages/AdminLogin';
import AdminDashboard from './pages/AdminDashboard';
import UserAccess from './pages/UserAccess';
import HoneypotAccess from './pages/HoneypotAccess';
import './index.css';

function App() {
  return (
    <Router>
      <div className="scanline"></div>
      <div className="container">
        <Routes>
          <Route path="/" element={<StartPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/admin/login" element={<AdminLogin />} />
          <Route path="/admin" element={<AdminDashboard />} />
          <Route path="/access/:sessionId" element={<UserAccess />} />
          <Route path="/decoy/:sessionId" element={<HoneypotAccess />} />
        </Routes>
      </div>
    </Router>
  );
}

export default App;
