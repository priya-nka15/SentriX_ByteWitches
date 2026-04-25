import { useState, useEffect } from 'react';
import { Shield, AlertTriangle, CheckCircle, XCircle, LogOut, Info } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts';
import { RedTeamPanel } from '../components/RedTeamPanel';
import { ExportModal } from '../components/ExportModal';
import { MitrePanel } from '../components/MitrePanel';
import { ReasonsBreakdown } from '../components/ReasonsBreakdown';
import { HoneypotMonitor } from '../components/HoneypotMonitor';

interface Alert {
  session_id: string;
  username: string;
  timestamp: string;
  trust_score: number;
  label: string;
  reasons: any[];
  ip_address: string;
  mitre?: any;
  trigger?: string;
}

interface DashboardStats {
  trust_score: number;
  failed_attempts: number;
  locked: boolean;
  total_logins: number;
  threats_detected: number;
  honeypot_sessions: number;
  malicious_honeypot_actions: number;
  trends: any[];
}

export default function AdminDashboard() {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [wsMessage, setWsMessage] = useState<any>(null);
  const navigate = useNavigate();

  const token = localStorage.getItem('admin_token');

  const fetchDashboard = async () => {
    if (!token) {
      navigate('/admin/login');
      return;
    }
    try {
      const resStats = await fetch(`http://localhost:8001/admin/dashboard?token=${token}`);
      if (resStats.status === 401) { navigate('/admin/login'); return; }
      if (resStats.ok) setStats(await resStats.json());

      const resAlerts = await fetch(`http://localhost:8001/admin/alerts?token=${token}`);
      if (resAlerts.ok) setAlerts(await resAlerts.json());
    } catch (err) {
      console.error(err);
    }
  };

  useEffect(() => {
    if (!token) {
      navigate('/admin/login');
      return;
    }
    fetchDashboard();

    const ws = new WebSocket('ws://localhost:8001/ws/alerts');
    ws.onmessage = (event) => {
      const data = JSON.parse(event.data);
      setWsMessage(data);
      if (data.type === 'alert' || data.type === 'resolution' || data.type === 'lockout' || data.type === 'honeypot_redirect' || data.type === 'honeypot_activity' || data.type === 'honeypot_threat' || data.type === 'honeypot_final') {
        fetchDashboard();
      }
    };

    return () => ws.close();
  }, [token, navigate]);

  const handleResolve = async (sessionId: string, approve: boolean) => {
    try {
      await fetch('http://localhost:8001/admin/resolve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session_id: sessionId, approve, token })
      });
      fetchDashboard();
      setWsMessage(null);
    } catch (err) {
      console.error(err);
    }
  };

  const handleReset = async () => {
    try {
      await fetch('http://localhost:8001/demo/reset', { method: 'POST' });
      fetchDashboard();
    } catch (err) {
      console.error(err);
    }
  };

  const handleLogout = () => {
    localStorage.removeItem('admin_token');
    navigate('/admin/login');
  }

  if (!stats) return <div className="flex-center" style={{ minHeight: '80vh' }}>Loading Secure Dashboard...</div>;

  return (
    <div style={{ padding: '2rem 0' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2rem' }}>
        <h1 style={{ color: 'var(--accent-purple)' }}><Shield style={{ display: 'inline', marginRight: '10px' }}/> SentriX Command Center</h1>
        <div style={{ display: 'flex', gap: '1rem' }}>
          <ExportModal token={token || ''} />
          <button className="btn btn-danger" onClick={handleReset}>Reset Demo</button>
          <button className="btn" onClick={handleLogout} style={{ color: 'var(--text-secondary)', borderColor: 'var(--text-secondary)' }}><LogOut size={16}/></button>
        </div>
      </div>

      {wsMessage && wsMessage.type === 'alert' && (
        <div className="card alert-pulse" style={{ marginBottom: '2rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <h3 style={{ color: 'var(--accent-red)' }}><AlertTriangle style={{ display: 'inline' }} /> CRITICAL ALERT: {wsMessage.label} Login Detected</h3>
            <p>{wsMessage.message}</p>
            <p style={{ fontSize: '0.875rem', color: 'var(--accent-red)', marginTop: '0.5rem' }}>Calculated Trust Score: {wsMessage.trust_score}%</p>
          </div>
        </div>
      )}

      {wsMessage && wsMessage.type === 'honeypot_redirect' && (
        <div className="card" style={{ marginBottom: '2rem', borderLeft: '4px solid var(--accent-cyan)' }}>
          <h3 style={{ color: 'var(--accent-cyan)' }}><Info style={{ display: 'inline' }} /> Honeypot Redirect</h3>
          <p>{wsMessage.message}</p>
          <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', marginTop: '0.5rem' }}>
            Session: {wsMessage.session_id} | Trust Score: {wsMessage.trust_score}
          </p>
        </div>
      )}

      {wsMessage && wsMessage.type === 'honeypot_threat' && (
        <div className="card alert-pulse" style={{ marginBottom: '2rem', borderLeft: '4px solid var(--accent-red)' }}>
          <h3 style={{ color: 'var(--accent-red)' }}><AlertTriangle style={{ display: 'inline' }} /> Honeypot Threat Confirmed</h3>
          <p>{wsMessage.message}</p>
          <p style={{ fontSize: '0.875rem', color: 'var(--accent-red)', marginTop: '0.5rem' }}>
            Action: {wsMessage.action} | Target: {wsMessage.target || 'unknown'}
          </p>
        </div>
      )}
      
      {stats.locked && (
        <div className="card alert-pulse" style={{ marginBottom: '2rem', textAlign: 'center' }}>
          <h2 style={{ color: 'var(--accent-red)' }}>SYSTEM LOCKED (12 HOURS)</h2>
          <p>Multiple high-risk threat verifications failed. All sessions terminated.</p>
        </div>
      )}

      <RedTeamPanel token={token || ''} />

      <div className="grid-2" style={{ marginBottom: '2rem' }}>
        <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'center', alignItems: 'center' }}>
          <h3 style={{ color: 'var(--text-secondary)' }}>Global Network Trust Score</h3>
          <div style={{ fontSize: '4rem', fontWeight: 'bold', color: stats.trust_score < 70 ? 'var(--accent-red)' : 'var(--accent-green)', fontFamily: 'Orbitron', marginTop: '1rem' }}>
            {stats.trust_score}%
          </div>
        </div>
        
        <div className="card">
          <h3 style={{ marginBottom: '1rem', color: 'var(--text-secondary)' }}>Recent Trust Trends</h3>
          <div style={{ height: '150px', width: '100%' }}>
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={stats.trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                <XAxis dataKey="time" stroke="#9ca3af" fontSize={12} />
                <YAxis domain={[0, 100]} stroke="#9ca3af" fontSize={12} />
                <Tooltip contentStyle={{ backgroundColor: '#111827', border: '1px solid #374151' }} />
                <Line type="monotone" dataKey="score" stroke="var(--accent-purple)" strokeWidth={2} dot={{ r: 4 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid-2" style={{ marginBottom: '2rem' }}>
        <div className="card">
          <h3 style={{ color: 'var(--text-secondary)' }}>Active Honeypot Sessions</h3>
          <div style={{ fontSize: '2rem', marginTop: '0.75rem', color: 'var(--accent-cyan)', fontFamily: 'Orbitron' }}>
            {stats.honeypot_sessions}
          </div>
        </div>
        <div className="card">
          <h3 style={{ color: 'var(--text-secondary)' }}>Malicious Honeypot Actions</h3>
          <div style={{ fontSize: '2rem', marginTop: '0.75rem', color: 'var(--accent-red)', fontFamily: 'Orbitron' }}>
            {stats.malicious_honeypot_actions}
          </div>
        </div>
      </div>

      {/* Adaptive Honeypot Monitor */}
      <HoneypotMonitor />

      <div className="card">
        <h3 style={{ marginBottom: '1.5rem', color: 'var(--accent-purple)' }}>Pending Zero Trust Approvals</h3>
        {alerts.filter(a => a.trigger !== "simulated").length === 0 ? (
          <p style={{ color: 'var(--text-secondary)', fontStyle: 'italic' }}>No pending alerts. System clear.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {alerts.filter(a => a.trigger !== "simulated").map((alert) => (
              <div key={alert.session_id} style={{ padding: '1.5rem', backgroundColor: 'var(--bg-secondary)', borderRadius: '4px', borderLeft: `4px solid ${alert.label === 'High Risk' ? 'var(--accent-red)' : 'var(--accent-purple)'}` }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1rem' }}>
                  <div>
                    <h4 style={{ color: alert.label === 'High Risk' ? 'var(--accent-red)' : 'var(--accent-purple)' }}>
                      [{alert.label.toUpperCase()}] User: {alert.username}
                    </h4>
                    <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                      Time: {new Date(alert.timestamp).toLocaleString()} | IP: {alert.ip_address}
                    </p>
                  </div>
                  <div style={{ textAlign: 'right' }}>
                    <div style={{ fontSize: '1.5rem', fontWeight: 'bold', color: alert.label === 'High Risk' ? 'var(--accent-red)' : 'var(--accent-purple)', fontFamily: 'Orbitron' }}>
                      {alert.trust_score} / 100
                    </div>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Trust Score</span>
                  </div>
                </div>

                <div style={{ backgroundColor: 'var(--bg-primary)', padding: '1rem', borderRadius: '4px', marginBottom: '1rem' }}>
                  <ReasonsBreakdown reasons={alert.reasons} />
                  <MitrePanel mitre={alert.mitre} />
                </div>

                <div style={{ display: 'flex', gap: '1rem', justifyContent: 'flex-end' }}>
                  <button className="btn btn-success" onClick={() => handleResolve(alert.session_id, true)}>
                    <CheckCircle size={16} /> Approve Access
                  </button>
                  <button className="btn btn-danger" onClick={() => handleResolve(alert.session_id, false)}>
                    <XCircle size={16} /> Drop to Honeypot
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {alerts.filter(a => a.trigger === "simulated").length > 0 && (
        <div className="card" style={{ marginTop: '2rem', border: '1px solid var(--accent-cyan)' }}>
          <h3 style={{ marginBottom: '1.5rem', color: 'var(--accent-cyan)' }}>Active Simulations</h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            {alerts.filter(a => a.trigger === "simulated").map((alert) => (
              <div key={alert.session_id} style={{ padding: '1.5rem', backgroundColor: 'rgba(34, 211, 238, 0.05)', borderRadius: '4px', borderLeft: `4px solid var(--accent-cyan)` }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '1rem' }}>
                  <div>
                    <h4 style={{ color: 'var(--accent-cyan)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <span style={{ backgroundColor: '#b45309', color: '#fff', padding: '2px 6px', borderRadius: '4px', fontSize: '0.7rem' }}>SIM</span>
                      [{alert.label.toUpperCase()}] User: {alert.username}
                    </h4>
                    <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', marginTop: '0.25rem' }}>
                      Time: {new Date(alert.timestamp).toLocaleString()} | IP: {alert.ip_address}
                    </p>
                  </div>
                  <div style={{ textAlign: 'right' }}>
                    <div style={{ fontSize: '1.5rem', fontWeight: 'bold', color: 'var(--accent-cyan)', fontFamily: 'Orbitron' }}>
                      {alert.trust_score} / 100
                    </div>
                    <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Trust Score</span>
                  </div>
                </div>

                <div style={{ backgroundColor: 'var(--bg-primary)', padding: '1rem', borderRadius: '4px' }}>
                  <ReasonsBreakdown reasons={alert.reasons} />
                  <MitrePanel mitre={alert.mitre} />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
