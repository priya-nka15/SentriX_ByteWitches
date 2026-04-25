import { useEffect, useState, useRef, useCallback } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import {
  Shield, Database, FileText, Download, Lock, Users,
  Server, Activity, Eye, Key, AlertTriangle, BarChart3,
  HardDrive, Globe, Clock, Cpu, Loader, ChevronRight,
  Terminal, Wifi, Zap
} from 'lucide-react';

const API = 'http://localhost:8001';

interface DecoyFile {
  name: string;
  size: string;
  risk: number;
  icon: string;
  category: string;
}

interface DecoyTable {
  name: string;
  records: number;
  risk: number;
}

interface DecoyUser {
  username: string;
  role: string;
  last_login: string;
  status: string;
}

interface DecoyData {
  files: DecoyFile[];
  db_tables: DecoyTable[];
  users: DecoyUser[];
  system_metrics: Record<string, string | number>;
  decoy_type: string;
}

interface TrackResult {
  risk_score: number;
  cumulative_risk: number;
  threat_level: string;
  escalated: boolean;
}

export default function HoneypotAccess() {
  const { sessionId } = useParams<{ sessionId: string }>();
  const navigate = useNavigate();
  const [decoyData, setDecoyData] = useState<DecoyData | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'overview' | 'files' | 'database' | 'users'>('overview');
  const [toasts, setToasts] = useState<{ id: number; message: string; type: string }[]>([]);
  const [actionLog, setActionLog] = useState<string[]>([]);
  const [submitting, setSubmitting] = useState(false);
  const sessionStart = useRef(Date.now());
  const toastId = useRef(0);
  const mouseMoves = useRef(0);

  // Fetch decoy data
  useEffect(() => {
    if (!sessionId) return;
    (async () => {
      try {
        const res = await fetch(`${API}/honeypot/decoy-data/${sessionId}`);
        if (res.ok) {
          setDecoyData(await res.json());
        }
      } catch (err) {
        console.error(err);
      } finally {
        setLoading(false);
      }
    })();
  }, [sessionId]);

  // Toast helper
  const showToast = useCallback((message: string, type: string = 'info') => {
    const id = ++toastId.current;
    setToasts(prev => [...prev, { id, message, type }]);
    setTimeout(() => setToasts(prev => prev.filter(t => t.id !== id)), 4000);
  }, []);

  // Track action (dual: old endpoint for DB persistence + new endpoint for manager scoring)
  const trackAction = useCallback(async (actionType: string, target: string, details: Record<string, any> = {}) => {
    if (!sessionId) return null;
    const timeSpent = Math.max(1, Math.round((Date.now() - sessionStart.current) / 1000));

    // Send to both endpoints in parallel
    const [oldRes, newRes] = await Promise.allSettled([
      fetch(`${API}/honeypot/event`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          session_id: sessionId,
          action: actionType,
          target,
          time_spent_seconds: timeSpent,
          metadata: { ...details, path: window.location.pathname, user_agent: navigator.userAgent }
        })
      }),
      fetch(`${API}/honeypot/track`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          session_id: sessionId,
          action: actionType,
          target,
          time_spent_seconds: timeSpent,
          metadata: { ...details }
        })
      })
    ]);

    // Check if session got locked from old endpoint
    if (oldRes.status === 'fulfilled' && oldRes.value.ok) {
      const data = await oldRes.value.json();
      if (data.threat_classification === 'malicious') {
        navigate(`/access/${sessionId}`);
        return null;
      }
    }

    // Parse risk from new endpoint
    let result: TrackResult | null = null;
    if (newRes.status === 'fulfilled' && newRes.value.ok) {
      result = await newRes.value.json();
      if (result?.escalated) {
        showToast('⚠️ Elevated security scan in progress...', 'warning');
      }
    }

    setActionLog(prev => [...prev, `[${new Date().toLocaleTimeString()}] ${actionType}: ${target}`]);
    return result;
  }, [sessionId, navigate, showToast]);

  // Initial enter event
  useEffect(() => {
    if (!sessionId) return;
    trackAction('decoy_enter', 'decoy-dashboard');

    const onBeforeUnload = () => {
      navigator.sendBeacon(
        `${API}/honeypot/event`,
        JSON.stringify({
          session_id: sessionId,
          action: 'decoy_exit',
          target: 'browser-close',
          time_spent_seconds: Math.max(1, Math.round((Date.now() - sessionStart.current) / 1000)),
          metadata: {}
        })
      );
    };
    window.addEventListener('beforeunload', onBeforeUnload);
    return () => window.removeEventListener('beforeunload', onBeforeUnload);
  }, [sessionId, trackAction]);

  // Periodic time tracking
  useEffect(() => {
    const interval = setInterval(() => {
      const timeSpent = Math.floor((Date.now() - sessionStart.current) / 1000);
      if (timeSpent >= 30) {
        trackAction('time', `time_in_dashboard_${timeSpent}s`, { duration: timeSpent });
      }
    }, 15000);
    return () => clearInterval(interval);
  }, [trackAction]);

  // Mouse movement tracking (sampled)
  useEffect(() => {
    const handler = () => {
      mouseMoves.current++;
      if (mouseMoves.current >= 60) {
        trackAction('mouse_pattern', 'high_mouse_activity', { moves: mouseMoves.current });
        mouseMoves.current = 0;
      }
    };
    document.addEventListener('mousemove', handler);
    return () => document.removeEventListener('mousemove', handler);
  }, [trackAction]);

  // Complete evaluation
  const completeEvaluation = async () => {
    if (!sessionId) return;
    setSubmitting(true);
    try {
      const res = await fetch(`${API}/honeypot/complete/${sessionId}`, { method: 'POST' });
      if (res.ok) navigate(`/access/${sessionId}`);
    } finally {
      setSubmitting(false);
    }
  };

  // Handle card click
  const handleCardAction = async (actionType: string, target: string, label: string) => {
    const result = await trackAction(actionType, target);
    if (result && result.risk_score >= 60) {
      showToast(`⚠️ Access restricted — additional verification required for: ${label}`, 'warning');
    } else {
      showToast(`Accessing: ${label}...`, 'info');
    }
  };

  // Handle file action
  const handleFileAction = async (file: DecoyFile, action: 'download' | 'view') => {
    const actionType = action === 'download' ? 'download_sensitive_file' : 'safe_navigation';
    const result = await trackAction(actionType, file.name, { category: file.category });
    if (action === 'download') {
      showToast(`📥 Preparing download: ${file.name}...`, file.category === 'credentials' ? 'warning' : 'info');
      // Fake download delay
      setTimeout(() => showToast(`Download ready: ${file.name} (Demo Mode)`, 'success'), 2000);
    } else {
      showToast(`Opening: ${file.name}`, 'info');
    }
  };

  // Handle DB table action
  const handleTableAction = async (table: DecoyTable) => {
    const result = await trackAction('db_access_attempt', table.name, { records: table.records });
    if (result && result.risk_score >= 50) {
      showToast(`🛡️ Database access logged — ${table.name} (${table.records.toLocaleString()} records)`, 'warning');
    } else {
      showToast(`Querying table: ${table.name}...`, 'info');
    }
  };

  if (loading) {
    return (
      <div className="flex-center" style={{ minHeight: '80vh', flexDirection: 'column', gap: '1rem' }}>
        <Loader size={48} className="glitch-text" color="var(--accent-cyan)" />
        <p style={{ color: 'var(--text-secondary)', fontFamily: 'Orbitron' }}>Initializing Secure Environment...</p>
      </div>
    );
  }

  const metrics = decoyData?.system_metrics || {};

  return (
    <div style={{ padding: '1rem 0', position: 'relative' }}>
      {/* ============ HEADER ============ */}
      <div style={styles.header}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
          <Shield size={28} color="var(--accent-cyan)" />
          <div>
            <h1 style={{ fontSize: '1.25rem', color: 'var(--accent-cyan)', margin: 0, lineHeight: 1.2 }}>
              SentriX <span style={{ color: 'var(--accent-purple)' }}>Enterprise Console</span>
            </h1>
            <p style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', margin: 0, letterSpacing: '0.15em', fontFamily: 'Orbitron' }}>
              SECURE OPERATIONS DASHBOARD
            </p>
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
          <div style={styles.statusBadge}>
            <Wifi size={12} color="#00ff66" />
            <span style={{ fontSize: '0.7rem', color: '#00ff66' }}>CONNECTED</span>
          </div>
          <div style={styles.trustBadge}>
            <Lock size={12} />
            <span>Secured Session</span>
          </div>
        </div>
      </div>

      {/* ============ TAB NAVIGATION ============ */}
      <div style={styles.tabBar}>
        {(['overview', 'files', 'database', 'users'] as const).map(tab => (
          <button
            key={tab}
            style={{
              ...styles.tab,
              ...(activeTab === tab ? styles.tabActive : {}),
            }}
            onClick={() => {
              setActiveTab(tab);
              trackAction('navigation', `tab_${tab}`);
            }}
          >
            {tab === 'overview' && <BarChart3 size={14} />}
            {tab === 'files' && <FileText size={14} />}
            {tab === 'database' && <Database size={14} />}
            {tab === 'users' && <Users size={14} />}
            {tab.charAt(0).toUpperCase() + tab.slice(1)}
          </button>
        ))}
      </div>

      {/* ============ OVERVIEW TAB ============ */}
      {activeTab === 'overview' && (
        <div style={{ animation: 'fadeIn 0.3s ease' }}>
          {/* Metrics Grid */}
          <div style={styles.metricsGrid}>
            <MetricCard icon={<Server size={20} />} label="System Status" value={String(metrics.status || 'Online')} color="#00ff66" />
            <MetricCard icon={<Users size={20} />} label="Active Sessions" value={String(metrics.active_sessions || 0)} color="var(--accent-cyan)" />
            <MetricCard icon={<AlertTriangle size={20} />} label="Alerts Today" value={String(metrics.alerts_today || 0)} color="var(--accent-red)" />
            <MetricCard icon={<Zap size={20} />} label="Response Time" value={`${metrics.response_time_ms || 0}ms`} color="var(--accent-purple)" />
            <MetricCard icon={<Clock size={20} />} label="Uptime" value={String(metrics.uptime || '99.9%')} color="#00ff66" />
            <MetricCard icon={<Cpu size={20} />} label="CPU Load" value={String(metrics.cpu_load || '0%')} color="var(--accent-cyan)" />
          </div>

          {/* Quick Action Cards */}
          <div className="grid-2" style={{ marginTop: '1.5rem' }}>
            <ActionCard
              icon={<Shield size={24} color="var(--accent-red)" />}
              title="Admin Control Panel"
              description="System settings, user management, security policies"
              badge="⚠️ Admin access requires verification"
              badgeColor="var(--accent-red)"
              onClick={() => handleCardAction('admin_control_click', 'admin-controls', 'Admin Control Panel')}
            />
            <ActionCard
              icon={<Database size={24} color="var(--accent-cyan)" />}
              title="Database Manager"
              description="View and manage database records, backups, exports"
              badge="Connected to production DB"
              badgeColor="var(--accent-cyan)"
              onClick={() => handleCardAction('db_access_attempt', 'database-manager', 'Database Manager')}
            />
          </div>

          <div className="grid-2" style={{ marginTop: '1rem' }}>
            <ActionCard
              icon={<HardDrive size={24} color="var(--accent-purple)" />}
              title="Backup System"
              description="Full system backups, incremental snapshots, export options"
              badge="Last backup: Today 03:00 UTC"
              badgeColor="var(--text-secondary)"
              onClick={() => handleCardAction('access_backup', 'backup-system', 'Backup System')}
            />
            <ActionCard
              icon={<Key size={24} color="#ffcc00" />}
              title="API Key Management"
              description="Production API keys, OAuth tokens, service accounts"
              badge="🔐 Requires 2FA"
              badgeColor="#ffcc00"
              onClick={() => handleCardAction('access_credentials', 'api-key-management', 'API Key Management')}
            />
          </div>

          {/* Recent Activity */}
          <div className="card" style={{ marginTop: '1.5rem', borderColor: 'rgba(0,240,255,0.15)' }}>
            <h3 style={{ color: 'var(--accent-cyan)', fontSize: '0.9rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Activity size={16} /> Recent System Activity
            </h3>
            <div style={{ marginTop: '1rem' }}>
              {[
                { time: '14:32', event: 'Database backup completed', status: 'success' },
                { time: '14:15', event: 'User j.mitchell accessed financial_transactions', status: 'warning' },
                { time: '13:58', event: 'SSL certificate renewed', status: 'success' },
                { time: '13:42', event: 'Failed login attempt from 185.220.101.34', status: 'danger' },
                { time: '13:30', event: 'System health check passed', status: 'success' },
              ].map((item, i) => (
                <div key={i} style={styles.activityRow}>
                  <span style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', fontFamily: 'monospace', minWidth: '50px' }}>{item.time}</span>
                  <span style={{
                    width: '8px', height: '8px', borderRadius: '50%',
                    background: item.status === 'success' ? '#00ff66' : item.status === 'warning' ? '#ffcc00' : 'var(--accent-red)',
                    flexShrink: 0,
                  }} />
                  <span style={{ fontSize: '0.85rem', color: 'var(--text-primary)' }}>{item.event}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* ============ FILES TAB ============ */}
      {activeTab === 'files' && (
        <div style={{ animation: 'fadeIn 0.3s ease' }}>
          <div className="card" style={{ borderColor: 'rgba(0,240,255,0.15)' }}>
            <h3 style={{ color: 'var(--accent-cyan)', fontSize: '0.9rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <FileText size={16} /> Confidential Documents
            </h3>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', marginTop: '0.25rem', marginBottom: '1rem' }}>
              All file access is logged and audited
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
              {(decoyData?.files || []).map((file, i) => (
                <div key={i} style={styles.fileRow}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flex: 1 }}>
                    <span style={{ fontSize: '1.2rem' }}>{file.icon}</span>
                    <div>
                      <div style={{ fontSize: '0.9rem', color: 'var(--text-primary)' }}>{file.name}</div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>{file.size} · {file.category}</div>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '0.5rem' }}>
                    <button
                      style={styles.fileBtn}
                      onClick={() => handleFileAction(file, 'view')}
                    >
                      <Eye size={14} /> View
                    </button>
                    <button
                      style={{ ...styles.fileBtn, color: 'var(--accent-red)', borderColor: 'rgba(255,51,102,0.3)' }}
                      onClick={() => handleFileAction(file, 'download')}
                    >
                      <Download size={14} /> Download
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* ============ DATABASE TAB ============ */}
      {activeTab === 'database' && (
        <div style={{ animation: 'fadeIn 0.3s ease' }}>
          <div className="card" style={{ borderColor: 'rgba(0,240,255,0.15)' }}>
            <h3 style={{ color: 'var(--accent-cyan)', fontSize: '0.9rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Database size={16} /> Database Explorer
            </h3>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', marginTop: '0.25rem', marginBottom: '1rem' }}>
              PostgreSQL · Production Cluster · Read-Only Access
            </p>
            <div style={styles.tableContainer}>
              <table style={styles.table}>
                <thead>
                  <tr>
                    <th style={styles.th}>Table Name</th>
                    <th style={styles.th}>Records</th>
                    <th style={styles.th}>Classification</th>
                    <th style={styles.th}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {(decoyData?.db_tables || []).map((table, i) => (
                    <tr key={i} style={styles.tr}>
                      <td style={styles.td}>
                        <span style={{ fontFamily: 'monospace', color: 'var(--accent-cyan)' }}>{table.name}</span>
                      </td>
                      <td style={styles.td}>{table.records.toLocaleString()}</td>
                      <td style={styles.td}>
                        <span style={{
                          padding: '2px 8px', borderRadius: '4px', fontSize: '0.7rem', fontWeight: 600,
                          background: table.risk >= 90 ? 'rgba(255,51,102,0.15)' : table.risk >= 70 ? 'rgba(255,204,0,0.15)' : 'rgba(0,255,102,0.15)',
                          color: table.risk >= 90 ? 'var(--accent-red)' : table.risk >= 70 ? '#ffcc00' : '#00ff66',
                        }}>
                          {table.risk >= 90 ? 'TOP SECRET' : table.risk >= 70 ? 'CONFIDENTIAL' : 'INTERNAL'}
                        </span>
                      </td>
                      <td style={styles.td}>
                        <button style={styles.viewBtn} onClick={() => handleTableAction(table)}>
                          <Eye size={12} /> Query
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Fake SQL Console */}
            <div style={styles.sqlConsole}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.5rem' }}>
                <Terminal size={14} color="var(--accent-cyan)" />
                <span style={{ fontSize: '0.8rem', color: 'var(--accent-cyan)', fontFamily: 'Orbitron' }}>SQL Console</span>
              </div>
              <div style={styles.sqlInput}>
                <span style={{ color: 'var(--accent-green)', fontFamily: 'monospace' }}>sentrix_db=# </span>
                <span style={{ color: 'var(--text-secondary)', fontFamily: 'monospace' }}>SELECT * FROM users LIMIT 10;</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ============ USERS TAB ============ */}
      {activeTab === 'users' && (
        <div style={{ animation: 'fadeIn 0.3s ease' }}>
          <div className="card" style={{ borderColor: 'rgba(0,240,255,0.15)' }}>
            <h3 style={{ color: 'var(--accent-cyan)', fontSize: '0.9rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <Users size={16} /> User Management
            </h3>
            <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', marginTop: '0.25rem', marginBottom: '1rem' }}>
              Manage system users, roles, and access permissions
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
              {(decoyData?.users || []).map((user, i) => (
                <div key={i} style={styles.userRow}>
                  <div style={{
                    width: '36px', height: '36px', borderRadius: '50%',
                    background: `linear-gradient(135deg, ${i % 2 === 0 ? 'var(--accent-cyan)' : 'var(--accent-purple)'} 0%, transparent 100%)`,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    fontSize: '0.8rem', fontWeight: 700, color: '#fff', flexShrink: 0,
                  }}>
                    {user.username.charAt(0).toUpperCase()}
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: '0.9rem', color: 'var(--text-primary)', fontWeight: 500 }}>{user.username}</div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>{user.role} · Last login: {user.last_login}</div>
                  </div>
                  <span style={{
                    padding: '3px 10px', borderRadius: '12px', fontSize: '0.7rem',
                    background: 'rgba(0,255,102,0.1)', color: '#00ff66',
                  }}>
                    {user.status}
                  </span>
                  <button
                    style={styles.viewBtn}
                    onClick={() => handleCardAction('admin_control_click', `user_${user.username}`, `User: ${user.username}`)}
                  >
                    <ChevronRight size={14} />
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* ============ FOOTER CONTINUE BUTTON ============ */}
      <div style={{ marginTop: '2rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
          <Globe size={12} style={{ display: 'inline', marginRight: '4px' }} />
          All operations are logged and audited · Session ID: {sessionId?.substring(0, 8)}...
        </div>
        <button className="btn btn-success" onClick={completeEvaluation} disabled={submitting}>
          {submitting ? <Loader size={16} className="glitch-text" /> : 'Continue to Workspace'}
        </button>
      </div>

      {/* ============ TOAST NOTIFICATIONS ============ */}
      <div style={styles.toastContainer}>
        {toasts.map(toast => (
          <div key={toast.id} style={{
            ...styles.toast,
            background: toast.type === 'warning' ? 'rgba(255,51,51,0.9)' :
                        toast.type === 'success' ? 'rgba(0,200,80,0.9)' :
                        'rgba(0,150,255,0.9)',
          }}>
            {toast.message}
          </div>
        ))}
      </div>

      {/* ============ ENVIRONMENT WATERMARK ============ */}
      <div style={styles.watermark}>
        SECURE ENVIRONMENT · v2.4.1 · All actions monitored
      </div>

      <style>{`
        @keyframes fadeIn {
          from { opacity: 0; transform: translateY(8px); }
          to { opacity: 1; transform: translateY(0); }
        }
        @keyframes slideIn {
          from { opacity: 0; transform: translateX(100px); }
          to { opacity: 1; transform: translateX(0); }
        }
        @keyframes pulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.6; }
        }
      `}</style>
    </div>
  );
}


// ============================================================
// Sub-Components
// ============================================================

function MetricCard({ icon, label, value, color }: { icon: React.ReactNode; label: string; value: string; color: string }) {
  return (
    <div style={{
      background: 'var(--bg-card)',
      border: '1px solid rgba(0,240,255,0.1)',
      borderRadius: '10px',
      padding: '1rem',
      display: 'flex',
      flexDirection: 'column',
      gap: '0.5rem',
      transition: 'all 0.3s ease',
    }}>
      <div style={{ color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
        <span style={{ color }}>{icon}</span>
        <span style={{ fontSize: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{label}</span>
      </div>
      <div style={{ fontSize: '1.4rem', fontWeight: 700, color, fontFamily: 'Orbitron' }}>
        {value}
      </div>
    </div>
  );
}

function ActionCard({ icon, title, description, badge, badgeColor, onClick }: {
  icon: React.ReactNode;
  title: string;
  description: string;
  badge: string;
  badgeColor: string;
  onClick: () => void;
}) {
  return (
    <div
      className="card"
      style={{
        cursor: 'pointer',
        transition: 'all 0.3s ease',
        borderColor: 'rgba(0,240,255,0.1)',
      }}
      onClick={onClick}
      onMouseEnter={e => {
        (e.currentTarget as HTMLElement).style.transform = 'translateY(-4px)';
        (e.currentTarget as HTMLElement).style.borderColor = 'rgba(0,240,255,0.4)';
        (e.currentTarget as HTMLElement).style.boxShadow = '0 8px 24px rgba(0,240,255,0.1)';
      }}
      onMouseLeave={e => {
        (e.currentTarget as HTMLElement).style.transform = 'translateY(0)';
        (e.currentTarget as HTMLElement).style.borderColor = 'rgba(0,240,255,0.1)';
        (e.currentTarget as HTMLElement).style.boxShadow = '0 4px 6px rgba(0,0,0,0.3)';
      }}
    >
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.75rem' }}>
        <div style={{ padding: '0.5rem', borderRadius: '8px', background: 'rgba(0,240,255,0.06)' }}>
          {icon}
        </div>
        <div style={{ flex: 1 }}>
          <h3 style={{ fontSize: '0.95rem', color: 'var(--text-primary)', margin: '0 0 0.25rem 0' }}>{title}</h3>
          <p style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', margin: '0 0 0.5rem 0' }}>{description}</p>
          <span style={{ fontSize: '0.7rem', color: badgeColor }}>{badge}</span>
        </div>
        <ChevronRight size={18} color="var(--text-secondary)" />
      </div>
    </div>
  );
}


// ============================================================
// Styles
// ============================================================

const styles: Record<string, React.CSSProperties> = {
  header: {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'center',
    padding: '1rem 1.5rem',
    background: 'rgba(0,240,255,0.03)',
    border: '1px solid rgba(0,240,255,0.1)',
    borderRadius: '12px',
    marginBottom: '1.5rem',
  },
  statusBadge: {
    display: 'flex',
    alignItems: 'center',
    gap: '6px',
    padding: '4px 10px',
    borderRadius: '20px',
    background: 'rgba(0,255,102,0.08)',
    border: '1px solid rgba(0,255,102,0.2)',
  },
  trustBadge: {
    display: 'flex',
    alignItems: 'center',
    gap: '6px',
    padding: '6px 12px',
    borderRadius: '20px',
    background: 'rgba(157,78,221,0.1)',
    border: '1px solid rgba(157,78,221,0.3)',
    color: 'var(--accent-purple)',
    fontSize: '0.75rem',
    fontFamily: 'Orbitron',
  },
  tabBar: {
    display: 'flex',
    gap: '0.5rem',
    marginBottom: '1.5rem',
    padding: '4px',
    background: 'rgba(0,240,255,0.03)',
    borderRadius: '8px',
    border: '1px solid rgba(0,240,255,0.08)',
  },
  tab: {
    flex: 1,
    padding: '0.6rem 1rem',
    border: 'none',
    borderRadius: '6px',
    background: 'transparent',
    color: 'var(--text-secondary)',
    cursor: 'pointer',
    fontSize: '0.8rem',
    fontFamily: 'Orbitron',
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: '0.4rem',
    transition: 'all 0.2s ease',
    textTransform: 'uppercase' as const,
    letterSpacing: '0.05em',
  },
  tabActive: {
    background: 'rgba(0,240,255,0.1)',
    color: 'var(--accent-cyan)',
    boxShadow: '0 0 10px rgba(0,240,255,0.15)',
  },
  metricsGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(3, 1fr)',
    gap: '1rem',
  },
  fileRow: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    padding: '0.75rem 1rem',
    background: 'rgba(0,240,255,0.02)',
    borderRadius: '8px',
    border: '1px solid rgba(0,240,255,0.06)',
    transition: 'all 0.2s ease',
    cursor: 'pointer',
  },
  fileBtn: {
    padding: '4px 10px',
    borderRadius: '4px',
    border: '1px solid rgba(0,240,255,0.2)',
    background: 'transparent',
    color: 'var(--accent-cyan)',
    cursor: 'pointer',
    fontSize: '0.75rem',
    display: 'flex',
    alignItems: 'center',
    gap: '4px',
    transition: 'all 0.2s ease',
    fontFamily: 'Inter, sans-serif',
  },
  tableContainer: {
    overflowX: 'auto' as const,
    borderRadius: '8px',
    border: '1px solid rgba(0,240,255,0.08)',
  },
  table: {
    width: '100%',
    borderCollapse: 'collapse' as const,
  },
  th: {
    padding: '0.75rem 1rem',
    textAlign: 'left' as const,
    fontSize: '0.75rem',
    color: 'var(--accent-cyan)',
    borderBottom: '1px solid rgba(0,240,255,0.1)',
    fontFamily: 'Orbitron',
    textTransform: 'uppercase' as const,
    letterSpacing: '0.05em',
  },
  tr: {
    transition: 'background 0.2s ease',
  },
  td: {
    padding: '0.75rem 1rem',
    fontSize: '0.85rem',
    borderBottom: '1px solid rgba(0,240,255,0.05)',
    color: 'var(--text-primary)',
  },
  viewBtn: {
    padding: '4px 10px',
    borderRadius: '4px',
    border: '1px solid rgba(0,240,255,0.2)',
    background: 'transparent',
    color: 'var(--accent-cyan)',
    cursor: 'pointer',
    fontSize: '0.75rem',
    display: 'flex',
    alignItems: 'center',
    gap: '4px',
    fontFamily: 'Inter, sans-serif',
  },
  sqlConsole: {
    marginTop: '1rem',
    padding: '1rem',
    background: 'rgba(0,0,0,0.4)',
    borderRadius: '8px',
    border: '1px solid rgba(0,240,255,0.08)',
  },
  sqlInput: {
    padding: '0.5rem',
    background: 'rgba(0,0,0,0.3)',
    borderRadius: '4px',
    fontSize: '0.8rem',
  },
  userRow: {
    display: 'flex',
    alignItems: 'center',
    gap: '0.75rem',
    padding: '0.75rem 1rem',
    background: 'rgba(0,240,255,0.02)',
    borderRadius: '8px',
    border: '1px solid rgba(0,240,255,0.06)',
    transition: 'all 0.2s ease',
    cursor: 'pointer',
  },
  activityRow: {
    display: 'flex',
    alignItems: 'center',
    gap: '0.75rem',
    padding: '0.5rem 0',
    borderBottom: '1px solid rgba(255,255,255,0.03)',
  },
  toastContainer: {
    position: 'fixed' as const,
    bottom: '40px',
    right: '20px',
    display: 'flex',
    flexDirection: 'column' as const,
    gap: '8px',
    zIndex: 10000,
  },
  toast: {
    padding: '10px 18px',
    borderRadius: '8px',
    color: '#fff',
    fontSize: '0.85rem',
    boxShadow: '0 4px 12px rgba(0,0,0,0.4)',
    animation: 'slideIn 0.3s ease',
    maxWidth: '400px',
  },
  watermark: {
    position: 'fixed' as const,
    bottom: 0,
    left: 0,
    right: 0,
    textAlign: 'center' as const,
    padding: '4px',
    fontSize: '0.6rem',
    color: 'rgba(255,255,255,0.15)',
    fontFamily: 'monospace',
    background: 'rgba(0,0,0,0.3)',
    zIndex: 9999,
    letterSpacing: '0.2em',
  },
};
