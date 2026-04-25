import { useState, useEffect, useCallback } from 'react';
import {
  Eye, AlertTriangle, Shield, Lock, CheckCircle, XCircle,
  Activity, Clock, Target, Zap, ChevronDown, ChevronUp,
  Skull, UserX, Globe
} from 'lucide-react';

const API = 'http://localhost:8001';

interface HoneypotSessionData {
  session_id: string;
  original_user: string;
  trust_score: number;
  start_time: string;
  status: string;
  threat_level: string;
  actions_count: number;
  cumulative_risk: number;
  decoy_type: string;
  escalation_reason: string | null;
  actions: any[];
}

interface HoneypotSummary {
  total_active: number;
  escalated: number;
  malicious: number;
  under_investigation: number;
}

interface HoneypotData {
  count: number;
  sessions: HoneypotSessionData[];
  summary: HoneypotSummary;
}

interface EvaluationResult {
  session_id: string;
  original_user: string;
  threat_classification: string;
  total_actions: number;
  malicious_actions: number;
  suspicious_actions: number;
  normal_actions: number;
  cumulative_risk: number;
  trust_adjustment: number;
  final_decision: string;
  target_categories: Record<string, number>;
  escalation_reason: string | null;
  duration_seconds: number;
  decoy_type: string;
}

export function HoneypotMonitor() {
  const [data, setData] = useState<HoneypotData | null>(null);
  const [expandedSession, setExpandedSession] = useState<string | null>(null);
  const [evaluations, setEvaluations] = useState<Record<string, EvaluationResult>>({});
  const [loading, setLoading] = useState(true);

  const fetchData = useCallback(async () => {
    try {
      const res = await fetch(`${API}/honeypot/active-sessions`);
      if (res.ok) {
        setData(await res.json());
      }
    } catch (err) {
      console.error('Failed to fetch honeypot sessions:', err);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 5000); // Poll every 5s
    return () => clearInterval(interval);
  }, [fetchData]);

  const fetchEvaluation = async (sessionId: string) => {
    try {
      const res = await fetch(`${API}/honeypot/evaluate/${sessionId}`);
      if (res.ok) {
        const evaluation = await res.json();
        setEvaluations(prev => ({ ...prev, [sessionId]: evaluation }));
      }
    } catch (err) {
      console.error('Failed to fetch evaluation:', err);
    }
  };

  const handleResolve = async (sessionId: string) => {
    try {
      await fetch(`${API}/honeypot/resolve/${sessionId}`, { method: 'POST' });
      fetchData();
    } catch (err) {
      console.error(err);
    }
  };

  const handleLock = async (sessionId: string) => {
    try {
      await fetch(`${API}/honeypot/lock/${sessionId}`, { method: 'POST' });
      fetchData();
    } catch (err) {
      console.error(err);
    }
  };

  const toggleSession = async (sessionId: string) => {
    if (expandedSession === sessionId) {
      setExpandedSession(null);
    } else {
      setExpandedSession(sessionId);
      if (!evaluations[sessionId]) {
        await fetchEvaluation(sessionId);
      }
    }
  };

  const getThreatColor = (level: string) => {
    switch (level) {
      case 'malicious': return 'var(--accent-red)';
      case 'suspicious': return '#ffcc00';
      case 'under_investigation': return 'var(--accent-purple)';
      default: return 'var(--accent-green)';
    }
  };

  const getThreatIcon = (level: string) => {
    switch (level) {
      case 'malicious': return <Skull size={14} />;
      case 'suspicious': return <AlertTriangle size={14} />;
      case 'under_investigation': return <Eye size={14} />;
      default: return <CheckCircle size={14} />;
    }
  };

  const getStatusBadge = (status: string) => {
    const colors: Record<string, { bg: string; text: string }> = {
      active: { bg: 'rgba(0,240,255,0.1)', text: 'var(--accent-cyan)' },
      escalated: { bg: 'rgba(255,51,102,0.15)', text: 'var(--accent-red)' },
      locked: { bg: 'rgba(255,51,102,0.2)', text: 'var(--accent-red)' },
      resolved: { bg: 'rgba(0,255,102,0.1)', text: '#00ff66' },
    };
    const c = colors[status] || colors.active;
    return (
      <span style={{
        padding: '2px 8px',
        borderRadius: '4px',
        fontSize: '0.65rem',
        fontWeight: 700,
        background: c.bg,
        color: c.text,
        textTransform: 'uppercase',
        letterSpacing: '0.05em',
        fontFamily: 'Orbitron',
      }}>
        {status}
      </span>
    );
  };

  const summary = data?.summary || { total_active: 0, escalated: 0, malicious: 0, under_investigation: 0 };

  return (
    <div style={{ marginTop: '2rem' }}>
      {/* Section Header */}
      <div style={{
        display: 'flex', alignItems: 'center', gap: '0.75rem',
        marginBottom: '1.5rem',
        padding: '1rem 1.5rem',
        background: 'linear-gradient(135deg, rgba(157,78,221,0.08) 0%, rgba(0,240,255,0.05) 100%)',
        border: '1px solid rgba(157,78,221,0.2)',
        borderRadius: '10px',
      }}>
        <div style={{
          width: '40px', height: '40px', borderRadius: '10px',
          background: 'linear-gradient(135deg, var(--accent-purple) 0%, var(--accent-cyan) 100%)',
          display: 'flex', alignItems: 'center', justifyContent: 'center',
        }}>
          <Target size={20} color="#fff" />
        </div>
        <div style={{ flex: 1 }}>
          <h2 style={{ fontSize: '1rem', color: 'var(--accent-purple)', margin: 0 }}>Adaptive Honeypot Monitor</h2>
          <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', margin: 0 }}>
            Real-time decoy environment tracking & behavioral analysis
          </p>
        </div>
        <div style={{
          padding: '4px 12px', borderRadius: '20px',
          background: data && data.count > 0 ? 'rgba(0,240,255,0.1)' : 'rgba(255,255,255,0.05)',
          border: `1px solid ${data && data.count > 0 ? 'rgba(0,240,255,0.3)' : 'rgba(255,255,255,0.1)'}`,
          animation: data && data.count > 0 ? 'pulse 2s infinite' : 'none',
        }}>
          <span style={{ fontSize: '0.75rem', color: 'var(--accent-cyan)', fontFamily: 'Orbitron' }}>
            {data?.count || 0} Active
          </span>
        </div>
      </div>

      {/* Summary Metrics */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '1rem', marginBottom: '1.5rem' }}>
        <SummaryCard icon={<Eye size={18} />} label="Active Traps" value={summary.total_active} color="var(--accent-cyan)" />
        <SummaryCard icon={<AlertTriangle size={18} />} label="Escalated" value={summary.escalated} color="var(--accent-red)" />
        <SummaryCard icon={<Skull size={18} />} label="Confirmed Malicious" value={summary.malicious} color="var(--accent-red)" />
        <SummaryCard icon={<Activity size={18} />} label="Under Investigation" value={summary.under_investigation} color="var(--accent-purple)" />
      </div>

      {/* Sessions List */}
      {loading ? (
        <div style={{ textAlign: 'center', padding: '2rem', color: 'var(--text-secondary)' }}>
          <Activity size={24} className="glitch-text" />
          <p style={{ marginTop: '0.5rem' }}>Loading honeypot data...</p>
        </div>
      ) : !data || data.count === 0 ? (
        <div className="card" style={{ textAlign: 'center', padding: '2rem', borderColor: 'rgba(0,240,255,0.1)' }}>
          <Shield size={40} color="var(--text-secondary)" style={{ margin: '0 auto 1rem' }} />
          <p style={{ color: 'var(--text-secondary)', fontStyle: 'italic' }}>
            No active honeypot sessions. The decoy environment is ready and waiting.
          </p>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', marginTop: '0.5rem' }}>
            Users with trust scores between 50-69 will be automatically redirected here.
          </p>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          {data.sessions.map(session => (
            <div key={session.session_id} className="card" style={{
              borderColor: getThreatColor(session.threat_level),
              borderLeftWidth: '3px',
              transition: 'all 0.3s ease',
            }}>
              {/* Session Header */}
              <div
                style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', cursor: 'pointer' }}
                onClick={() => toggleSession(session.session_id)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <div style={{
                    width: '36px', height: '36px', borderRadius: '50%',
                    background: `linear-gradient(135deg, ${getThreatColor(session.threat_level)} 0%, transparent 100%)`,
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                  }}>
                    {getThreatIcon(session.threat_level)}
                  </div>
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{session.original_user}</span>
                      {getStatusBadge(session.status)}
                    </div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
                      Session: {session.session_id.substring(0, 8)}... · Decoy: {session.decoy_type}
                    </div>
                  </div>
                </div>

                <div style={{ display: 'flex', alignItems: 'center', gap: '1.5rem' }}>
                  <div style={{ textAlign: 'center' }}>
                    <div style={{ fontSize: '1.1rem', fontWeight: 700, color: getThreatColor(session.threat_level), fontFamily: 'Orbitron' }}>
                      {session.trust_score}
                    </div>
                    <div style={{ fontSize: '0.6rem', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Trust</div>
                  </div>
                  <div style={{ textAlign: 'center' }}>
                    <div style={{ fontSize: '1.1rem', fontWeight: 700, color: session.cumulative_risk >= 100 ? 'var(--accent-red)' : 'var(--accent-purple)', fontFamily: 'Orbitron' }}>
                      {session.cumulative_risk}
                    </div>
                    <div style={{ fontSize: '0.6rem', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Risk</div>
                  </div>
                  <div style={{ textAlign: 'center' }}>
                    <div style={{ fontSize: '1.1rem', fontWeight: 700, color: 'var(--accent-cyan)', fontFamily: 'Orbitron' }}>
                      {session.actions_count}
                    </div>
                    <div style={{ fontSize: '0.6rem', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>Actions</div>
                  </div>
                  {expandedSession === session.session_id ? <ChevronUp size={18} color="var(--text-secondary)" /> : <ChevronDown size={18} color="var(--text-secondary)" />}
                </div>
              </div>

              {/* Escalation Alert */}
              {session.escalation_reason && (
                <div style={{
                  marginTop: '0.75rem', padding: '0.5rem 0.75rem',
                  background: 'rgba(255,51,102,0.08)',
                  borderRadius: '6px',
                  border: '1px solid rgba(255,51,102,0.2)',
                  display: 'flex', alignItems: 'center', gap: '0.5rem',
                }}>
                  <AlertTriangle size={14} color="var(--accent-red)" />
                  <span style={{ fontSize: '0.8rem', color: 'var(--accent-red)' }}>{session.escalation_reason}</span>
                </div>
              )}

              {/* Expanded Details */}
              {expandedSession === session.session_id && (
                <div style={{ marginTop: '1rem', animation: 'fadeIn 0.3s ease' }}>
                  {/* Evaluation Results */}
                  {evaluations[session.session_id] && (
                    <div style={{
                      padding: '1rem',
                      background: 'rgba(0,0,0,0.2)',
                      borderRadius: '8px',
                      marginBottom: '1rem',
                    }}>
                      <h4 style={{ fontSize: '0.8rem', color: 'var(--accent-purple)', marginBottom: '0.75rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <Zap size={14} /> Threat Evaluation Report
                      </h4>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '0.75rem' }}>
                        <EvalStat label="Malicious Actions" value={evaluations[session.session_id].malicious_actions} color="var(--accent-red)" />
                        <EvalStat label="Suspicious Actions" value={evaluations[session.session_id].suspicious_actions} color="#ffcc00" />
                        <EvalStat label="Normal Actions" value={evaluations[session.session_id].normal_actions} color="#00ff66" />
                        <EvalStat label="Trust Adjustment" value={evaluations[session.session_id].trust_adjustment} color={evaluations[session.session_id].trust_adjustment < 0 ? 'var(--accent-red)' : '#00ff66'} />
                        <EvalStat label="Duration" value={`${Math.round(evaluations[session.session_id].duration_seconds)}s`} color="var(--accent-cyan)" />
                        <EvalStat label="Decision" value={evaluations[session.session_id].final_decision} color={evaluations[session.session_id].final_decision === 'LOCK' ? 'var(--accent-red)' : '#00ff66'} />
                      </div>

                      {/* Target Categories */}
                      {Object.keys(evaluations[session.session_id].target_categories).length > 0 && (
                        <div style={{ marginTop: '0.75rem' }}>
                          <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Targeted Categories:</span>
                          <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.25rem', flexWrap: 'wrap' }}>
                            {Object.entries(evaluations[session.session_id].target_categories).map(([cat, count]) => (
                              <span key={cat} style={{
                                padding: '2px 8px', borderRadius: '4px', fontSize: '0.7rem',
                                background: 'rgba(157,78,221,0.1)', color: 'var(--accent-purple)',
                                border: '1px solid rgba(157,78,221,0.2)',
                              }}>
                                {cat}: {count}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Recent Actions Log */}
                  {session.actions.length > 0 && (
                    <div style={{ marginBottom: '1rem' }}>
                      <h4 style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>Recent Actions</h4>
                      <div style={{ maxHeight: '200px', overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                        {session.actions.map((action: any, i: number) => (
                          <div key={i} style={{
                            display: 'flex', alignItems: 'center', gap: '0.5rem',
                            padding: '0.4rem 0.6rem',
                            background: action.risk_score >= 60 ? 'rgba(255,51,102,0.05)' : 'rgba(0,240,255,0.02)',
                            borderRadius: '4px',
                            borderLeft: `2px solid ${action.risk_score >= 60 ? 'var(--accent-red)' : action.risk_score >= 30 ? '#ffcc00' : 'rgba(255,255,255,0.1)'}`,
                            fontSize: '0.8rem',
                          }}>
                            <span style={{ color: 'var(--text-secondary)', fontFamily: 'monospace', fontSize: '0.7rem', minWidth: '65px' }}>
                              {action.timestamp ? new Date(action.timestamp).toLocaleTimeString() : '--'}
                            </span>
                            <span style={{ color: 'var(--accent-cyan)', fontFamily: 'monospace', minWidth: '120px' }}>{action.action_type}</span>
                            <span style={{ color: 'var(--text-primary)', flex: 1 }}>{action.target}</span>
                            <span style={{
                              padding: '1px 6px', borderRadius: '3px', fontSize: '0.65rem', fontWeight: 700,
                              background: action.risk_score >= 60 ? 'rgba(255,51,102,0.15)' : action.risk_score >= 30 ? 'rgba(255,204,0,0.15)' : 'rgba(255,255,255,0.05)',
                              color: action.risk_score >= 60 ? 'var(--accent-red)' : action.risk_score >= 30 ? '#ffcc00' : 'var(--text-secondary)',
                            }}>
                              Risk: {action.risk_score}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Admin Actions */}
                  <div style={{ display: 'flex', gap: '0.75rem', justifyContent: 'flex-end' }}>
                    <button className="btn btn-success" style={{ padding: '0.5rem 1rem', fontSize: '0.75rem' }} onClick={() => handleResolve(session.session_id)}>
                      <CheckCircle size={14} /> Mark Normal
                    </button>
                    <button className="btn btn-danger" style={{ padding: '0.5rem 1rem', fontSize: '0.75rem' }} onClick={() => handleLock(session.session_id)}>
                      <Lock size={14} /> Force Lock
                    </button>
                  </div>
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      <style>{`
        @keyframes fadeIn {
          from { opacity: 0; transform: translateY(8px); }
          to { opacity: 1; transform: translateY(0); }
        }
        @keyframes pulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.6; }
        }
      `}</style>
    </div>
  );
}


// Sub-components

function SummaryCard({ icon, label, value, color }: { icon: React.ReactNode; label: string; value: number; color: string }) {
  return (
    <div style={{
      background: 'var(--bg-card)',
      border: '1px solid rgba(0,240,255,0.08)',
      borderRadius: '10px',
      padding: '1rem',
      textAlign: 'center',
    }}>
      <div style={{ color, marginBottom: '0.25rem' }}>{icon}</div>
      <div style={{ fontSize: '1.5rem', fontWeight: 700, color, fontFamily: 'Orbitron' }}>{value}</div>
      <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', textTransform: 'uppercase', letterSpacing: '0.05em' }}>{label}</div>
    </div>
  );
}

function EvalStat({ label, value, color }: { label: string; value: number | string; color: string }) {
  return (
    <div style={{ textAlign: 'center' }}>
      <div style={{ fontSize: '1rem', fontWeight: 700, color, fontFamily: 'Orbitron' }}>{value}</div>
      <div style={{ fontSize: '0.65rem', color: 'var(--text-secondary)', textTransform: 'uppercase' }}>{label}</div>
    </div>
  );
}
