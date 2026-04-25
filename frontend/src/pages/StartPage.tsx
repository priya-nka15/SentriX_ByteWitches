import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Activity, ShieldCheck } from 'lucide-react';

export default function StartPage() {
  const [loading, setLoading] = useState(true);
  const [progress, setProgress] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    const interval = setInterval(() => {
      setProgress(p => {
        if (p >= 100) {
          clearInterval(interval);
          setLoading(false);
          return 100;
        }
        return p + 10;
      });
    }, 100);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="flex-center" style={{ minHeight: '80vh', flexDirection: 'column' }}>
      <div style={{ textAlign: 'center', marginBottom: '2rem' }}>
        <Shield size={80} color="var(--accent-cyan)" style={{ marginBottom: '1rem' }} className={loading ? 'glitch-text' : ''} />
        <h1 className="glitch-text" style={{ fontSize: '3rem', color: 'var(--accent-cyan)' }}>SentriX</h1>
        <h2 style={{ color: 'var(--text-secondary)' }}>Intelligent Trust Evaluation System</h2>
        <h3 style={{ color: 'var(--accent-purple)' }}>Zero Trust Architecture</h3>
      </div>

      <div className="card" style={{ width: '100%', maxWidth: '500px', textAlign: 'center' }}>
        {loading ? (
          <div>
            <Activity size={32} color="var(--accent-cyan)" className="glitch-text" style={{ marginBottom: '1rem' }} />
            <h3 style={{ marginBottom: '1rem' }}>Initializing Trust Engine...</h3>
            <div style={{ width: '100%', backgroundColor: 'var(--bg-secondary)', height: '10px', borderRadius: '5px', overflow: 'hidden' }}>
              <div style={{ width: `${progress}%`, backgroundColor: 'var(--accent-cyan)', height: '100%', transition: 'width 0.1s' }}></div>
            </div>
            <p style={{ marginTop: '0.5rem', color: 'var(--text-secondary)' }}>Loading Models & Rulesets... {progress}%</p>
          </div>
        ) : (
          <div>
            <h3 style={{ color: 'var(--accent-green)', marginBottom: '2rem' }}>System Online & Defenses Active</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
              <button className="btn btn-success" onClick={() => navigate('/login')} style={{ justifyContent: 'center' }}>
                <ShieldCheck size={18} /> User Login Portal
              </button>
              <button className="btn" onClick={() => navigate('/admin/login')} style={{ justifyContent: 'center' }}>
                <Activity size={18} /> Admin Access
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
