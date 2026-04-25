import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Lock, User, Terminal, Activity } from 'lucide-react';

export default function LoginPage() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [calculating, setCalculating] = useState(false);
  const [error, setError] = useState('');
  
  const navigate = useNavigate();

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setCalculating(true);
    setError('');

    // Small timeout to simulate "passive behavior analysis" visual effect
    setTimeout(async () => {
      try {
        const payload = {
          username: username || 'admin',
          password: password || 'password',
        };

        const response = await fetch('http://localhost:8001/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload)
        });
        
        const data = await response.json();
        
        if (data.status === 'locked') {
          setError(`SYSTEM LOCKED: ${data.message}`);
          setLoading(false);
          setCalculating(false);
          return;
        }

        navigate(`/access/${data.session_id}`);
      } catch (err) {
        setError('Connection failed. Backend might be offline.');
        setLoading(false);
        setCalculating(false);
      }
    }, 1500); // 1.5 second calculation delay for UI effect
  };

  return (
    <div className="flex-center" style={{ minHeight: '80vh' }}>
      <div className="card" style={{ width: '100%', maxWidth: '400px' }}>
        <h2 style={{ textAlign: 'center', marginBottom: '1.5rem', color: 'var(--accent-cyan)' }}>
          SECURE PORTAL
        </h2>
        
        {error && (
          <div style={{ backgroundColor: 'rgba(255,51,102,0.1)', border: '1px solid var(--accent-red)', padding: '1rem', color: 'var(--accent-red)', marginBottom: '1.5rem', borderRadius: '4px' }}>
            {error}
          </div>
        )}
        
        <form onSubmit={handleLogin}>
          <div className="input-group">
            <label className="input-label"><User size={14} style={{ display: 'inline', marginRight: '5px' }}/> Username</label>
            <input type="text" className="input-field" value={username} onChange={(e) => setUsername(e.target.value)} placeholder="username" required disabled={loading} />
          </div>
          <div className="input-group">
            <label className="input-label"><Lock size={14} style={{ display: 'inline', marginRight: '5px' }}/> Password</label>
            <input type="password" className="input-field" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" required disabled={loading} />
          </div>

          {calculating ? (
            <div style={{ padding: '1rem', border: '1px dashed var(--accent-purple)', textAlign: 'center', marginBottom: '1rem', borderRadius: '4px' }}>
              <Activity className="glitch-text" color="var(--accent-purple)" style={{ marginBottom: '10px' }} />
              <p style={{ color: 'var(--accent-purple)', fontSize: '0.9rem' }}>Analyzing Behavioral Pattern...</p>
              <p style={{ color: 'var(--text-secondary)', fontSize: '0.8rem', marginTop: '5px' }}>Calculating Trust Score based on IP, Device & ML Baseline.</p>
            </div>
          ) : (
            <button type="submit" className="btn" style={{ width: '100%', justifyContent: 'center' }} disabled={loading}>
              <Terminal size={18} /> AUTHENTICATE
            </button>
          )}
        </form>

        <div style={{ marginTop: '2rem', fontSize: '0.8rem', color: 'var(--text-secondary)', borderTop: '1px solid rgba(0, 240, 255, 0.2)', paddingTop: '1rem' }}>
          <p>🔒 Session protected by <strong>SentriX Passive Trust Engine</strong>. Your behavioral data is being evaluated in real-time.</p>
        </div>
      </div>
    </div>
  );
}
