import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Lock, User, Terminal, ShieldAlert } from 'lucide-react';

export default function AdminLogin() {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  
  const navigate = useNavigate();

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');

    try {
      const response = await fetch('http://localhost:8001/admin/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });
      
      const data = await response.json();
      
      if (!response.ok) {
        setError(data.detail || 'Authentication failed');
        setLoading(false);
        return;
      }

      if (data.status === 'locked') {
        setError(`SYSTEM LOCKED: ${data.message}`);
        setLoading(false);
        return;
      }

      // Store token securely
      localStorage.setItem('admin_token', data.token);
      navigate('/admin');
      
    } catch (err) {
      setError('Connection failed. Backend might be offline.');
      setLoading(false);
    }
  };

  return (
    <div className="flex-center" style={{ minHeight: '80vh' }}>
      <div className="card" style={{ width: '100%', maxWidth: '400px', borderColor: 'var(--accent-purple)' }}>
        <h2 style={{ textAlign: 'center', marginBottom: '1.5rem', color: 'var(--accent-purple)' }}>
          <ShieldAlert style={{ display: 'inline', marginRight: '10px' }}/> ADMIN ACCESS
        </h2>
        
        {error && (
          <div style={{ backgroundColor: 'rgba(255,51,102,0.1)', border: '1px solid var(--accent-red)', padding: '1rem', color: 'var(--accent-red)', marginBottom: '1.5rem', borderRadius: '4px' }}>
            {error}
          </div>
        )}
        
        <form onSubmit={handleLogin}>
          <div className="input-group">
            <label className="input-label" style={{ color: 'var(--accent-purple)' }}><User size={14} style={{ display: 'inline', marginRight: '5px' }}/> Admin Username</label>
            <input type="text" className="input-field" value={username} onChange={(e) => setUsername(e.target.value)} required />
          </div>
          <div className="input-group">
            <label className="input-label" style={{ color: 'var(--accent-purple)' }}><Lock size={14} style={{ display: 'inline', marginRight: '5px' }}/> Admin Password</label>
            <input type="password" className="input-field" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" required />
          </div>
          
          <button type="submit" className="btn" style={{ width: '100%', justifyContent: 'center', color: 'var(--accent-purple)', borderColor: 'var(--accent-purple)' }} disabled={loading}>
            {loading ? <Terminal className="glitch-text" /> : 'SECURE LOGIN'}
          </button>
        </form>
      </div>
    </div>
  );
}
