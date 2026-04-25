import { useState } from 'react';
import { ShieldAlert, Crosshair, StopCircle } from 'lucide-react';

export function RedTeamPanel({ token }: { token: string }) {
  const [attackType, setAttackType] = useState('brute_force');
  const [intensity, setIntensity] = useState(3);
  const [duration, setDuration] = useState(30);
  const [running, setRunning] = useState(false);

  const startSim = async () => {
    setRunning(true);
    await fetch('http://localhost:8001/admin/simulate/attack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, attack_type: attackType, intensity, duration_seconds: duration })
    });
  };

  const stopSim = async () => {
    await fetch(`http://localhost:8001/admin/simulate/stop?token=${token}`, { method: 'POST' });
    setRunning(false);
  };

  return (
    <div className="card" style={{ border: '1px solid var(--accent-red)', marginBottom: '2rem' }}>
      <h3 style={{ color: 'var(--accent-red)', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
        <Crosshair size={20} /> Red Team Simulation Mode
      </h3>
      <div style={{ display: 'flex', gap: '1rem', alignItems: 'center', flexWrap: 'wrap' }}>
        <select value={attackType} onChange={e => setAttackType(e.target.value)} disabled={running} style={{ padding: '0.5rem', backgroundColor: 'var(--bg-primary)', color: '#fff', border: '1px solid #374151', borderRadius: '4px' }}>
          <option value="brute_force">Brute Force (T1110)</option>
          <option value="credential_stuffing">Credential Stuffing (T1110.004)</option>
          <option value="bot_login">Bot Login / Execution (T1059)</option>
        </select>
        
        <div>
          <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Intensity: {intensity}</label>
          <input type="range" min="1" max="5" value={intensity} onChange={e => setIntensity(parseInt(e.target.value))} disabled={running} style={{ marginLeft: '0.5rem' }}/>
        </div>

        <div>
          <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Duration (s): {duration}</label>
          <input type="range" min="10" max="60" value={duration} onChange={e => setDuration(parseInt(e.target.value))} disabled={running} style={{ marginLeft: '0.5rem' }}/>
        </div>

        {!running ? (
          <button className="btn btn-danger" onClick={startSim} style={{ marginLeft: 'auto' }}>
            <ShieldAlert size={16} style={{ display: 'inline' }} /> Launch Attack
          </button>
        ) : (
          <button className="btn" onClick={stopSim} style={{ marginLeft: 'auto', backgroundColor: '#374151', color: '#fff' }}>
            <StopCircle size={16} style={{ display: 'inline' }} /> Abort
          </button>
        )}
      </div>
    </div>
  );
}
