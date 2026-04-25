import { Activity } from 'lucide-react';

export function ReasonsBreakdown({ reasons }: { reasons: any[] }) {
  if (!reasons || reasons.length === 0) return null;
  return (
    <div style={{ width: '100%', marginTop: '1rem', textAlign: 'left' }}>
      <h4 style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', marginBottom: '0.5rem', textTransform: 'uppercase' }}>Evaluation Factors:</h4>
      <ul style={{ listStyleType: 'none', padding: 0 }}>
        {reasons.map((r, i) => (
          <li key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: '0.5rem', marginBottom: '0.5rem', backgroundColor: 'var(--bg-primary)', padding: '0.5rem', borderRadius: '4px' }}>
            <Activity size={14} color={r.delta < 0 ? 'var(--accent-red)' : 'var(--accent-green)'} style={{ marginTop: '2px' }} />
            <div style={{ flex: 1 }}>
              <strong style={{ fontSize: '0.8rem', color: r.delta < 0 ? 'var(--accent-red)' : 'var(--accent-green)' }}>{r.factor}</strong>
              <div style={{ fontSize: '0.8rem', color: '#e2e8f0' }}>{r.description}</div>
            </div>
            <span style={{ fontSize: '0.8rem', fontWeight: 'bold', color: r.delta < 0 ? 'var(--accent-red)' : 'var(--accent-green)' }}>
              {r.delta > 0 ? '+' : ''}{r.delta}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
