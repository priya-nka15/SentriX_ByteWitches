export function MitrePanel({ mitre }: { mitre: any }) {
  if (!mitre) return null;
  
  return (
    <div style={{ marginTop: '1rem', border: '1px solid var(--accent-purple)', padding: '1rem', borderRadius: '4px', backgroundColor: 'rgba(168, 85, 247, 0.05)' }}>
      <h5 style={{ color: 'var(--accent-purple)', marginBottom: '0.5rem', fontSize: '0.8rem', textTransform: 'uppercase' }}>MITRE ATT&CK Mapping</h5>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <strong style={{ display: 'block', fontSize: '0.9rem', color: '#e2e8f0' }}>{mitre.technique_name}</strong>
          <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>Tactic: {mitre.tactic}</span>
        </div>
        <a href={mitre.url} target="_blank" rel="noreferrer" style={{ backgroundColor: '#b45309', color: '#fff', padding: '0.25rem 0.5rem', borderRadius: '4px', fontSize: '0.75rem', textDecoration: 'none', fontFamily: 'monospace' }}>
          {mitre.technique_id}
        </a>
      </div>
    </div>
  );
}
