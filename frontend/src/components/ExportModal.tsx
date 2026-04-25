import { useState } from 'react';
import { Download, FileJson, FileText, X } from 'lucide-react';

export function ExportModal({ token }: { token: string }) {
  const [isOpen, setIsOpen] = useState(false);

  const handleExport = (format: string) => {
    window.location.href = `http://localhost:8001/admin/export/logs?token=${token}&format=${format}`;
    setIsOpen(false);
  };

  return (
    <>
      <button className="btn" style={{ borderColor: 'var(--accent-cyan)', color: 'var(--accent-cyan)' }} onClick={() => setIsOpen(true)}>
        <Download size={16} style={{ display: 'inline', marginRight: '5px' }}/> Export Audit Logs
      </button>

      {isOpen && (
        <div style={{ position: 'fixed', top: 0, left: 0, right: 0, bottom: 0, backgroundColor: 'rgba(0,0,0,0.8)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000 }}>
          <div className="card" style={{ width: '400px', position: 'relative' }}>
            <button onClick={() => setIsOpen(false)} style={{ position: 'absolute', top: '10px', right: '10px', background: 'none', border: 'none', color: '#fff', cursor: 'pointer' }}>
              <X size={20} />
            </button>
            <h3 style={{ marginBottom: '1rem' }}>Export SIEM Audit Logs</h3>
            <p style={{ color: 'var(--text-secondary)', marginBottom: '1.5rem', fontSize: '0.9rem' }}>
              Select a format to download the system audit logs. CSV is optimized for Splunk/SIEM ingestion.
            </p>
            <div style={{ display: 'flex', gap: '1rem', justifyContent: 'center' }}>
              <button className="btn" onClick={() => handleExport('csv')} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <FileText size={16} /> Download CSV
              </button>
              <button className="btn" onClick={() => handleExport('json')} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <FileJson size={16} /> Download JSON
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
