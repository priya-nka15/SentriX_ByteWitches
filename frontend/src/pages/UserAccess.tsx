import { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ShieldCheck, ShieldAlert, Loader, AlertTriangle } from 'lucide-react';
import { useHeartbeat } from '../hooks/useHeartbeat';
import { useBiometrics } from '../hooks/useBiometrics';
import { ScoreGauge } from '../components/ScoreGauge';


export default function UserAccess() {
  const { sessionId } = useParams<{ sessionId: string }>();
  const [data, setData] = useState<any>(null);
  const navigate = useNavigate();

  const handleMidSessionFreeze = useCallback((reasons: any[]) => {
    setData((prev: any) => {
       if (!prev) return prev;
       return { ...prev, status: 'frozen', reasons };
    });
  }, []);

  useHeartbeat(sessionId || null, data?.status || null, handleMidSessionFreeze);
  useBiometrics(sessionId || null, data?.status || null);

  useEffect(() => {
    const checkStatus = async () => {
      try {
        const response = await fetch(`http://localhost:8001/auth/status/${sessionId}`);
        if (response.ok) {
          const resData = await response.json();
          setData(resData);
        }
      } catch (err) {
        console.error(err);
      }
    };

    checkStatus();
    
    // Poll every 2 seconds if frozen
    const interval = setInterval(() => {
      if (data && data.status === 'frozen') {
        checkStatus();
      }
    }, 2000);

    return () => clearInterval(interval);
  }, [sessionId, data?.status]);

  useEffect(() => {
    if (data?.status === 'honeypot' && sessionId) {
      navigate(`/decoy/${sessionId}`);
    }
  }, [data?.status, sessionId, navigate]);

  if (!data) {
    return (
      <div className="flex-center" style={{ minHeight: '80vh' }}>
        <Loader className="glitch-text" size={48} color="var(--accent-cyan)" />
      </div>
    );
  }

  const { status, trust_score, reasons } = data;

  if (status === 'frozen') {
    return (
      <div className="flex-center" style={{ minHeight: '80vh', flexDirection: 'column' }}>
        <div className="card alert-pulse" style={{ width: '100%', maxWidth: '600px' }}>
          <div style={{ textAlign: 'center' }}>
            <ShieldAlert size={64} color="var(--accent-red)" style={{ margin: '0 auto 1rem' }} />
            <h2 style={{ color: 'var(--accent-red)', marginBottom: '1rem' }}>ZERO TRUST TRIGGERED</h2>
            <p style={{ marginBottom: '2rem' }}>Anomaly detected in behavioral pattern. Session temporarily frozen.</p>
          </div>
          
          <ScoreGauge score={trust_score} />


          <div style={{ padding: '1rem', backgroundColor: 'rgba(255, 51, 102, 0.1)', borderRadius: '4px', border: '1px solid var(--accent-red)', textAlign: 'center', marginTop: '1rem' }}>
            <Loader size={24} style={{ display: 'inline', marginRight: '10px' }} className="glitch-text" />
            <span style={{ verticalAlign: 'top' }}>Awaiting manual administrator verification...</span>
          </div>
        </div>
      </div>
    );
  }

  if (status === 'denied') {
    return (
      <div className="flex-center" style={{ minHeight: '80vh' }}>
        <div className="card" style={{ width: '100%', maxWidth: '600px', textAlign: 'center', borderColor: 'var(--accent-red)' }}>
          <AlertTriangle size={64} color="var(--accent-red)" style={{ margin: '0 auto 1rem' }} />
          <h2 style={{ color: 'var(--accent-red)', marginBottom: '1rem' }}>ACCESS DENIED</h2>
          <p style={{ marginBottom: '2rem' }}>Administrator rejected the login request due to high risk factors.</p>
          <ScoreGauge score={trust_score} />

          <button className="btn btn-danger" style={{ marginTop: '1rem' }} onClick={() => navigate('/')}>Return to Start</button>
        </div>
      </div>
    );
  }

  if (status === 'locked') {
    return (
      <div className="flex-center" style={{ minHeight: '80vh' }}>
        <div className="card" style={{ width: '100%', maxWidth: '600px', textAlign: 'center', borderColor: 'var(--accent-red)' }}>
          <AlertTriangle size={64} color="var(--accent-red)" style={{ margin: '0 auto 1rem' }} />
          <h2 style={{ color: 'var(--accent-red)', marginBottom: '1rem' }}>SESSION LOCKED</h2>
          <p style={{ marginBottom: '2rem' }}>High-risk behavior confirmed. This session has been locked and reported.</p>
          <ScoreGauge score={trust_score} />

          <button className="btn btn-danger" style={{ marginTop: '1rem' }} onClick={() => navigate('/')}>Return to Start</button>
        </div>
      </div>
    );
  }

  return (
    <div style={{ marginTop: '2rem' }}>
      <div className="card" style={{ marginBottom: '2rem', display: 'flex', alignItems: 'center', gap: '1rem', borderColor: 'var(--accent-green)' }}>
        <ShieldCheck size={48} color="var(--accent-green)" />
        <div style={{ flex: 1 }}>
          <h2 style={{ color: 'var(--accent-green)' }}>ACCESS GRANTED</h2>
          <p style={{ color: 'var(--text-secondary)' }}>Behavioral patterns verified. Secure connection established.</p>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <ScoreGauge score={trust_score} />

        </div>
        <div className="card">
          <h3>Confidential Data Access</h3>
          <p style={{ color: 'var(--text-secondary)', marginTop: '1rem' }}>
            Welcome to the secure zone. You have full access to classified files.
          </p>
          <div style={{ marginTop: '1rem', padding: '1rem', backgroundColor: 'var(--bg-secondary)', borderRadius: '4px' }}>
            <code>Document_Classified_Project_Alpha.pdf</code><br/><br/>
            <code>Q3_Financial_Projections_Internal.xlsx</code>
          </div>
        </div>
      </div>
    </div>
  );
}
