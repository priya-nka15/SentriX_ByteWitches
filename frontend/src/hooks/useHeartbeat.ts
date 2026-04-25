import { useEffect } from 'react';

export function useHeartbeat(sessionId: string | null, status: string | null, onFreeze: (reasons: any[]) => void) {
  useEffect(() => {
    if (!sessionId || status !== 'granted') return;

    // Fast check for demo purposes (usually 180000ms / 3m)
    // We will use 10000ms (10s) just for easier demo verification if needed, 
    // but the prompt specifies 180000. I will stick to 180000 and add a note.
    const interval = setInterval(async () => {
      try {
        const res = await fetch(`http://localhost:8001/session/heartbeat?token=${sessionId}`);
        if (res.ok) {
          const data = await res.json();
          if (data.action === 'freeze') {
            onFreeze(data.reasons);
          }
        }
      } catch (err) {
        console.error("Heartbeat failed", err);
      }
    }, 180000);

    return () => clearInterval(interval);
  }, [sessionId, status, onFreeze]);
}
