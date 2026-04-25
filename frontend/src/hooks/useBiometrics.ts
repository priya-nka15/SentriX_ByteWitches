import { useEffect, useRef } from 'react';

export function useBiometrics(sessionId: string | null, status: string | null) {
  const lastKeyTime = useRef<number | null>(null);
  const delays = useRef<number[]>([]);
  const entropies = useRef<number[]>([]);
  const lastMousePos = useRef<{x: number, y: number} | null>(null);

  useEffect(() => {
    if (!sessionId || status !== 'granted') return;

    const handleKeyDown = () => {
      const now = Date.now();
      if (lastKeyTime.current) {
        delays.current.push(now - lastKeyTime.current);
      }
      lastKeyTime.current = now;
    };

    let mouseThrottle: any = null;
    const handleMouseMove = (e: MouseEvent) => {
      if (mouseThrottle) return;
      mouseThrottle = setTimeout(() => mouseThrottle = null, 200);

      if (lastMousePos.current) {
        const dx = e.clientX - lastMousePos.current.x;
        const dy = e.clientY - lastMousePos.current.y;
        entropies.current.push(Math.abs(dx) + Math.abs(dy));
      }
      lastMousePos.current = { x: e.clientX, y: e.clientY };
    };

    document.addEventListener('keydown', handleKeyDown);
    document.addEventListener('mousemove', handleMouseMove);

    const interval = setInterval(async () => {
      let avgDelay = 0;
      let stdDelay = 0;
      let mouseEntropy = 0;

      if (delays.current.length > 0) {
        avgDelay = delays.current.reduce((a, b) => a + b, 0) / delays.current.length;
        const variance = delays.current.reduce((a, b) => a + Math.pow(b - avgDelay, 2), 0) / delays.current.length;
        stdDelay = Math.sqrt(variance);
      }

      if (entropies.current.length > 0) {
        // Normalizing pseudo-entropy to 0.1 - 0.9 range for demo
        mouseEntropy = Math.min(0.9, Math.max(0.1, entropies.current.length * 0.05));
      }

      try {
        await fetch('http://localhost:8001/session/biometrics', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            session_id: sessionId,
            typing_avg_delay: delays.current.length > 0 ? avgDelay : null,
            typing_std_delay: delays.current.length > 0 ? stdDelay : null,
            mouse_entropy: entropies.current.length > 0 ? mouseEntropy : null,
            typing_sample_count: delays.current.length
          })
        });
      } catch (err) {
        console.error("Biometrics sync failed", err);
      }

      delays.current = [];
      entropies.current = [];
    }, 60000); // 60 seconds

    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      document.removeEventListener('mousemove', handleMouseMove);
      clearInterval(interval);
    };
  }, [sessionId, status]);
}
