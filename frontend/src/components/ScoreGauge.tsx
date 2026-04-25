export function ScoreGauge({ score }: { score: number }) {
  const radius = 60;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  const getColor = () => {
    if (score >= 70) return 'var(--accent-green)';
    if (score >= 40) return 'var(--accent-purple)';
    return 'var(--accent-red)';
  };

  return (
    <div style={{ textAlign: 'center', margin: '1rem 0' }}>
      <svg width="140" height="140" viewBox="0 0 140 140" style={{ transform: 'rotate(-90deg)' }}>
        <circle
          cx="70" cy="70" r={radius}
          fill="none" stroke="var(--bg-primary)" strokeWidth="10"
        />
        <circle
          cx="70" cy="70" r={radius}
          fill="none" stroke={getColor()} strokeWidth="10"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          style={{ transition: 'stroke-dashoffset 1s ease-in-out' }}
        />
      </svg>
      <div style={{ marginTop: '-85px', fontSize: '2rem', fontWeight: 'bold', color: getColor(), fontFamily: 'Orbitron' }}>
        {score}
      </div>
      <div style={{ marginTop: '35px', fontSize: '0.8rem', color: 'var(--text-secondary)' }}>Trust Score</div>
    </div>
  );
}
