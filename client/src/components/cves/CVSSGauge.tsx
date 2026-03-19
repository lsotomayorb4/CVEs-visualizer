import React, { useMemo } from 'react';
import { severityColor } from '../../lib/colors';
import { formatCVSS } from '../../lib/format';

interface Props {
  score: number;
  size?: number;
}

const CVSSGauge: React.FC<Props> = ({ score, size = 60 }) => {
  const severity = useMemo(() => {
    if (score >= 9.0) return 'CRITICAL';
    if (score >= 7.0) return 'HIGH';
    if (score >= 4.0) return 'MEDIUM';
    return 'LOW';
  }, [score]);

  const color = severityColor(severity);
  const radius = (size - 8) / 2;
  const circumference = 2 * Math.PI * radius;
  const fillPercent = Math.min(score / 10, 1);
  const strokeDashoffset = circumference * (1 - fillPercent);
  const center = size / 2;
  const strokeWidth = 4;
  const fontSize = size * 0.3;

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${size} ${size}`}
      className="flex-shrink-0"
    >
      {/* Background arc */}
      <circle
        cx={center}
        cy={center}
        r={radius}
        fill="none"
        stroke="#27272a"
        strokeWidth={strokeWidth}
      />
      {/* Colored arc */}
      <circle
        cx={center}
        cy={center}
        r={radius}
        fill="none"
        stroke={color}
        strokeWidth={strokeWidth}
        strokeDasharray={circumference}
        strokeDashoffset={strokeDashoffset}
        strokeLinecap="round"
        transform={`rotate(-90 ${center} ${center})`}
        style={{ transition: 'stroke-dashoffset 0.6s ease' }}
      />
      {/* Glow effect */}
      <circle
        cx={center}
        cy={center}
        r={radius}
        fill="none"
        stroke={color}
        strokeWidth={strokeWidth}
        strokeDasharray={circumference}
        strokeDashoffset={strokeDashoffset}
        strokeLinecap="round"
        transform={`rotate(-90 ${center} ${center})`}
        opacity={0.3}
        filter="blur(3px)"
      />
      {/* Score number in center */}
      <text
        x={center}
        y={center}
        textAnchor="middle"
        dominantBaseline="central"
        fill={color}
        fontSize={fontSize}
        fontFamily="'Orbitron', sans-serif"
        fontWeight="bold"
      >
        {formatCVSS(score)}
      </text>
    </svg>
  );
};

export default CVSSGauge;
