import React from 'react';
import { severityBg } from '../../lib/colors';

interface Props {
  severity: string;
  small?: boolean;
}

const SeverityBadge: React.FC<Props> = ({ severity, small }) => {
  const badgeClass = severityBg(severity);

  return (
    <span
      className={`
        inline-flex items-center rounded font-mono font-semibold uppercase tracking-wider
        ${badgeClass}
        ${small ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-1 text-xs'}
      `}
    >
      {severity.toUpperCase()}
    </span>
  );
};

export default SeverityBadge;
