import React, { useState } from 'react';
import SearchInput from '../shared/SearchInput';
import { severityColor } from '../../lib/colors';
import { formatRelative } from '../../lib/format';

interface Props {
  threatLevel?: string;
  lastUpdate?: string;
  onSearch?: (q: string) => void;
}

const Header: React.FC<Props> = ({ threatLevel, lastUpdate, onSearch }) => {
  const [searchQuery, setSearchQuery] = useState('');

  const handleSearchChange = (value: string) => {
    setSearchQuery(value);
    onSearch?.(value);
  };

  const threatColor = threatLevel ? severityColor(threatLevel) : '#6b7280';

  return (
    <header className="bg-[#0a0f1a] border-b border-zinc-800 h-14 flex items-center px-6 shrink-0">
      {/* Left: Logo and title */}
      <div className="flex items-center gap-4">
        <div className="flex items-center gap-2">
          <h1
            className="text-lg font-bold tracking-widest text-zinc-100"
            style={{ fontFamily: "'Orbitron', sans-serif" }}
          >
            CTI
            <span className="text-cyan-400">.</span>
            DASHBOARD
          </h1>
        </div>
        <div className="hidden md:block h-5 w-px bg-zinc-800" />
        <span className="hidden md:block text-xs text-zinc-500 font-mono">
          BASE4 Security &mdash; Threat Intelligence
        </span>
      </div>

      {/* Right: indicators and search */}
      <div className="ml-auto flex items-center gap-5">
        {/* Threat level indicator */}
        {threatLevel && (
          <div className="hidden sm:flex items-center gap-2">
            <span
              className="h-2.5 w-2.5 rounded-full animate-pulse"
              style={{ backgroundColor: threatColor }}
            />
            <span className="text-xs font-mono text-zinc-400">
              Threat:{' '}
              <span style={{ color: threatColor }} className="font-semibold uppercase">
                {threatLevel}
              </span>
            </span>
          </div>
        )}

        {/* Last update */}
        {lastUpdate && (
          <div className="hidden sm:flex items-center gap-1.5">
            <svg
              className="h-3.5 w-3.5 text-zinc-600"
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
              strokeWidth={2}
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                d="M12 6v6l4 2m6-2a10 10 0 11-20 0 10 10 0 0120 0z"
              />
            </svg>
            <span className="text-xs font-mono text-zinc-500">
              {formatRelative(lastUpdate)}
            </span>
          </div>
        )}

        {/* Search */}
        <div className="w-48 lg:w-64">
          <SearchInput
            value={searchQuery}
            onChange={handleSearchChange}
            placeholder="Search threats..."
          />
        </div>
      </div>
    </header>
  );
};

export default Header;
