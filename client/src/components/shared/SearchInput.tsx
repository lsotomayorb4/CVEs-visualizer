import React from 'react';

interface Props {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
}

const SearchInput: React.FC<Props> = ({ value, onChange, placeholder = 'Search...' }) => {
  return (
    <div className="relative">
      <svg
        className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-zinc-500"
        fill="none"
        viewBox="0 0 24 24"
        stroke="currentColor"
        strokeWidth={2}
      >
        <path
          strokeLinecap="round"
          strokeLinejoin="round"
          d="M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z"
        />
      </svg>
      <input
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="
          w-full pl-10 pr-4 py-2
          bg-[#0d1420] border border-zinc-800 rounded
          text-sm text-zinc-200 placeholder-zinc-600
          font-mono
          focus:outline-none focus:border-cyan-700 focus:ring-1 focus:ring-cyan-700/30
          transition-colors
        "
        style={{ fontFamily: "'JetBrains Mono', monospace" }}
      />
    </div>
  );
};

export default SearchInput;
