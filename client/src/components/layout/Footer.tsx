import React from 'react';

const Footer: React.FC = () => {
  const currentYear = new Date().getFullYear();

  return (
    <footer className="bg-[#0a0f1a] border-t border-zinc-800 py-3 px-6">
      <p className="text-center text-xs text-zinc-500 font-mono">
        CTI Dashboard v1.0 &mdash; BASE4 Security R&D+i &copy; {currentYear}
      </p>
    </footer>
  );
};

export default Footer;
