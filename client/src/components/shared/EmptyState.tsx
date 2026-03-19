import React from 'react';

interface Props {
  message: string;
  icon?: string;
}

const EmptyState: React.FC<Props> = ({ message, icon }) => {
  return (
    <div className="flex flex-col items-center justify-center py-16 text-zinc-500">
      {icon && <span className="text-4xl mb-4">{icon}</span>}
      <p className="text-sm font-mono">{message}</p>
    </div>
  );
};

export default EmptyState;
