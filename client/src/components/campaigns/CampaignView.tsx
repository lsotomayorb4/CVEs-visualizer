import React, { useState, useMemo } from 'react';
import { useCampaigns } from '../../hooks/useData';
import EmptyState from '../shared/EmptyState';
import CampaignCard from './CampaignCard';

type FilterMode = 'all' | 'active';

const CampaignView: React.FC = () => {
  const [filter, setFilter] = useState<FilterMode>('all');
  const { data: campaigns, isLoading, error } = useCampaigns();

  const filteredCampaigns = useMemo(() => {
    if (!campaigns) return [];
    let list = [...campaigns];

    if (filter === 'active') {
      list = list.filter((c) => c.active);
    }

    // Sort active first, then by start date descending
    list.sort((a, b) => {
      if (a.active !== b.active) return a.active ? -1 : 1;
      return new Date(b.startDate).getTime() - new Date(a.startDate).getTime();
    });

    return list;
  }, [campaigns, filter]);

  if (error) {
    return (
      <div className="p-6">
        <EmptyState message="Error al cargar campanas" icon="!" />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4 p-4">
      {/* Header + Filter */}
      <div className="flex items-center justify-between flex-wrap gap-3">
        <h2 className="text-lg font-display font-bold text-zinc-100 uppercase tracking-wider">
          Campanas
        </h2>

        {/* Active/All toggle */}
        <div className="flex items-center bg-[#0d1420] border border-zinc-800 rounded overflow-hidden">
          <button
            onClick={() => setFilter('all')}
            className={`
              px-3 py-1.5 text-[11px] font-mono font-semibold uppercase tracking-wider
              transition-colors
              ${
                filter === 'all'
                  ? 'bg-cyan-500/20 text-cyan-400'
                  : 'text-zinc-500 hover:text-zinc-400'
              }
            `}
          >
            Todas
          </button>
          <button
            onClick={() => setFilter('active')}
            className={`
              px-3 py-1.5 text-[11px] font-mono font-semibold uppercase tracking-wider
              transition-colors
              ${
                filter === 'active'
                  ? 'bg-green-500/20 text-green-400'
                  : 'text-zinc-500 hover:text-zinc-400'
              }
            `}
          >
            Activas
          </button>
        </div>
      </div>

      {/* Loading state */}
      {isLoading && (
        <div className="flex items-center justify-center py-16">
          <div className="w-6 h-6 border-2 border-cyan-500 border-t-transparent rounded-full animate-spin" />
        </div>
      )}

      {/* Empty state */}
      {!isLoading && filteredCampaigns.length === 0 && (
        <EmptyState
          message={filter === 'active' ? 'No hay campanas activas' : 'No hay campanas registradas'}
          icon="?"
        />
      )}

      {/* Campaign grid */}
      {!isLoading && filteredCampaigns.length > 0 && (
        <>
          <p className="text-[10px] text-zinc-500 font-mono uppercase tracking-wider">
            {filteredCampaigns.length} campana{filteredCampaigns.length !== 1 ? 's' : ''}
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {filteredCampaigns.map((campaign) => (
              <CampaignCard key={campaign.id} campaign={campaign} />
            ))}
          </div>
        </>
      )}
    </div>
  );
};

export default CampaignView;
