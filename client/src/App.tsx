import { useState, useCallback } from 'react';
import { useStats, useGeoEvents, useGraph } from './hooks/useData';
import { useAutoRefresh } from './hooks/useAutoRefresh';
import Header from './components/layout/Header';
import StatCards from './components/layout/StatCards';
import Footer from './components/layout/Footer';
import Sidebar from './components/layout/Sidebar';
import GeoMap from './components/map/GeoMap';
import { ForceGraph } from './components/graph';
import { GraphControls, GraphLegend } from './components/graph';
import CVEExplorer from './components/cves/CVEExplorer';
import Timeline from './components/timeline/Timeline';
import CampaignView from './components/campaigns/CampaignView';
import UpdatePanel from './components/update/UpdatePanel';
import UpdateHistory from './components/update/UpdateHistory';
import ImportPanel from './components/update/ImportPanel';
import AnalysisView from './components/analysis/AnalysisView';
import type { GeoEvent, GraphNode } from 'shared';

type Tab = 'overview' | 'graph' | 'cves' | 'timeline' | 'campaigns' | 'analysis' | 'update';

const TABS: { id: Tab; label: string; icon: string }[] = [
  { id: 'overview', label: 'Mapa Global', icon: '🌐' },
  { id: 'graph', label: 'Grafo', icon: '🔗' },
  { id: 'cves', label: 'CVEs', icon: '⚠' },
  { id: 'timeline', label: 'Timeline', icon: '📅' },
  { id: 'campaigns', label: 'Campañas', icon: '⬡' },
  { id: 'analysis', label: 'BlastRadius', icon: '💥' },
  { id: 'update', label: 'Update', icon: '🔄' },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('overview');
  const [selectedGeoEvent, setSelectedGeoEvent] = useState<GeoEvent | null>(null);
  const [selectedGraphNode, setSelectedGraphNode] = useState<GraphNode | null>(null);
  const [graphFilterTypes, setGraphFilterTypes] = useState<string[]>([
    'actor', 'cve', 'attack', 'target', 'campaign',
  ]);
  const [searchQuery, setSearchQuery] = useState('');

  const { data: stats } = useStats();
  const { data: geoEvents } = useGeoEvents();
  const { data: graphData } = useGraph();
  useAutoRefresh();

  const handleGeoEventClick = useCallback((event: GeoEvent) => {
    setSelectedGeoEvent(event);
    setSelectedGraphNode(null);
  }, []);

  const handleGraphNodeClick = useCallback((node: GraphNode) => {
    setSelectedGraphNode(node);
    setSelectedGeoEvent(null);
  }, []);

  const handleSidebarClose = useCallback(() => {
    setSelectedGeoEvent(null);
    setSelectedGraphNode(null);
  }, []);

  const handleSearch = useCallback((q: string) => {
    setSearchQuery(q);
    if (q) setActiveTab('cves');
  }, []);

  const showSidebar = selectedGeoEvent || selectedGraphNode;

  return (
    <div className="min-h-screen flex flex-col bg-[#060a12] relative scanline">
      {/* Header */}
      <Header
        threatLevel={stats?.threatLevel}
        lastUpdate={stats?.lastUpdate ?? undefined}
        onSearch={handleSearch}
      />

      {/* Stats */}
      <div className="px-4 py-3">
        <StatCards stats={stats} />
      </div>

      {/* Tabs */}
      <div className="px-4 border-b border-zinc-800">
        <nav className="flex gap-1 overflow-x-auto">
          {TABS.map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-4 py-2.5 text-sm font-medium whitespace-nowrap transition-colors ${
                activeTab === tab.id
                  ? 'tab-active text-cyan-400'
                  : 'text-zinc-500 hover:text-zinc-300 border-b-2 border-transparent'
              }`}
            >
              <span className="mr-1.5">{tab.icon}</span>
              {tab.label}
            </button>
          ))}
        </nav>
      </div>

      {/* Main Content */}
      <div className="flex-1 flex overflow-hidden">
        <main className={`flex-1 overflow-auto p-4 ${showSidebar ? 'mr-80' : ''}`}>
          {activeTab === 'overview' && (
            <div>
              <h2 className="text-lg font-display font-bold text-zinc-200 mb-3">
                Mapa de Amenazas Globales
              </h2>
              <div className="border border-zinc-800 rounded-lg overflow-hidden bg-[#0a0f1a]">
                <GeoMap
                  events={geoEvents || []}
                  onEventClick={handleGeoEventClick}
                />
              </div>
            </div>
          )}

          {activeTab === 'graph' && (
            <div className="relative" style={{ height: 'calc(100vh - 280px)', minHeight: 500 }}>
              <h2 className="text-lg font-display font-bold text-zinc-200 mb-3">
                Grafo de Amenazas
              </h2>
              <div className="relative border border-zinc-800 rounded-lg overflow-hidden bg-[#0a0f1a]" style={{ height: 'calc(100% - 40px)' }}>
                {graphData && graphData.nodes && graphData.nodes.length > 0 ? (
                  <>
                    <ForceGraph
                      data={graphData}
                      onNodeClick={handleGraphNodeClick}
                      filterTypes={graphFilterTypes}
                    />
                    <GraphControls
                      filterTypes={graphFilterTypes}
                      onFilterChange={setGraphFilterTypes}
                    />
                    <GraphLegend />
                  </>
                ) : (
                  <div className="flex items-center justify-center h-full text-zinc-500">
                    {graphData ? 'No hay datos en el grafo' : 'Cargando grafo...'}
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === 'cves' && <CVEExplorer />}
          {activeTab === 'timeline' && <Timeline />}
          {activeTab === 'campaigns' && <CampaignView />}
          {activeTab === 'analysis' && <AnalysisView />}
          {activeTab === 'update' && (
            <div className="space-y-6">
              <UpdatePanel />
              <ImportPanel />
              <UpdateHistory />
            </div>
          )}
        </main>

        {/* Sidebar */}
        {showSidebar && (
          <Sidebar
            selectedGeoEvent={selectedGeoEvent}
            selectedGraphNode={selectedGraphNode}
            onClose={handleSidebarClose}
          />
        )}
      </div>

      {/* Footer */}
      <Footer />
    </div>
  );
}
