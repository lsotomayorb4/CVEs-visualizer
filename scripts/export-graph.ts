import { buildGraph } from '../server/src/graph/builder.js';
import { toGEXF, toGraphML, toGraphHunter } from '../server/src/graph/exporter.js';
import fs from 'fs';
import path from 'path';

const format = process.argv[2] || 'json';
const outDir = path.resolve(process.cwd(), 'exports');

if (!fs.existsSync(outDir)) {
  fs.mkdirSync(outDir, { recursive: true });
}

const graph = buildGraph();

switch (format) {
  case 'json': {
    const outPath = path.join(outDir, 'graph.json');
    fs.writeFileSync(outPath, JSON.stringify(graph, null, 2));
    console.log(`Exported graph to ${outPath} (${graph.nodes.length} nodes, ${graph.links.length} links)`);
    break;
  }
  case 'gexf': {
    const outPath = path.join(outDir, 'graph.gexf');
    fs.writeFileSync(outPath, toGEXF(graph));
    console.log(`Exported GEXF to ${outPath}`);
    break;
  }
  case 'graphml': {
    const outPath = path.join(outDir, 'graph.graphml');
    fs.writeFileSync(outPath, toGraphML(graph));
    console.log(`Exported GraphML to ${outPath}`);
    break;
  }
  case 'csv': {
    // Export CVEs CSV
    const { db } = await import('../server/src/db/client.js');
    const { cves, threatActors } = await import('../server/src/db/schema.js');

    const allCves = db.select().from(cves).all();
    const cvesCsv = [
      'ID,CVSS,Severity,Product,Vendor,ExploitedInWild,PatchAvailable,DatePublished,AttackVector',
      ...allCves.map((c) =>
        `"${c.id}",${c.cvss},"${c.severity}","${c.product}","${c.vendor}",${c.exploitedInWild},${c.patchAvailable},"${c.datePublished}","${c.attackVector}"`
      ),
    ].join('\n');
    fs.writeFileSync(path.join(outDir, 'cves.csv'), cvesCsv);

    const allActors = db.select().from(threatActors).all();
    const actorsCsv = [
      'ID,Label,Origin,Active,LastSeen',
      ...allActors.map((a) =>
        `"${a.id}","${a.label}","${a.origin}",${a.active},"${a.lastSeen}"`
      ),
    ].join('\n');
    fs.writeFileSync(path.join(outDir, 'actors.csv'), actorsCsv);

    console.log(`Exported CSV files to ${outDir}`);
    break;
  }
  case 'graph-hunter': {
    const outPath = path.join(outDir, 'graph-hunter.json');
    fs.writeFileSync(outPath, JSON.stringify(toGraphHunter(graph), null, 2));
    console.log(`Exported Graph Hunter format to ${outPath}`);
    break;
  }
  default:
    console.error(`Unknown format: ${format}. Use: json, gexf, graphml, csv, graph-hunter`);
    process.exit(1);
}
