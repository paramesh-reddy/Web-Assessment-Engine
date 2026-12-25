import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {DEFAULT_DB_PATH, parseScanConfig} from './server/config.ts';
import {runAssessmentScan} from './server/engine.ts';
import {startLocalComparisonLabs} from './server/labs.ts';
import {renderCsvReport, renderHtmlReport} from './server/reports.ts';
import {ScanStorage} from './server/storage.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SCAN_ID_RE = /^[a-zA-Z0-9-]{6,64}$/;

async function startServer() {
  const app = express();
  const storage = new ScanStorage(DEFAULT_DB_PATH);

  app.disable('x-powered-by');
  app.use(express.json({limit: '128kb'}));

  app.get('/api/health', (_req, res) => {
    res.json({status: 'ok', service: 'secops-assessment-engine'});
  });

  app.get('/api/scans', (_req, res) => {
    res.json({scans: storage.listAll()});
  });

  app.get('/api/scans/:scanId', (req, res) => {
    const {scanId} = req.params;
    if (!SCAN_ID_RE.test(scanId)) {
      res.status(400).json({error: 'Invalid scan_id format.'});
      return;
    }
    const record = storage.get(scanId);
    if (!record) {
      res.status(404).json({error: 'Scan not found.'});
      return;
    }
    res.json(record);
  });

  app.post('/api/scans', async (req, res) => {
    if (!req.body || typeof req.body !== 'object' || Array.isArray(req.body)) {
      res.status(400).json({error: 'Request body must be a JSON object.'});
      return;
    }

    let config;
    try {
      config = parseScanConfig(req.body as Record<string, unknown>);
    } catch (err) {
      res.status(400).json({error: err instanceof Error ? err.message : 'Invalid scan configuration.'});
      return;
    }

    try {
      const record = await runAssessmentScan(config);
      storage.save(record);
      res.status(201).json(record);
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Assessment execution failed.'});
    }
  });

  app.get('/api/scans/:scanId/report/html', (req, res) => {
    const {scanId} = req.params;
    if (!SCAN_ID_RE.test(scanId)) {
      res.status(400).json({error: 'Invalid scan_id format.'});
      return;
    }
    const record = storage.get(scanId);
    if (!record) {
      res.status(404).json({error: 'Scan not found.'});
      return;
    }
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="secops-report-${scanId}.html"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'");
    res.send(renderHtmlReport(record));
  });

  app.get('/api/scans/:scanId/report/csv', (req, res) => {
    const {scanId} = req.params;
    if (!SCAN_ID_RE.test(scanId)) {
      res.status(400).json({error: 'Invalid scan_id format.'});
      return;
    }
    const record = storage.get(scanId);
    if (!record) {
      res.status(404).json({error: 'Scan not found.'});
      return;
    }
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="secops-report-${scanId}.csv"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(renderCsvReport(record));
  });

  // Boot loopback-only synthetic comparison labs on 8081 & 8082 when free.
  startLocalComparisonLabs();

  const isProd = process.env.NODE_ENV === 'production' || __dirname.endsWith('dist-server');
  if (!isProd) {
    const {createServer: createViteServer} = await import('vite');
    const vite = await createViteServer({
      server: {middlewareMode: true},
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT || 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`SecOps Web Assessment Engine running on http://0.0.0.0:${port}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
