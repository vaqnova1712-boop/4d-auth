// Test server: real 4D Auth core + browser package, for Chrome's virtual authenticator.
import http from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { join, extname, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createFourD, MemoryStore, PgStore } from '../../packages/next/src/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..');
const PORT = Number(process.env.PORT || 8790);
let skew = 0;

let store;
if (process.env.STORE === 'pg') {
  const { PGlite } = await import('@electric-sql/pglite');
  const pg = new PGlite();
  const sql = (await readFile(join(root, 'sql', 'postgres.sql'), 'utf8'));
  await pg.exec(sql);
  store = new PgStore({ query: async (t, p) => { const r = await pg.query(t, p); return { rows: r.rows, rowCount: r.affectedRows ?? r.rows.length }; } });
} else store = new MemoryStore();

const approved = [];
const fourd = createFourD({
  rpId: 'localhost', rpName: '4D Auth test', origins: [`http://localhost:${PORT}`], store,
  getUser: async (request) => ({ id: request.headers.get('x-user') || 'user-1', name: 'test@example.com' }),
  now: () => Date.now() + skew,
  onApproved: (tx) => { approved.push(tx.id); },
});

const vectors = { rpId: 'localhost', origin: `http://localhost:${PORT}`, userId: 'user-1' };
const types = { '.js': 'text/javascript', '.html': 'text/html', '.json': 'application/json' };

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const m = url.pathname.match(/^\/api\/4d\/([a-z-]+)$/);
    if (m) {
      // capture a real flow for the PHP and Python tests
      if (process.env.CAPTURE && req.headers['x-user'] === undefined) {
        const chunks = []; for await (const c of req) chunks.push(c);
        const raw = Buffer.concat(chunks).toString('utf8');
        req.body = raw ? JSON.parse(raw) : {};
        if (m[1] === 'register-verify') vectors.register = req.body;
        const origEnd = res.end.bind(res);
        res.end = (data) => {
          try {
            const out = JSON.parse(data);
            if (m[1] === 'pay-approve' && out.ok && !vectors.approve) {
              vectors.approve = req.body;
              Promise.all([store.getTx(req.body.txId), store.getCredential(req.body.credential.id)]).then(([tx, cred]) => {
                vectors.tx = { ...tx, status: 'pending', approvedAt: undefined, credentialId: undefined, clientDataJSON: undefined, authenticatorData: undefined, signature: undefined, approvalHash: undefined };
                vectors.credential = { ...cred, signCount: 0 };
                vectors.expectedApprovalHash = out.approvalHash;
                return writeFile(join(root, 'tests', 'vectors', 'flow.json'), JSON.stringify(vectors, null, 2));
              });
            }
          } catch (_) {}
          return origEnd(data);
        };
      }
      return fourd.node(req, res, m[1]);
    }
    if (url.pathname === '/test/skew') { skew += Number(url.searchParams.get('ms') || 0); res.end(String(skew)); return; }
    if (url.pathname === '/test/ledger') { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(await fourd.verifyLedger())); return; }
    if (url.pathname === '/test/tamper') {
      const blocks = await store.listBlocks();
      const tx = await store.getTx(blocks[0].txId);
      if (store.txs) store.txs.get(tx.id).amount = tx.amount * 100;
      else await store.q('update fourd_transactions set amount = amount * 100 where id = $1', [tx.id]);
      res.end('ok'); return;
    }
    if (url.pathname === '/test/approved') { res.end(JSON.stringify(approved)); return; }
    let file = url.pathname === '/' ? join(here, 'page.html') : join(root, url.pathname);
    if (!file.startsWith(root)) { res.statusCode = 403; return res.end(); }
    const body = await readFile(file);
    res.setHeader('content-type', types[extname(file)] || 'application/octet-stream');
    res.end(body);
  } catch (e) {
    res.statusCode = 500; res.end(String(e && e.stack));
  }
}).listen(PORT, () => console.log('listening', PORT, process.env.STORE || 'memory'));
