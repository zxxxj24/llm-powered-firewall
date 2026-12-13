// Fetch open-access arXiv PDFs through the local browser proxy.
// Usage: node docs/papers/fetch-papers.cjs
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');

const PROXY = { host: '127.0.0.1', port: Number(process.env.PROXY_PORT || 7897) };
const OUT = path.join(__dirname, 'pdf');
fs.mkdirSync(OUT, { recursive: true });

const papers = [
  ['2510.00311', '2025-CORTEX-alert-triage.pdf'],
  ['2503.18813', '2025-CaMeL-prompt-injection-by-design.pdf'],
  ['2406.13352', '2024-AgentDojo-prompt-injection-benchmark.pdf'],
  ['2404.13161', '2024-CyberSecEval2.pdf'],
  ['2405.04760', '2024-LLM4Security-systematic-review.pdf'],
  ['2507.04752', '2025-LLM-for-NIDS.pdf'],
];

function proxyTunnel(host, port) {
  return new Promise((resolve, reject) => {
    const s = net.connect(PROXY.port, PROXY.host, () => {
      s.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\nProxy-Connection: keep-alive\r\n\r\n`);
    });
    s.setTimeout(20000);
    let buf = '';
    const onData = (d) => {
      buf += d.toString('latin1');
      const i = buf.indexOf('\r\n\r\n');
      if (i < 0) return;
      s.removeListener('data', onData);
      const head = buf.slice(0, i);
      if (!/^HTTP\/1\.[01] 200/.test(head)) return reject(new Error(head.split('\r\n')[0]));
      resolve(s);
    };
    s.on('data', onData);
    s.on('timeout', () => s.destroy(new Error('proxy connect timeout')));
    s.on('error', reject);
  });
}

function httpGet(urlStr, redirects = 0) {
  return new Promise(async (resolve, reject) => {
    let u;
    try { u = new URL(urlStr); } catch (e) { return reject(e); }
    const port = Number(u.port || 443);
    let socket;
    try { socket = await proxyTunnel(u.hostname, port); } catch (e) { return reject(e); }

    const secure = tls.connect({ socket, servername: u.hostname }, () => {
      secure.write(
        `GET ${u.pathname}${u.search} HTTP/1.1\r\n` +
        `Host: ${u.hostname}\r\n` +
        `User-Agent: Mozilla/5.0 (paper-fetch; node)\r\n` +
        `Accept: application/pdf,*/*\r\n` +
        `Connection: close\r\n\r\n`
      );
    });
    secure.setTimeout(120000);
    secure.on('timeout', () => secure.destroy(new Error('tls timeout')));
    secure.on('error', reject);

    const chunks = [];
    secure.on('data', (d) => chunks.push(d));
    secure.on('end', () => {
      const buf = Buffer.concat(chunks);
      const sep = buf.indexOf('\r\n\r\n');
      if (sep < 0) return reject(new Error('no http headers'));
      const head = buf.slice(0, sep).toString('latin1');
      const body = buf.slice(sep + 4);
      const status = Number((head.match(/^HTTP\/1\.[01] (\d+)/) || [])[1]);
      if ([301, 302, 303, 307, 308].includes(status)) {
        const loc = (head.match(/^location:\s*(.+)$/im) || [])[1];
        if (!loc || redirects > 5) return reject(new Error('bad redirect'));
        return resolve(httpGet(new URL(loc.trim(), urlStr).toString(), redirects + 1));
      }
      if (status !== 200) return reject(new Error('http ' + status));
      resolve({ head, body });
    });
  });
}

(async () => {
  let ok = 0;
  for (const [id, file] of papers) {
    const target = path.join(OUT, file);
    try {
      const { head, body } = await httpGet(`https://arxiv.org/pdf/${id}`);
      const isPdf = body.slice(0, 5).toString('ascii') === '%PDF-';
      if (!isPdf) throw new Error('not a pdf: ' + (head.match(/content-type:.*/i) || [''])[0]);
      fs.writeFileSync(target, body);
      ok++;
      console.log(`[OK]   ${file} (${Math.round(body.length / 1024)} KB)`);
    } catch (e) {
      console.log(`[FAIL] ${id} ${file}: ${e.message}`);
      try { fs.unlinkSync(target); } catch (_) {}
    }
  }
  console.log(`done ${ok}/${papers.length} -> ${OUT}`);
})();
