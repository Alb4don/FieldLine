import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, normalize, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('../public/', import.meta.url)));
const CONFIG = fileURLToPath(new URL('../deploy/security-headers.nginx.conf', import.meta.url));

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml'
};

export async function readDeploymentHeaders() {
  const source = await readFile(CONFIG, 'utf8');
  return [...source.matchAll(/^add_header (\S+) "([^\n]*)" always;\r?$/gm)].map(([, name, value]) => [name, value]);
}

export async function startServer(port = 0) {
  const headers = (await readDeploymentHeaders()).filter(([name]) => name !== 'Strict-Transport-Security');
  const requests = [];
  const server = createServer(async (request, response) => {
    requests.push(request.url);
    for (const [name, value] of headers) {
      response.setHeader(name, value);
    }
    try {
      const { pathname } = new URL(request.url, 'http://localhost');
      const file = resolve(ROOT, `.${normalize(decodeURIComponent(pathname === '/' ? '/index.html' : pathname))}`);
      if (!file.startsWith(ROOT + sep)) {
        throw new Error('outside root');
      }
      const body = await readFile(file);
      response.setHeader('Content-Type', TYPES[extname(file)] ?? 'application/octet-stream');
      response.end(body);
    } catch {
      response.statusCode = 404;
      response.setHeader('Content-Type', 'text/plain; charset=utf-8');
      response.end('Not found');
    }
  });
  await new Promise((done) => server.listen(port, '127.0.0.1', done));
  return {
    origin: `http://127.0.0.1:${server.address().port}`,
    requests,
    close: () => new Promise((done) => {
      server.close(done);
      server.closeAllConnections();
    })
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { origin } = await startServer(8080);
  process.stdout.write(`${origin}\n`);
}
