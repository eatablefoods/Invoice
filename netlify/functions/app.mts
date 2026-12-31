import { readFile } from 'node:fs/promises';
import type { Config } from '@netlify/functions';
import { getUser } from '@netlify/identity';

export default async function app(request: Request) {
  const headers = new Headers({ 'Cache-Control': 'private, no-store' });
  if (!(await getUser())) {
    headers.set('Location', '/?signin=required');
    return new Response(null, { status: 302, headers });
  }

  headers.set('Content-Type', 'text/html; charset=utf-8');
  const page = request.method === 'HEAD' ? null : await readFile('Index.html', 'utf8');
  return new Response(page?.replace('</body>', '<script type="module" src="/auth.js"></script></body>') ?? null, { headers });
}

export const config: Config = {
  path: ['/app', '/app/'],
  method: ['GET', 'HEAD'],
};
