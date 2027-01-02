// Plays the program behind the window, for the tests and for the walk (scripts/program-walk.mjs): a small server on this
// computer that speaks the messages of internal/window (doc.go there) with the same answers, 409 while a question is open
// included. What it knows of cards and goals comes from the made-up engine of "Try it". No part of a build.
//
// The question page is not here. A test takes its place: it looks at `asked()` and gives the answer of the person.
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { extname, join } from 'node:path';
import type { Act, Ask, LinkName, Problem } from '../src/app/engine/types';
import * as form from '../src/app/program/form';
import { createTryEngine, type TryEngine } from '../src/app/try/engine';

/** A policy of internal/window/serve.go, read there, so that the walk runs under the one that the window sends. */
export function windowPolicy(): string {
  const go = readFileSync(new URL('../../internal/window/serve.go', import.meta.url), 'utf8');
  const constant = go.match(/^const appPolicy = ((?:"[^"]*"[\s+]*)+)$/m)?.[1] ?? '';
  const policy = [...constant.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join('');
  if (!policy.startsWith("default-src 'none'")) throw new Error('serve.go has no appPolicy that this script can read');
  return policy;
}

const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.txt': 'text/plain; charset=utf-8' };
const MESSAGES = new Set(['/view', '/act', '/preview']);
const MOST = 64 << 10;

export interface Play {
  /** The address of the server, without a slash at the end. */
  origin: string;
  /** The cards on the desk of the person. */
  made: TryEngine;
  /** What the window asks on its question page. */
  asked: () => Ask | undefined;
  /** The person answers there. The window goes back to the app page when nothing is wrong. */
  answer: (fields: Record<string, string>) => Problem[];
  /** The person says no there. */
  refuse: () => void;
  /** The pages that the program opened in the normal browser. */
  links: LinkName[];
  /** Every message that came, as it was sent. */
  heard: string[];
  /** Takes a message before the program sees it. True: the test answers it, or leaves it without an answer. */
  meddle?: (path: string, answer: ServerResponse) => boolean;
  close: () => Promise<void>;
}

export async function playProgram({ made = createTryEngine(), files }: { made?: TryEngine; files?: string } = {}): Promise<Play> {
  const { engine } = made;
  const heard: string[] = [];
  const links: LinkName[] = [];
  const policy = windowPolicy();
  let number = 1;
  let open: Ask | undefined;
  /** What waits for a newer state: one call at most, and the newest ends the one before it. */
  let waiting: (() => void) | undefined;
  let asking = 0;

  const say = (res: ServerResponse, code: number, body: string, kind = 'text/plain; charset=utf-8') => {
    if (res.writableEnded) return;
    res.writeHead(code, { 'Content-Type': kind, 'Content-Security-Policy': policy, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' }).end(body);
  };
  const notNow = (res: ServerResponse) => say(res, 409, 'this cannot be asked now\n');
  const json = (res: ServerResponse, value: unknown) => say(res, 200, JSON.stringify(value), 'application/json');

  const wake = () => {
    const go = waiting;
    waiting = undefined;
    go?.();
  };
  const off = engine.subscribe(() => {
    number += 1;
    wake();
  });
  const ask = (what: Ask) => {
    open = what;
    wake();
  };

  function view(res: ServerResponse, query: string): void {
    const after = Number(query.match(/^\?after=(\d{1,15})$/)?.[1] ?? NaN);
    if (Number.isNaN(after)) return say(res, 400, 'this message is not known\n');
    wake();
    const answer = () => (open || number <= after ? notNow(res) : json(res, { number, view: engine.view() }));
    if (number > after) answer();
    else waiting = answer;
  }

  /** The question that the person sees and pressed. */
  function onScreen({ kind, id, card }: Extract<Act, { do: 'ask' }>): Ask | undefined {
    const { goal, publish = [] } = engine.view();
    if (kind === 'new-pin' && card !== goal?.now.fresh) return undefined;
    if (kind === 'send') return publish.find((facts) => facts.id === id)?.ask;
    return goal?.open && goal.now.ask?.kind === kind ? goal.now.ask : undefined;
  }

  /** The question that comes before an act: the passphrase, when ritueel is locked. */
  async function before(act: Act): Promise<Ask | undefined> {
    if (act.do === 'start') return (await engine.preview(act.want)).ask;
    if (act.do === 'change') return (await engine.change(act.want)).ask;
    if (act.do !== 'continue') return undefined;
    const { goal } = engine.view();
    return goal && !goal.open ? goal.now.ask : undefined;
  }

  async function act(res: ServerResponse, wish: Act): Promise<void> {
    if (wish.do === 'link') links.push(wish.to);
    else if (wish.do === 'ask') {
      const what = onScreen(wish);
      if (!what) return notNow(res);
      // Without a PIN and a passphrase it is only the button that begins.
      if (what.kind === 'begin' && !what.pins.length && !what.oldKey) made.answer(what, {});
      else ask(what);
    } else {
      const first = await before(wish);
      if (first) ask(first);
      else await engine.act(wish);
    }
    say(res, 202, 'taken\n');
  }

  async function preview(res: ServerResponse, want: Parameters<typeof engine.preview>[0] | Parameters<typeof engine.change>[0]): Promise<void> {
    asking += 1;
    const mine = asking;
    const plan = await ('goal' in want ? engine.change(want) : engine.preview(want));
    if (mine !== asking || open) return notNow(res);
    json(res, plan);
  }

  async function message(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
    let body = '';
    for await (const part of req) body += String(part);
    heard.push(`${req.method} ${url.pathname}${url.search} ${body}`);
    if (play.meddle?.(url.pathname, res)) return;
    const read = url.pathname === '/view';
    const from = req.headers.origin;
    if (req.headers['content-type'] !== 'application/json' || (from !== play.origin && !(read && from === undefined))) return say(res, 403, 'refused\n');
    if (req.method !== (read ? 'GET' : 'POST')) return say(res, 405, 'refused\n');
    if (open) return notNow(res);
    if (read) return view(res, url.search);
    if (body.length > MOST) return say(res, 413, 'this message is too large\n');
    let value: unknown;
    try {
      value = JSON.parse(body);
    } catch {
      return say(res, 400, 'this message is not known\n');
    }
    const wrong = (url.pathname === '/act' ? form.act : form.wanted)(value);
    if (wrong || url.search) return say(res, 400, 'this message is not known\n');
    return url.pathname === '/act' ? act(res, value as Act) : preview(res, value as Parameters<typeof preview>[1]);
  }

  function file(res: ServerResponse, path: string): void {
    const name = path === '/' ? '/index.html' : path;
    const kind = TYPES[extname(name)];
    try {
      if (!files || !kind || name.includes('..')) throw new Error('no such file');
      say(res, 200, readFileSync(join(files, name), 'utf8'), kind);
    } catch {
      say(res, 404, 'no such file\n');
    }
  }

  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    if (!MESSAGES.has(url.pathname)) return file(res, url.pathname);
    message(req, res, url).catch(() => say(res, 500, 'ritueel could not answer\n'));
  });
  await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));

  const play: Play = {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    made,
    links,
    heard,
    asked: () => open,
    answer: (fields) => {
      if (!open) throw new Error('nothing is asked');
      const problems = made.answer(open, fields);
      if (!problems.length) open = undefined;
      return problems;
    },
    refuse: () => {
      open = undefined;
    },
    close: async () => {
      off();
      server.closeAllConnections();
      await new Promise((ended) => server.close(ended));
    },
  };
  return play;
}
