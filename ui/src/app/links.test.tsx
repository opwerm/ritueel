import { createElement } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { deadEnd } from './lib/testkit';
import { drawn, wordsOf } from './testkit';
import { JUMPS } from './try/engine';
import { person } from './try/testkit';

// Every link of the app leads to a page. In each prepared state of "Try it" the test starts on "Keys" and on "Cards", and
// follows every link of every page that it finds. A page is drawn without a window, so three things are given by hand: the
// address, the plan of a goal that was not started yet, and the plan of a change.

const given = vi.hoisted(() => {
  const plans = new Map<string, unknown>();
  const missing: { key: string; kind: 'preview' | 'change'; want: unknown }[] = [];
  return {
    address: '',
    plans,
    missing,
    /** The plan, when the test has asked the engine for it. If not, the page is drawn once more with it. */
    plan: (kind: 'preview' | 'change', want: unknown): unknown => {
      const key = `${kind} ${JSON.stringify(want)}`;
      if (!plans.has(key)) missing.push({ key, kind, want });
      return plans.get(key);
    },
  };
});

vi.mock('./lib/route', async (real) => ({ ...(await real<typeof import('./lib/route')>()), useHash: () => given.address }));
vi.mock('./screens/Make', async (real) => ({ ...(await real<typeof import('./screens/Make')>()), usePreview: (want: unknown) => given.plan('preview', want) }));
vi.mock('./areas/changes/Goal', async (real) => {
  const goal = await real<typeof import('./areas/changes/Goal')>();
  type Shown = Parameters<typeof goal.GoalPlan>[0]['preview'];
  return {
    ...goal,
    GoalPage: (props: Parameters<typeof goal.GoalPage>[0]) => createElement(goal.GoalPlan, { ...props, preview: given.plan('change', props.want) as Shown }),
    ResultPage: ({ want, ...props }: Parameters<typeof goal.ResultPage>[0]) => createElement(goal.KeyResult, { ...props, preview: given.plan('change', want) as Shown }),
  };
});

type Person = ReturnType<typeof person>;

async function pageAt(me: Person, address: string): Promise<string> {
  given.address = address;
  for (let i = 0; i < 3; i++) {
    given.missing.length = 0;
    const html = drawn(me.engine.view());
    if (!given.missing.length) return html.slice(html.indexOf('<main'));
    for (const { key, kind, want } of [...given.missing]) given.plans.set(key, await (me.engine[kind] as (want: unknown) => Promise<unknown>)(want));
  }
  throw new Error(`${address}: the page asks for another plan each time`);
}

const linksOf = (html: string) => [...html.matchAll(/href="(#\/[^"]*)"/g)].map((m) => m[1] ?? '');
const NOBODY = /This page is not here yet\.|is not here any more\./;
const LATER = 'This page is not part of the app yet.';

/** Follows every link. Gives each address with its page. */
async function walk(me: Person): Promise<Map<string, string>> {
  given.plans.clear();
  const pages = new Map<string, string>();
  const next = ['#/keys', '#/cards'];
  for (let address = next.pop(); address !== undefined; address = next.pop()) {
    if (pages.has(address)) continue;
    const html = await pageAt(me, address);
    pages.set(address, html);
    next.push(...linksOf(html));
  }
  return pages;
}

/** An address that no page answers, and why. */
function dead(pages: Map<string, string>): string[] {
  return [...pages].flatMap(([address, html]) => {
    if (!html.includes('<h1')) return [`${address}: an empty page`];
    const nobody = NOBODY.exec(wordsOf(html));
    if (nobody) return [`${address}: "${nobody[0]}"`];
    // An address behind a key or a card that the page does not know shows the sheet itself.
    const [name = '', ...rest] = address.slice(2).split('/');
    const own = { key: 2, card: 1 }[name];
    const sheet = own && rest.length > own ? pages.get(`#/${[name, ...rest.slice(0, own)].join('/')}`) : undefined;
    return sheet === html ? [`${address}: only the sheet`] : [];
  });
}

/** A prepared state, and for some of them what the person did there. */
const STATES: [name: string, set: (me: Person) => void][] = [
  ...JUMPS.map(({ id }): [string, (me: Person) => void] => [id, (me) => me.controls.jump(id)]),
  [
    'made, and more keys were opened',
    (me) => {
      me.controls.jump('made');
      void me.engine.act({ do: 'open-folder' });
      void me.engine.act({ do: 'choose-use', place: '/home/person', names: ['backup'] });
      void me.engine.act({ do: 'open-keys' });
    },
  ],
];

describe('every link leads to a page', () => {
  const met = new Set<string>();
  const later = new Set<string>();
  const outside = new Set<string>();

  it.each(STATES)('%s', async (_, set) => {
    const me = person();
    set(me);
    const pages = await walk(me);
    expect(dead(pages)).toEqual([]);
    for (const [address, html] of pages) {
      const [name = '', , way = ''] = address.slice(2).split('/');
      met.add(name);
      if (wordsOf(html).includes(LATER)) later.add(name === 'add' ? `add ${way}` : name);
      for (const [, href = ''] of html.matchAll(/href="(?!#)([^"]*)"/g)) outside.add(href);
    }
  });

  it('a link out of the app leads to a page of the site that is there, to GitHub or to the shop with the covers', () => {
    const site = 'https://ritueel.id/';
    expect(outside).toContain(`${site}guides/openpgp-sign-releases/`);
    expect([...outside].filter((href) => !href.startsWith(site) && !href.startsWith('https://github.com/') && !href.startsWith('https://www.yubico.com/product/'))).toEqual([]);
    expect([...outside].flatMap((href) => (href.startsWith(site) ? (deadEnd(href.slice(site.length)) ?? []) : []))).toEqual([]);
  });

  it('meets every kind of page, and says of those that come later that they come later', () => {
    expect([...met].sort()).toEqual(['add', 'card', 'cards', 'end-plan', 'files', 'goal', 'key', 'keys', 'make', 'on-card', 'open', 'practise', 'publish', 'sign', 'signing-key', 'use', 'wrong-card']);
    expect([...later].sort()).toEqual(['add software', 'signing-key']);
  });

  it('would find an address that no page answers', async () => {
    const me = person();
    me.controls.jump('made');
    const html = new Map<string, string>();
    for (const address of ['#/key/me/main', '#/key/me/main/renew', '#/key/me/main/wrong', '#/key/me/nothing', '#/card/nothing', '#/renew/me/main']) html.set(address, await pageAt(me, address));
    expect(dead(html).map((line) => line.split(':')[0])).toEqual(['#/key/me/main/wrong', '#/key/me/nothing', '#/card/nothing', '#/renew/me/main']);
  });
});
