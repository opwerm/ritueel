import { describe, expect, it, vi } from 'vitest';
import type { ChangesWant } from '../../engine/changes';
import type { PublishAct, PublishServer } from '../../engine/publish';
import type { View } from '../../engine/types';
import { drawn, safePages, wordsOf, type Walked } from '../../testkit';
import type { Person } from '../../try/testkit';
import { at, begin, cardId, doChange } from '../changes/testkit';
import { PublishPage } from './Publish';
import { countOf, whatIsSent } from './words';

// The Publish page in each state that the made-up servers and GitHub can have. Its rows are closed: a closed row is in the
// markup too, so the tests read all of it.

const MAIN = 'me/main';
const Main = <PublishPage rest={['me', 'main']} />;
const act = (me: Person, one: PublishAct) => void me.engine.act(one);
const send = (me: Person) => {
  const ask = me.engine.view().publish?.find((p) => p.ask)?.ask;
  if (ask) me.answer(ask, { yes: 'on' });
};

/** What a person can do on the page, one after the other, with a View after each. */
function everything(me: Person): View[] {
  me.seen.length = 0;
  for (const address of ['', 'down.example.org', 'www.example.org', 'keys.openpgp.org', 'keys.example.org', 'pgp.example.org']) act(me, { do: 'publish-add', id: MAIN, address });
  act(me, { do: 'publish-tick', id: MAIN, server: 'keys.example.org', on: false });
  for (const kind of ['file', 'key', 'fingerprint', 'login-key'] as const) act(me, { do: 'publish-take', id: MAIN, kind });
  act(me, { do: 'publish-github', id: MAIN, name: 'example-person' });
  act(me, { do: 'publish-older', id: MAIN });
  for (const { key, own } of me.engine.view().publish?.find((p) => p.id === MAIN)?.older?.found?.keys ?? []) {
    if (!own) act(me, { do: 'publish-made', id: MAIN, key, made: true });
    act(me, { do: 'publish-say', id: MAIN, key, why: 'lost' });
    if (!own) act(me, { do: 'publish-made', id: MAIN, key, made: false });
  }
  send(me);
  act(me, { do: 'publish-look', id: MAIN, at: 'github' });
  act(me, { do: 'publish-look', id: MAIN, at: 'github-login' });
  act(me, { do: 'publish-look', id: MAIN, at: 'keys.openpgp.org' });
  act(me, { do: 'publish-look', id: MAIN });
  act(me, { do: 'publish-github-use', id: MAIN, used: false });
  act(me, { do: 'publish-off', id: MAIN, server: 'pgp.example.org' });
  return [...me.seen];
}

const PLANS: [jump: string, want: (me: Person) => ChangesWant][] = [
  ['made', () => ({ goal: 'add-card', key: MAIN })],
  ['made', () => ({ goal: 'replace', key: MAIN, place: 'cards' })],
  ['made', (me) => ({ goal: 'lost-card', card: cardId(me, 'root-a') })],
  ['made', (me) => ({ goal: 'lost-card', card: cardId(me, 'root-b') })],
  ['owners', (me) => ({ goal: 'lost-card', card: cardId(me, 'root-a') })],
];

/** The step "Publish" of each change, with everything that a person can do there. */
async function steps(): Promise<View[]> {
  vi.useFakeTimers();
  const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
  const views: View[] = [];
  for (const [jump, want] of PLANS) {
    const me = at(jump);
    await begin(me, want(me));
    for (let i = 0; i < 60 && me.engine.view().goal; i++) {
      if (me.engine.view().publish) views.push(me.engine.view(), ...everything(me));
      if (!doChange(me, wait)) break;
    }
  }
  vi.useRealTimers();
  return views;
}

safePages('Publish', async (): Promise<Walked> => {
  const pages: NonNullable<Walked['pages']> = [];
  for (const jump of ['made', 'publish-behind', 'publish-trouble', 'brought']) {
    const me = at(jump);
    act(me, { do: 'publish-open', id: MAIN });
    for (const [i, view] of [me.engine.view(), ...everything(me)].entries()) pages.push({ name: `${jump} ${i}`, view, page: Main });
  }
  for (const jump of ['owners', 'software-made', 'root-cards']) {
    const { engine } = at(jump);
    const view = engine.view();
    for (const { id } of view.publish ?? []) pages.push({ name: `${jump} ${id}`, view, page: <PublishPage rest={id.split('/')} /> });
    for (const owner of view.owners.filter((o) => o.groups.some((g) => g.way === 'root'))) pages.push({ name: `${jump} root of ${owner.id}`, view, page: <PublishPage rest={[owner.id, 'root-main', 'home']} /> });
  }
  const first = at('publish');
  return { views: [first.engine.view(), ...everything(first), ...(await steps()), ...['publish-behind', 'publish-trouble'].map((jump) => at(jump).engine.view())], pages };
});

describe('the page', () => {
  const words = (me: Person, page?: React.ReactElement) => wordsOf(drawn(me.engine.view(), page)).replace(/\s+/g, ' ');

  // The program has states that "Try it" does not play: a window that cannot copy, a server that is still asked, one that
  // has more than the own copy, and a key for which there is no yes.
  it('says why there is no yes, offers no copy where nothing can be copied, and draws what only the program says', () => {
    const me = at('made');
    act(me, { do: 'publish-open', id: MAIN });
    const view = structuredClone(me.engine.view());
    const facts = view.publish!.find((f) => f.id === MAIN)!;
    facts.noCopy = true;
    facts.noYes = 'This is a test key (TEST ONLY).';
    facts.ask = undefined;
    facts.servers = [
      { name: 'one.example.org', which: 'looking', lines: [] },
      { name: 'two.example.org', which: 'more', lines: ['Only there: a line.'] },
      { name: 'three.example.org', which: 'refused', lines: [], says: '' },
    ];
    facts.sent = { to: [], refused: [], unsure: ['two.example.org'] };
    const text = wordsOf(drawn(view, Main)).replace(/\s+/g, ' ');
    for (const want of ['This is a test key (TEST ONLY).', 'Copying does not work in this window yet.', 'ritueel is asking one.example.org.', 'Only there: a line.', 'It did not say why.', 'does not know whether two.example.org got your key']) expect(text).toContain(want);
    expect(text).not.toContain('Copy the public key');
    expect(text).not.toContain('Copy the fingerprint');
  });

  // A standby key is not sent, so a place with everything else is up to date, and what it has of the standby key is still named.
  it('names a standby key that is on a server or in the list on GitHub', () => {
    const me = at('made');
    act(me, { do: 'publish-open', id: MAIN });
    const view = structuredClone(me.engine.view());
    const facts = view.publish!.find((f) => f.id === MAIN)!;
    facts.servers = [
      { name: 'one.example.org', which: 'ok', lines: [], standby: ['Your standby key C is there.'] },
      { name: 'two.example.org', which: 'none', lines: [], ticked: true, standby: ['An older copy of your standby key C is there.'] },
    ];
    facts.github = { name: 'example-person', unused: false, gpg: { which: 'ok', lines: [], standby: ['Your standby key C is in the list.'] } };
    const text = wordsOf(drawn(view, Main)).replace(/\s+/g, ' ');
    for (const want of ['This server has your newest public key.', 'Your standby key C is there.', 'An older copy of your standby key C is there.', 'Your standby key C is in the list.']) expect(text).toContain(want);
  });

  it('says of a lost root card that the new standby key is not sent', () => {
    const lost = { card: 'root-a', standby: 'root-c', took: true, ended: ['day-a'], days: ['day-b'] };
    const sends = { id: MAIN, which: 'lost-card', main: 'root-b', names: ['root-b'] } as const;
    const took = whatIsSent({ ...sends, names: ['root-b'], lost });
    expect(took).toContain('the public key of root-b as your published main key. The new standby key on root-c is not sent: others do not need it before it takes over.');
    const stays = whatIsSent({ ...sends, names: ['root-a'], main: 'root-a', lost: { ...lost, card: 'root-b', took: false, ended: [], days: [] } });
    expect(stays).toContain('the end of the standby main key on root-b. Your published main key stays on root-a. The new standby key on root-c is not sent');
  });

  it('says what is sent, that it cannot be taken back, and names every server in the yes', () => {
    const text = words(at('publish'));
    expect(text).toContain('Publish your new keys?');
    expect(text).toContain('This is the only step that you cannot take back.');
    expect(text).toContain('What is sent: the public keys of root-a and day-a.');
    expect(text).toContain('Yes: send my new keys to keys.openpgp.org and keyserver.ubuntu.com. What is sent can never be taken back.');
  });

  it('has no yes and one way on when no server has a tick', () => {
    const me = at('publish');
    for (const server of ['keys.openpgp.org', 'keyserver.ubuntu.com']) act(me, { do: 'publish-tick', id: MAIN, server, on: false });
    const text = words(me);
    expect(text).toContain('No key server has a tick. Nothing is sent.');
    expect(text).toContain('Go on without sending');
    expect(text).not.toContain('Yes: send');
  });

  it('has the yes at the end of the list, stuck to nothing, after one line of what the page holds and three named parts', () => {
    const me = at('publish');
    const html = drawn(me.engine.view());
    const text = wordsOf(html).replace(/\s+/g, ' ');
    const order = [
      'On this page: your public key, GitHub by hand, and the key servers, with one yes.',
      'Your public key',
      'GitHub, by hand',
      'ritueel never signs in there',
      'so that your commits show “Verified”',
      'so that you can push and log in with your day-to-day card',
      'Key servers',
      'what is sent can never be taken back',
      'keys.openpgp.org',
      'Add a server',
      'Yes: send my new keys',
      'Go on without sending',
    ];
    let from = 0;
    for (const words of order) {
      const at = text.indexOf(words, from);
      expect(at, words).toBeGreaterThanOrEqual(0);
      from = at + words.length;
    }
    // "Try it" has its strip and nothing of the page sticks.
    expect(html.slice(html.indexOf('<main'), html.indexOf('</main>'))).not.toContain('sticky');
    const ids = [...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);
    expect(ids.filter((id, i) => ids.indexOf(id) !== i)).toEqual([]);
    expect(ids).toEqual(expect.arrayContaining(['github-name-gpg', 'github-name-ssh']));
  });

  it('claims only what was read back, and says who refused', () => {
    const me = at('publish-trouble');
    send(me);
    const text = words(me, Main);
    expect(text).toContain('pgp.example.org did not take it.');
    expect(text).toContain('It said: “too many requests, try later”.');
    expect(text).toContain('ritueel does not know whether your key is there, and sends nothing to it.');
    expect(text).not.toContain('read it back');
  });

  it('says in "Try it" that nothing is sent, on the page itself', () => {
    expect(words(at('publish'))).toContain('nothing is sent, saved or copied.');
  });

  it('gives a reason for each address that is not added', () => {
    const me = at('made');
    const add = (address: string) => {
      act(me, { do: 'publish-add', id: MAIN, address });
      return words(me, Main);
    };
    expect(add('x')).toContain('Type the address of a key server, like keys.example.org.');
    expect(add('keys.openpgp.org')).toContain('This server is on your list already.');
    expect(add('down.example.org')).toContain('ritueel got no answer from down.example.org. It is not added.');
    expect(add('www.example.org')).toContain('www.example.org answered, but it is not a key server. It is not added.');
  });

  it('of a certificate root says who needs the file, and sends nothing', () => {
    const me = at('owners');
    const html = drawn(me.engine.view(), <PublishPage rest={['lab', 'root-main']} />);
    expect(wordsOf(html)).toContain('A certificate root is not published.');
    expect(wordsOf(html)).toContain('Who needs it: every machine that must trust your root');
    expect(html).toContain('href="#/key/lab/root-main"');
    expect(html).not.toContain('type="checkbox"');
  });

  it('of a key that is gone says so', () => {
    expect(words(at('made'), <PublishPage rest={['nobody', 'main']} />)).toContain('This key is not here any more.');
  });

  it('"Look for older copies" names the servers first and asks nothing by itself, and is there only for a person with an old key', () => {
    const me = at('brought');
    act(me, { do: 'publish-open', id: MAIN });
    const text = words(me, Main);
    expect(text).toContain('Look for older copies');
    expect(text).toContain('ritueel asks keys.openpgp.org and keyserver.ubuntu.com. Each of them sees which key is looked for');
    expect(text).toContain('No key is sent.');
    expect(text).toContain('Look now');
    expect(text).not.toContain('Already ended');
    // A key that ritueel made has no older copies. A software key has no page: the program publishes nothing of it yet.
    expect(words(at('made'), <PublishPage rest={['me', 'main']} />)).not.toContain('Look for older copies');
    expect(words(at('software-made'), <PublishPage rest={['me', 'software-main']} />)).toContain('This key is not here any more.');
  });

  it('while ritueel sends, the rows and "Look again" are off, and saving the public key is not', () => {
    const me = at('made');
    act(me, { do: 'publish-open', id: MAIN });
    const view = me.engine.view();
    const sending = { ...view, publish: view.publish?.map((p) => ({ ...p, sending: true })) };
    const html = drawn(sending, Main);
    // The tag of the button with these words, and the fieldsets that are off.
    const button = (label: string) => html.match(new RegExp(`<button[^>]*>(?:(?!</button>).)*${label}`))?.[0] ?? '';
    expect(button('Look again')).toContain('disabled=""');
    expect(button('Save the public key file')).not.toContain('disabled=""');
    expect(html).toContain('<fieldset disabled=""');
    expect(drawn(view, Main)).not.toContain('disabled=""');
  });

  it('"Keys we found" sorts the keys and makes one plan from the answers, which changes the public key', () => {
    const me = at('brought');
    act(me, { do: 'publish-open', id: MAIN });
    act(me, { do: 'publish-older', id: MAIN });
    const found = () => me.engine.view().publish?.find((p) => p.id === MAIN)?.older?.found?.keys ?? [];
    let text = words(me, Main);
    for (const head of ['Keys on a card you have', 'does not know where the key is', 'Already ended', 'Did you make this key?']) expect(text).toContain(head);
    expect(text).not.toContain('The plan');
    const own = found().find((k) => k.own && k.which === 'place-unknown');
    const other = found().find((k) => !k.own);
    const ended = found().find((k) => k.which === 'ended');
    if (!own || !other || !ended) throw new Error('a kind of key is missing');
    act(me, { do: 'publish-say', id: MAIN, key: ended.key, why: 'lost' });
    act(me, { do: 'publish-say', id: MAIN, key: other.key, why: 'lost' });
    expect(found().filter((k) => k.why)).toEqual([]);
    act(me, { do: 'publish-say', id: MAIN, key: own.key, why: 'unused' });
    text = words(me, Main);
    expect(text).toContain('The plan');
    expect(text).toContain(`End a key to sign, ${own.key}: you do not use it any more.`);
    expect(text).toContain('No answer yet about');
    expect(text).toContain('Change my public key');
    act(me, { do: 'publish-made', id: MAIN, key: other.key, made: false });
    expect(words(me, Main)).toContain('Somebody else can use your main key. All its keys end with it.');
    // that is another step, so there is no button for this one
    expect(words(me, Main)).not.toContain('Change my public key');
  });

  it('changes the public key only after the name is typed, never says "remove", and leads back to Publish', async () => {
    vi.useFakeTimers();
    const wait = (milliseconds: number) => vi.advanceTimersByTime(milliseconds);
    const me = at('brought');
    act(me, { do: 'publish-open', id: MAIN });
    act(me, { do: 'publish-older', id: MAIN });
    const found = () => me.engine.view().publish?.find((p) => p.id === MAIN)?.older?.found?.keys ?? [];
    const own = found().find((k) => k.own && k.which === 'place-unknown');
    if (!own) throw new Error('a key of your own is missing');
    act(me, { do: 'publish-say', id: MAIN, key: own.key, why: 'lost' });
    const plan = await begin(me, { goal: 'found-keys', key: MAIN });
    expect(plan.rows.map((row) => row.title)).toContain('End keys');
    expect(JSON.stringify(plan)).not.toContain('remove');

    const run = () => me.engine.view().goal?.steps.find((s) => s.kind === 'touch');
    expect(run()).toMatchObject({ run: 'change-keys', sure: [expect.stringContaining(`Ended: a key to sign, ${own.key}: it is lost or stolen.`), expect.any(String)] });
    for (const name of me.goal().now.missing ?? []) me.plugCard(name);
    for (const name of me.goal().now.extra ?? []) me.plugCard(name);
    // a click is never the yes: the step waits for the name
    expect(me.goal().now.ask).toMatchObject({ kind: 'end', name: expect.any(String) });

    const titles: string[] = [];
    for (let i = 0; i < 10 && me.engine.view().goal; i++) {
      titles.push(me.title() ?? '');
      if (!doChange(me, wait)) break;
    }
    expect(titles).toContain('Publish what changed');
    expect(found()).toEqual([]);
    vi.useRealTimers();
  });
});

describe('the heading when not every server has the key', () => {
  const rows = (...which: string[]) => which.map((w, i) => ({ name: `keys${i}.example.org`, which: w, lines: [] }) as unknown as PublishServer);
  it('names the count, and says "published" only of all', () => {
    expect(countOf(rows('ok', 'none'))).toBe('1 of 2 servers has it.');
    expect(countOf(rows('ok', 'mail', 'silent'))).toBe('2 of 3 servers have it.');
    expect(countOf(rows('ok', 'mail'))).toBeUndefined();
    expect(countOf(rows('none', 'none'))).toBeUndefined();
    expect(countOf(rows('ok', 'looking'))).toBeUndefined();
  });
});
