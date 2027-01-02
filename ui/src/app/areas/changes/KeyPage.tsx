// "key/<owner>/<key>": the sheet of one key, and behind it the pages of what can happen to the key.
import type { ReactNode } from 'react';
import { useView } from '../../engine/context';
import { useLabel } from '../../lib/useLabel';
import type { ChangesView, KeyFacts } from '../../engine/changes';
import { signsFor } from '../../engine/sign';
import type { Place, View, Way } from '../../engine/types';
import { to } from '../../lib/route';
import { waits } from '../../lib/waits';
import { list, USE_WORDS, WAY_WORDS } from '../../lib/words';
import { Actions, Dashed, H1, Later, Quiet } from '../../ui/bits';
import { BackTo } from '../../screens/BackTo';
import { H2 } from '../../ui/layout';
import { Mono, T } from '../../ui/T';
import { DayForm } from './DayForm';
import { GoalPage, ResultPage } from './Goal';
import { link } from './links';
import { Pick, Picks, Sheet, type Doing } from './Sheet';
import { home, kickerOf, oldOf, oldWords } from './words';

export function KeyPage({ rest }: { rest: string[] }) {
  const view = useView();
  const [owner = '', tile = '', page, ...more] = rest;
  const { changes } = view;
  const key = changes?.keys.find((k) => k.id === `${owner}/${tile}`);
  if (!changes || !key) return <OtherKey view={view} owner={owner} tile={tile} />;

  // Beside a stopped plan about these keys there is only the sheet, whatever the address says.
  if (waits(view, owner)) return <KeySheet facts={key} changes={changes} waiting />;
  const back = link.key(key.id);
  const old = key.kind === 'old' || key.kind === 'brought';
  if (page === 'renew' && key.kind === 'top') return <GoalPage want={{ goal: 'renew', key: key.id }} back={back} />;
  // The signing key in AWS KMS of a software key belongs to the project, also on the sheet of the signing key.
  if (page === 'signing-key' && key.way === 'software') return <GoalPage want={{ goal: 'signing-key', key: `${owner}/software` }} back={back} />;
  // A certificate root: one more key on a new card beside the one on `card`, and later the end of the replaced one.
  if (page === 'replace' && key.way === 'root' && key.kind === 'top') return <GoalPage want={{ goal: 'replace', key: key.id, place: 'cards', card: more[0] ?? '' }} back={back} />;
  // The card is named when the end of its key stopped half way, and this finishes it: as replaced, or as lost or stolen.
  if ((page === 'end' || page === 'stolen') && key.way === 'root' && key.kind === 'top') return <GoalPage want={{ goal: page, key: key.id, card: more[0] }} back={back} />;
  if (page === 'stolen' && (key.kind === 'sign' || key.kind === 'service')) return <GoalPage want={{ goal: 'stolen', key: key.id }} back={back} />;
  if (page === 'day' && old) return <DayForm key={key.id} facts={key} today={changes.today} todayText={changes.todayText} />;
  if (page === 'end' && old) {
    // The day of a key that was brought along stands in the keys: no page changes it.
    const day = key.fixedDay ? undefined : { to: link.key(key.id, 'day'), chosen: !!key.end };
    return <GoalPage want={{ goal: 'end', key: key.id }} back={back} day={day} />;
  }
  if (page === 'stolen' && key.kind === 'brought') return <GoalPage want={{ goal: 'stolen', key: key.id }} back={back} />;
  if (page === 'new') {
    const [at, account] = more;
    const one = key.places.find((p) => p.place === at && (!p.account || p.account === account));
    if (one) {
      const want = { goal: 'replace', key: key.id, place: one.place, account: one.account } as const;
      const result = link.place(key.id, one);
      return more.at(-1) === 'plan' ? <GoalPage want={want} back={result} /> : <ResultPage want={want} next={`${result}/plan`} back={back} />;
    }
  }
  return <KeySheet facts={key} changes={changes} />;
}

/** A key of an area that gives no facts yet, or an address that is old. */
function OtherKey({ view, owner, tile }: { view: View; owner: string; tile: string }) {
  const one = view.owners.find((o) => o.id === owner);
  const group = one?.groups.find((g) => g.tiles.some((t) => t.id === tile));
  const found = group?.tiles.find((t) => t.id === tile);
  if (!one || !group || !found) {
    return (
      <section>
        <H1>This key is not here any more.</H1>
        <Actions>
          <BackTo to={to.keys} />
        </Actions>
      </section>
    );
  }
  return (
    <Sheet
      kicker={kickerOf(group.way, view.owners.length > 1 ? one.name : undefined)}
      title={`${found.title}.`}
      things={found.things}
      facts={[['What it is', found.text]]}
      more={<Dashed>What you can do with this key is not part of the app yet.</Dashed>}
      waiting={waits(view, one.id)}
      back={to.keys}
    />
  );
}

/* ---- the sheet ---- */

interface Said {
  title: string;
  facts: [string, ReactNode][];
  doings?: Doing[];
  more?: ReactNode;
  below?: ReactNode;
}

export function KeySheet({ facts, changes, waiting }: { facts: KeyFacts; changes: ChangesView; waiting?: boolean }) {
  // "Publish" is offered only for a key that ritueel can publish: there are facts for its page.
  const publishes = useView().publish?.some((p) => p.id === facts.id) ?? false;
  const label = useLabel();
  const said = SAY[facts.kind](facts, changes, label);
  const doings = said.doings?.filter((d) => publishes || d.to !== link.publish(facts.id));
  return <Sheet kicker={kickerOf(facts.way, facts.owner)} things={facts.things} back={to.keys} waiting={waiting} {...said} doings={doings} />;
}

const LOST = 'It is lost or stolen';
const LOST_DAY = 'ritueel ends its keys. Then you can make a new day-to-day card.';
const cardOf = (changes: ChangesView, name: string) => changes.cards.find((c) => c.keys.some((k) => k.id.endsWith(`/${name}`)));

/** `label` says the name of a card with how it looks. */
type Label = (name: string) => string;

const SAY: Record<KeyFacts['kind'], (facts: KeyFacts, changes: ChangesView, label: Label) => Said> = { top, old, brought: old, day, sign, service };

/** A fingerprint: long, so it is a little smaller. */
const Print = ({ children }: { children: string }) => (
  <span className="text-small">
    <Mono>{children}</Mono>
  </span>
);

const RENEWED: Record<Way, string> = { gpg: '. ritueel extends it when a renewal needs that', root: '. Each yearly renewal extends it', software: '. Each yearly renewal extends it' };
const NEED: Record<Exclude<Place, 'cards'>, string> = { cloud: 'You need the sign-in to your cloud account.', file: 'You need your passphrase.' };

function top(key: KeyFacts, changes: ChangesView, label: Label): Said {
  const { id, way, place, names, title, out } = key;
  const [a = '', b = ''] = names;
  const isRoot = way === 'root';
  const two = names.length > 1;
  const cards = place === 'cards';
  const word = WAY_WORDS[way].key;
  const facts: Said['facts'] = [
    [
      'What it is',
      isRoot
        ? `${two ? 'The keys that your machines trust. They sign' : 'The key that your machines trust. It signs'} for the keys of your services`
        : way === 'software'
          ? 'The key that others know as your software. It signs for your signing keys, and it always needs you'
          : 'The key that others know as you. It signs for your day-to-day keys',
    ],
    ...(isRoot ? [['Name', `“${title}”`] satisfies [string, string]] : way === 'software' ? [['Project', `${title}, releases signed as ${key.address ?? ''}`] satisfies [string, string]] : []),
    ['Lives', `${home(place, names)}${two ? (isRoot ? '. Both keys are valid' : `. ${a} is published, ${b} is the standby`) : ''}`],
    ...(key.cloud ? [['Account', `AWS account ${key.cloud.account}, Region ${key.cloud.region}, with a copy in ${key.cloud.replicaRegion}. The key costs money until it is deleted`] satisfies [string, string]] : []),
    ['Valid until', `${key.until}${RENEWED[way]}`],
    ['Next', out.length ? `Put ${list(out)} in ${out.length > 1 ? 'their places' : 'its place'}` : `Renew by ${key.renewBy}`],
    [
      two && isRoot ? 'Fingerprints' : 'Fingerprint',
      key.fingerprints.map(({ name, text }) => (
        <span className="block" key={name}>
          {two && isRoot && <T>{`${name} `}</T>}
          <Print>{text}</Print>
        </span>
      )),
    ],
    ...(isRoot ? [['Root certificate', `${key.savedIn ? `saved in ${key.savedIn}.` : 'a file that you install yourself.'}${two ? ' It holds both root keys.' : ''} ritueel cannot see which machines have it`] satisfies [string, string]] : []),
  ];

  // A software key without a signing key in AWS KMS can get one.
  const owner = id.split('/')[0];
  const addSigning = way === 'software' && !changes.keys.some((k) => k.kind === 'sign' && k.place === 'cloud' && k.id.startsWith(`${owner}/`));

  const doings: Doing[] = [
    ...(addSigning ? [{ to: link.key(id, 'signing-key'), title: 'Add a signing key', text: 'A key in AWS KMS that your release workflow signs with. You need an AWS account with three roles, and one root card.' }] : []),
    ...(isRoot ? [{ to: link.sign(id), title: 'Sign an intermediate', text: 'So that a service can make its own certificates. Your root signs a request of the service.' }] : []),
    {
      to: link.key(id, 'renew'),
      title: 'Renew for a year',
      text: `${cards ? 'The same keys on the same cards, with a later last day. ' : way === 'gpg' ? 'The same keys, with a later last day. ' : 'The same key, with a later last day. '}${
        place === 'cards' ? `You need ${isRoot ? 'one root card' : a} and its PIN. About 10 minutes.` : `${NEED[place]} About 5 minutes.`
      }`,
    },
    ...(isRoot && cards
      ? [
          ...key.cards.map((card) => ({
            to: link.key(id, 'replace', card.id),
            title: `Replace the key on ${label(card.name)}`,
            text: 'A new root key on a new card, beside the others. Until a day that you choose, both sign. You need a new card and your root cards.',
          })),
          { to: link.key(id, 'end'), title: 'End a replaced root key', text: 'After its last day. The page says first what still needs it. This cannot be taken back.' },
        ]
      : []),
    // Lost or stolen is done once for the card: the row says which other keys the card holds, because they end with it.
    ...key.cards.map((card) => ({
      to: link.card(card.id, 'lost'),
      title: `${label(card.name)} is lost or stolen`,
      text: `One card is gone. ${
        isRoot
          ? names.length > 2
            ? 'ritueel ends its root key. The other keys stay, and no new card is needed.'
            : `ritueel ends its root key, and a new card gets a second root key beside ${card.name === a ? b : a}.`
          : card.name === a
            ? `${b} takes over as your published key, and a new card becomes the standby.`
            : 'ritueel ends its standby key, and a new card becomes the standby.'
      }${card.others.length ? ` The card also holds ${list(card.others)}: this is done once, for every key on it.` : ''}`,
    })),
    ...(isRoot ? [] : [{ to: link.publish(id), title: 'Publish', text: 'Your public key: save or copy it, choose the key servers, and send it.' }]),
  ];

  if (key.old) {
    const { word: ow, it } = oldWords(way, key.old.names.length, false);
    return {
      title: titleOf(key),
      facts,
      doings,
      more: (
        <Quiet>{`Your old ${ow} ${it === 'them' ? 'are' : 'is'} still valid. End ${it} before you make another new ${word}.`}</Quiet>
      ),
    };
  }
  // A root on cards is replaced one card at a time, by the rows above; "on two new cards" is not one of its ways.
  const places = isRoot ? key.places.filter((p) => p.place !== 'cards') : key.places;
  return { title: titleOf(key), facts, doings, below: places.length ? <NewKey facts={{ ...key, places }} /> : undefined };
}

const titleOf = ({ way, names }: KeyFacts) => (way === 'root' ? `Your root ${names.length > 1 ? 'keys' : 'key'}.` : way === 'software' ? 'The main key of your software.' : 'Your main key.');

function NewKey({ facts }: { facts: KeyFacts }) {
  const { way, names, place: here } = facts;
  const isRoot = way === 'root';
  const two = names.length > 1;
  const { key: word } = WAY_WORDS[way];
  const keep = two ? `${list(names)} keep their keys until you end them.` : `${list(names)} stays until you end it.`;
  const SAME = {
    cards: ['On two new cards', `New keys on two new cards. ${keep}`],
    same: ['In the same cloud account', `A new key beside ${list(names)}. The cloud service makes the key itself. ${keep}`],
    other: ['In another cloud account', `A new key in another account of yours. ritueel makes no account. ${keep}`],
    file: ['In a new locked file', `A new key in a new file, with backups in two places. ${keep}`],
  } as const;
  const OTHER: Record<Place, readonly [string, string]> = {
    cards: ['On two root cards', `Nobody can copy it. Two new cards. ${isRoot ? 'Each card holds a root key of its own, and both are valid.' : 'Each card holds a key of its own: one in use and one standby.'}`],
    cloud: ['In a cloud key service', 'No hardware to keep. One key. The cloud service makes the key itself, in your account, and the key never leaves it.'],
    file: ['In a locked file', 'You depend on no one; it can be copied. One key, in a file locked with your passphrase, with backups in two places. It is replaced within three years.'],
  };
  return (
    <div className="mt-5.5 max-w-[1100px]">
      <H2>{`Make a new ${word}`}</H2>
      <p>
        <T>
          {`ritueel makes a new key in the place that you choose; ${two ? 'the old keys stay where they are until you end them' : 'the old key stays where it is until you end it'}, on a day that you choose. ${
            two && isRoot ? 'One of the old keys' : two ? (names[0] ?? '') : 'The old key'
          } signs for the new one.`}
        </T>
      </p>
      <Picks boxes>
        {facts.places.map((one) => {
          const same = one.place === here;
          const [title, text] = same ? SAME[one.place === 'cloud' ? (one.account ?? 'same') : one.place] : OTHER[one.place];
          return <Pick key={`${one.place} ${one.account ?? ''}`} to={link.place(facts.id, one)} thing={one.thing} kick={same ? 'The same kind of place' : 'Another place'} title={title} text={text} />;
        })}
      </Picks>
    </div>
  );
}

function old(key: KeyFacts): Said {
  const { word, it, until } = oldOf(key);
  const { id, end, names, place } = key;
  const brought = key.kind === 'brought';
  return {
    title: `Your old ${word}.`,
    facts: [
      ['What it is', brought ? 'The GPG key that you had before. It signed for your new keys' : `The ${word} that you had before. ${it === 'them' ? 'One of them' : 'It'} signed for the new one`],
      ['Lives', brought ? 'where you keep it. ritueel does not know the place' : home(place, names)],
      ['Valid until', `you end ${it}${end ? `: ${end.text}` : '. You have not chosen a day yet'}`],
      ['Next', !end ? 'Choose the day' : end.due ? `End ${it} now` : `End ${it} on ${end.text}`],
      ...(key.fingerprints[0]
        ? [['Fingerprint', <Print key="print">{key.fingerprints[0].text}</Print>] satisfies [string, ReactNode]]
        : []),
    ],
    doings: [
      ...(key.fixedDay ? [] : [{ to: link.key(id, 'day'), title: end ? 'Change the day' : 'Choose the day', text: `Until that day ${until}.` }]),
      { to: link.key(id, 'end'), title: `End ${it}`, text: `After this only your new ${key.way === 'root' ? 'root' : 'main key'} counts. This cannot be taken back.` },
      ...(brought ? [{ to: link.key(id, 'stolen'), title: 'It was stolen', text: 'It ends on any day, as stolen. This cannot be taken back.' }] : []),
    ],
    more: brought && (
      <Quiet>
        Before you end this key, look where copies of it are: the notice must reach every place that has one. ritueel cannot look yet.
        <Later />
      </Quiet>
    ),
  };
}

function day(key: KeyFacts, changes: ChangesView, label: Label): Said {
  const [name = ''] = key.names;
  const title = `Your day-to-day card ${label(name)}.`;
  const { gone } = key;
  if (gone) {
    return {
      title,
      facts:
        gone.why === 'lost'
          ? [
              ['What it was', 'A day-to-day card'],
              ['Ended', `${gone.day}. Everybody can see that its keys are ended`],
            ]
          : [
              ['What it was', 'A day-to-day card'],
              ['Ended', `${gone.day}, with the main key that signed for its keys`],
              ['The card', 'Kept as it is. ritueel never wipes a card'],
            ],
    };
  }
  if (key.under) {
    return {
      title,
      facts: [
        ['What it is', 'Three keys on one card, signed by your old main key'],
        ['Lives', 'on this card, with you'],
        ['Valid until', 'the day that your old main key ends'],
        ['Next', 'Nothing. Your new day-to-day cards hold the new keys'],
      ],
    };
  }
  const card = cardOf(changes, name);
  return {
    title,
    facts: [
      ['What it is', 'Three keys on one card: to sign, to log in and to open mail'],
      ['Lives', 'on this card, with you'],
      ['Valid until', `${key.until}. Renewed together with your main key`],
      ['Next', card?.lacks ? 'Bring the card up to date' : 'Nothing'],
    ],
    doings: card && [
      { to: link.card(card.id, 'lost'), title: LOST, text: LOST_DAY },
      ...(card.lacks ? [{ to: link.card(card.id, 'up'), title: 'Bring it up to date', text: `The card gets ${card.lacks}. Its other keys stay as they are.` }] : []),
    ],
  };
}

const SIGN_AT: Record<Place, string> = { cards: 'on a card', cloud: 'in a cloud key service', file: 'in a locked file' };

function sign(key: KeyFacts): Said {
  const [name = ''] = key.names;
  return {
    title: `Your signing key ${name}.`,
    facts: [
      [
        'What it is',
        key.way === 'gpg'
          ? 'A signing key. It signs only: login and mail stay on your card'
          : `A signing key for your releases. ${key.place === 'cloud' ? 'It signs without a person, only for the workflow that you allow' : 'A person must be there'}`,
      ],
      ['Lives', SIGN_AT[key.place]],
      ['Valid until', `${key.until}. Renewed together with your main key`],
      ...(key.cloud?.key
        ? ([
            ['Name', key.cloud.name ?? name],
            ['Region', key.cloud.region],
            ['Key', <Print key="arn">{key.cloud.key}</Print>],
            ['Signing role', <Print key="role">{key.cloud.signingRole ?? ''}</Print>],
          ] satisfies [string, ReactNode][])
        : []),
      ['Next', 'Nothing'],
    ],
    doings: [
      ...(key.way === 'software' && key.place === 'cloud'
        ? [{ to: link.key(key.id, 'signing-key'), title: 'What the release workflow needs', text: 'The key, the Region and the signing role, and the keyring file again. Nothing is made.' }]
        : []),
      { to: link.key(key.id, 'stolen'), title: 'It was stolen', text: 'ritueel ends it and makes a new one in the same kind of place. Your main key stays.' },
    ],
    more: (
      <Quiet>
        A new signing key instead of this one, when nothing was stolen: not here yet.
        <Later />
      </Quiet>
    ),
  };
}

function service(key: KeyFacts): Said {
  const [name = ''] = key.names;
  const { program = '', plain, shared, soon } = key.service ?? {};
  const lives = key.place === 'cards' ? 'on a card in the server' : SIGN_AT[key.place];
  return {
    title: `The intermediate of ${name}.`,
    facts: [
      ['What it is', 'The key of a service, with a certificate from your root. The service made it and keeps it. Your root signed for it'],
      ['Lives', plain ? `in ${program}. ritueel cannot check where this key lives: its request was a plain one, without a proof` : `${lives}${shared ? ', in the account of your root' : ''}. ${program} holds it`],
      ...(plain ? [['May sign for', `${list(signsFor(plain))}, for ${USE_WORDS[plain.which]}. You set these limits`] satisfies [string, string]] : []),
      ['Certificate valid until', key.until],
      ['Next', soon ? 'Renew its certificate now' : 'Nothing. Its certificate is renewed every year, together with your root'],
    ],
    doings: [
      { to: link.sign(key.id, name), title: 'Renew its certificate', text: 'The service sends a new request, and your root signs a new certificate, valid for 13 months. You can do it before the old one ends.' },
      { to: link.key(key.id, 'stolen'), title: 'It was stolen', text: 'Your root ends its certificate. Then the service makes a new key and sends a new request.' },
    ],
    more: <Quiet>ritueel does not hold this key. To sign for it again, the service sends you a new request.</Quiet>,
  };
}
