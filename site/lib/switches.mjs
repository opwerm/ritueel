// The two switches of a guide of a goal (record 0023, rule 8), as plain decisions with no page and no
// dependency, so that they are tested in Node. The page script is src/scripts/guide-switches.ts, and
// how a page is written for them is in docs/contributing/pages.md ("Guides of a goal").

// The values of each switch, with the words on it. The order here is the order on the switch.
export const SWITCHES = [
  {
    name: 'place',
    legend: 'Where does the key live?',
    choices: [
      ['cards', 'On two cards'],
      ['cloud', 'In a cloud key service'],
      ['file', 'In a locked file'],
    ],
  },
  {
    name: 'way',
    legend: 'How do you work?',
    choices: [
      ['app', 'The app'],
      ['cli', 'The command line'],
    ],
  },
];

/** Where the browser keeps the way, for the whole site. */
export const WAY_KEY = 'ritueel-way';

/**
 * The value that a switch shows. `present` are the values that the page has parts for, `asked` what
 * the address says (the place) or what the browser kept (the way). Without a usable wish it is the
 * first of the switch that the page has.
 */
export function choose(present, asked) {
  return present.includes(asked) ? asked : present[0];
}

/** The address of the page with the place in it, other parts of the address kept. */
export function addressWith(href, place) {
  const url = new URL(href);
  url.searchParams.set('place', place);
  return url.pathname + url.search + url.hash;
}
