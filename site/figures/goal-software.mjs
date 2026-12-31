// The drawing on the start page's card "A GPG key for my software": a key in a cloud key service, drawn
// as a cloud with a lock and a label, as in the app. Classes .art-* of figures.css. Not built: the card
// under the drawing says so.
import { path, rect, text } from './draw.mjs';
import { svgBox } from './svg.mjs';

const LABEL = 'An olive cloud with a gold lock, labelled sign-a.';

// The shapes are 320 by 116; the cloud rises 8 units above, so all three drawings stand 10 units down.
const drawing =
  '<g transform="translate(0 10)">' +
  path('M74 110a40 40 0 0 1-6-79 62 62 0 0 1 108-14 48 48 0 0 1 66 16 39 39 0 0 1 8 77z', 'art-olive') +
  path('M68 62v-9a12 12 0 0 1 24 0v9', 'art-shackle') +
  rect(60, 60, 40, 30, 'art-brass', 4) +
  rect(114, 48, 118, 42, 'art-sticker', 3) +
  text(173, 77, 'sign-a', 'art-name', 'm') +
  '</g>';

export default {
  id: 'goal-software',
  kind: 'single',
  label: 'A GPG key for my software: a cloud with a lock',
  caption: 'A key that a cloud key service holds.',
  svg: svgBox(320, 130, LABEL, drawing),
};
