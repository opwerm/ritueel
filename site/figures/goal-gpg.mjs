// The drawing on the start page's card "Make my GPG key": a day-to-day key card with its USB plug, its
// gold contact disc and a label. The shapes are those of the cards in the app. The classes .art-* are
// in site/src/styles/figures.css; their colours are the --ritueel-* variables of theme.css.
import { circle, path, rect, text } from './draw.mjs';
import { svgBox } from './svg.mjs';

const LABEL = 'A rose key card with a USB plug and a gold contact disc, labelled day-a.';

const drawing =
  '<g transform="translate(0 10)">' +
  rect(2, 36, 62, 48, 'art-metal', 3) +
  rect(18, 46, 12, 9, 'art-metal-d', 0) +
  rect(18, 65, 12, 9, 'art-metal-d', 0) +
  rect(56, 8, 258, 104, 'art-rose', 20) +
  circle(124, 60, 27, 'art-brass') +
  path(`M106 60 a18 18 0 1 0 36 0 a18 18 0 1 0 -36 0`, 'art-brass-ring') +
  rect(164, 39, 106, 42, 'art-sticker', 3) +
  text(217, 68, 'day-a', 'art-name', 'm') +
  circle(292, 60, 10, 'art-hole') +
  '</g>';

export default {
  id: 'goal-gpg',
  kind: 'single',
  label: 'Make my GPG key: a key card',
  caption: 'A key card for your daily work.',
  svg: svgBox(320, 130, LABEL, drawing),
};
