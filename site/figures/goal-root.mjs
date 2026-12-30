// The drawing on the start page's card "Make my own certificate root": a certificate with a folded
// corner, three lines and a blue seal with ribbons, as in the app. Classes .art-* of figures.css.
import { circle, path } from './draw.mjs';
import { svgBox } from './svg.mjs';

const LABEL = 'A certificate: a sheet with lines of text, a folded corner and a blue seal with ribbons.';

const drawing =
  '<g transform="translate(0 10)">' +
  path('M70 4h150l34 30v82H70z', 'art-sheet') +
  path('M220 4v30h34z', 'art-sheet-f') +
  path('M92 34h104M92 54h134M92 74h74', 'art-rule') +
  path('M196 96l-7 20 13-6 7 8 5-22zM228 96l7 20-13-6-7 8-5-22z', 'art-blue') +
  circle(212, 86, 17, 'art-blue') +
  '</g>';

export default {
  id: 'goal-root',
  kind: 'single',
  label: 'Make my own certificate root: a certificate',
  caption: 'The certificate of your own root.',
  svg: svgBox(320, 130, LABEL, drawing),
};
