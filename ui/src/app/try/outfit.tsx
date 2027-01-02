// What "Try it" gives to the app beside its engine: the questions, the links to the site, the buttons on the drawn cards, and
// the strip.
import Link from '@mui/material/Link';
import type { Outfit, QuestionProps } from '../engine/context';
import { pathOf } from '../lib/links';
import { QuestionForm } from '../question/QuestionForm';
import { makeBar, makeGrip } from './Bar';
import type { TryEngine } from './engine';

export const tryOutfit = ({ answer, controls }: TryEngine): Outfit => ({
  Question: (props: QuestionProps) => <QuestionForm {...props} answer={answer} />,
  Link: ({ to, children }) => (
    <Link href={(to.page === 'github' ? __GITHUB_URL__ : to.page === 'shop' ? __SHOP_URL__ : __SITE_URL__) + pathOf(to)} target="_blank" rel="noopener noreferrer">
      {children}
    </Link>
  ),
  given: 'This is “Try it”: nothing is sent, saved or copied.',
  Grip: makeGrip(controls),
  Bar: makeBar(controls),
});
