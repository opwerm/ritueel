// What "Try it" gives to the app beside its engine: the questions, the links to the site, the buttons on the drawn cards, and
// the strip.
import type { Outfit, QuestionProps } from '../engine/context';
import { pathOf } from '../lib/links';
import { QuestionForm } from '../question/QuestionForm';
import { makeBar, makeGrip } from './Bar';
import type { TryEngine } from './engine';

export const tryOutfit = ({ answer, controls }: TryEngine): Outfit => ({
  Question: (props: QuestionProps) => <QuestionForm {...props} answer={answer} />,
  Link: ({ to, children }) => (
    <a href={__SITE_URL__ + pathOf(to)} target="_blank" rel="noopener noreferrer">
      {children}
    </a>
  ),
  Grip: makeGrip(controls),
  Bar: makeBar(controls),
});
