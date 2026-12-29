import { learnUrl } from '../lib/finding';

// Demo build only: what a first visitor may want to know. It stands in the panel
// of the demo bar (ui/DemoBar.tsx), not on a screen. The real program shows none
// of it. Nothing here asks for a secret or acts.

/** What ritueel is and how one works with it, in two short paragraphs. */
export function DemoAbout() {
  return (
    <div className="grid gap-x-6 gap-y-1 text-sm xl:grid-cols-2">
      <p className="max-w-[56ch]">
        ritueel helps you keep a root that others trust. A root is built from keys. You write what you want in files and apply it in the terminal.
      </p>
      <p className="max-w-[56ch]">
        The data is made up, and ritueel is an early program. Nothing here acts. The words are in the{' '}
        <a className="font-semibold text-accent underline underline-offset-4" href={learnUrl('/glossary/')} target="_blank" rel="noopener noreferrer">
          glossary
          <span className="sr-only"> (on ritueel.id, opens in a new tab)</span>
        </a>
        .
      </p>
    </div>
  );
}
