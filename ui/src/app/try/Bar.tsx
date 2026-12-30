// The strip at the foot of "Try it", and the invisible buttons on the drawn cards. The program has neither.
import { useRef, type ReactNode } from 'react';
import type { Card } from '../engine/types';
import { to } from '../lib/route';
import { plainText } from '../ui/T';
import { JUMPS, type Controls } from './engine';
import { swapLight } from './light';

export const makeGrip = (controls: Controls) =>
  function Grip({ card, name, children }: { card: Card; name: string; children: ReactNode }) {
    const shown = plainText(name, 60);
    return (
      <>
        <button
          type="button"
          className="plugbtn"
          aria-label={`${shown}, ${card.plugged ? 'plugged in' : 'not plugged in'}. Try it: ${card.plugged ? 'unplug' : 'plug in'} this card.`}
          onClick={() => controls.plug(card.id)}
        >
          {children}
        </button>
        {card.plugged && <button type="button" className="touchbtn" aria-label={`Try it: touch ${shown}`} onClick={() => controls.touch(card.id)} />}
      </>
    );
  };

export const makeBar = (controls: Controls) =>
  function Bar() {
    const box = useRef<HTMLDetailsElement>(null);
    const then = (does: () => void) => () => {
      if (box.current) box.current.open = false;
      does();
    };
    const jump = (id: string) => {
      controls.jump(id);
      window.location.hash = to.keys;
    };
    return (
      <aside className="bar" aria-label="Controls of Try it, not part of the app">
        <span className="bar-tag">Try it</span>
        <span className="bar-hint">
          <span className="long">Made-up cards: click a drawn card to plug it in or out. Click its round contact to touch it. Type no real PIN or passphrase.</span>
          <span className="short">Made-up cards. Click a card: plug. Its contact: touch. Type no real PIN.</span>
        </span>
        <details ref={box}>
          <summary>Controls</summary>
          <div className="bar-panel">
            <button type="button" onClick={then(controls.allTouches)}>
              Do the touches of this step
            </button>
            <button type="button" onClick={then(controls.timeRunsOut)}>
              Let the touch time run out
            </button>
            <button type="button" onClick={then(controls.oneMoreCard)}>
              Plug in one more new card
            </button>
            <button type="button" onClick={then(controls.otherCard)}>
              Plug in a card that is not needed
            </button>
            <button type="button" onClick={then(swapLight)}>
              Light or dark
            </button>
            <label>
              Jump to
              <select
                value=""
                onChange={(e) => {
                  const { value } = e.target;
                  then(() => jump(value))();
                }}
              >
                <option value="" disabled>
                  choose a place
                </option>
                {JUMPS.map(({ id, title }) => (
                  <option key={id} value={id}>
                    {title}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" onClick={then(() => jump('start'))}>
              Start over
            </button>
          </div>
        </details>
      </aside>
    );
  };
