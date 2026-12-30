// The strip at the foot of "Try it", and the invisible buttons on the drawn cards. The program has neither.
import { useEffect, useRef, type ReactNode } from 'react';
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

const STRIP =
  'bar sticky bottom-0 z-5 flex min-h-10 items-center gap-3 border-t-2 border-dashed border-(color:--strip-gold) px-[clamp(10px,3vw,24px)] py-[5px] font-mono text-label leading-[1.3] font-medium text-(color:--strip-ink) print:hidden';
const EDGE = 'rounded-[3px] border border-(color:--strip-ink)';
const CONTROL = `${EDGE} min-h-[38px] w-full cursor-pointer px-2.5 text-left`;

const Do = ({ onClick, children }: { onClick: () => void; children: string }) => (
  <button type="button" className={CONTROL} onClick={onClick}>
    {children}
  </button>
);

export const makeBar = (controls: Controls) =>
  function Bar() {
    const box = useRef<HTMLDetailsElement>(null);
    const strip = useRef<HTMLElement>(null);
    // On a narrow window its words take more lines. What stands above it at the bottom of the window keeps clear of it.
    useEffect(() => {
      const { current } = strip;
      if (!current) return;
      const watch = new ResizeObserver(() => document.documentElement.style.setProperty('--bar', `${current.offsetHeight}px`));
      watch.observe(current);
      return () => watch.disconnect();
    }, []);
    const then = (does: () => void) => () => {
      if (box.current) box.current.open = false;
      does();
    };
    const jump = (id: string) => {
      controls.jump(id);
      window.location.hash = to.keys;
    };
    return (
      <aside ref={strip} className={STRIP} aria-label="Controls of Try it, not part of the app">
        <span className="bg-(--strip-gold) px-[7px] py-0.5 font-bold text-(color:--strip-dark)">Try it</span>
        <span className="min-w-0 flex-1">
          <span className="max-sm:hidden">Made-up cards: click a drawn card to plug it in or out. Click its round contact to touch it. Type no real PIN or passphrase.</span>
          <span className="sm:hidden">Made-up cards. Click a card: plug. Its contact: touch. Type no real PIN.</span>
        </span>
        <details ref={box} className="relative">
          <summary className={`${EDGE} cursor-pointer list-none px-2.5 py-[7px] whitespace-nowrap [&::-webkit-details-marker]:hidden`}>Controls</summary>
          <div className="absolute right-0 bottom-[calc(100%+9px)] grid w-[min(300px,86vw)] gap-1.5 border-2 border-dashed border-(color:--strip-gold) bg-(--strip) p-2.5">
            <Do onClick={then(controls.allTouches)}>Do the touches of this step</Do>
            <Do onClick={then(controls.timeRunsOut)}>Let the touch time run out</Do>
            <Do onClick={then(controls.oneMoreCard)}>Plug in one more new card</Do>
            <Do onClick={then(controls.otherCard)}>Plug in a card that is not needed</Do>
            <Do onClick={then(swapLight)}>Light or dark</Do>
            <label className="grid gap-1">
              Jump to
              <select
                className={CONTROL}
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
            <Do onClick={then(() => jump('start'))}>Start over</Do>
          </div>
        </details>
      </aside>
    );
  };
