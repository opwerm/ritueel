// The PINs of a step, beside each other while there is room. The sentence about websites stands under them, once.
import { Fragment, type ReactNode } from 'react';
import { pinField } from '../engine/pin';
import type { PinWanted } from '../engine/types';
import type { Tools } from './part';
import { pinHint, pinLabel } from './words';

export const Pins = ({ pins, secret, children }: { pins: PinWanted[]; secret: Tools['secret']; children: ReactNode }) => (
  <>
    <div className="grid grid-cols-[repeat(auto-fit,minmax(150px,210px))] gap-x-4 [--field-gap:8px]">
      {pins.map((pin) => (
        <Fragment key={pin.card}>{secret(pinField(pin.card), pinLabel(pin), { mono: true, hint: pinHint(pin) })}</Fragment>
      ))}
    </div>
    <p className="mb-3.5 text-small text-dim">{children}</p>
  </>
);
