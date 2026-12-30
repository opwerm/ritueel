// The question of the area "changes": the yes that ends a key. The person types the PIN of the card that signs, and the name.
import { pinField } from '../../engine/pin';
import { ErrorLine, Input } from '../../ui/bits';
import { T } from '../../ui/T';
import type { QuestionParts } from '../part';
import { NOT_WEBSITES, pinHint, pinLabel, pinProblemText } from '../words';

export const changes: QuestionParts = {
  end: {
    form: (ask, { secret, errorOf, showBox, button, others }) => {
      const error = errorOf('end-name');
      return (
        <>
          {ask.pins.length > 0 && (
            <>
              <div className="pins">
                {ask.pins.map((pin) => (
                  <div key={pin.card}>{secret(pinField(pin.card), pinLabel(pin), { mono: true, hint: pinHint(pin) })}</div>
                ))}
              </div>
              <p className="hint not-web">{NOT_WEBSITES}</p>
              {showBox}
            </>
          )}
          <div className="field yesf">
            <label htmlFor="end-name">
              Type{' '}
              <b>
                <T>{ask.name}</T>
              </b>{' '}
              to say yes.
            </label>
            <div className="yesrow">
              <Input id="end-name" error={error} autoCapitalize="off" />
              {button('danger')}
              {others}
            </div>
            {error && <ErrorLine id="e-end-name">{error}</ErrorLine>}
          </div>
        </>
      );
    },
    problem: (ask, problem) => {
      const pin = ask.pins.find((p) => problem.field === pinField(p.card));
      return pin ? pinProblemText(pin, problem, false) : 'Type the name as it is written here.';
    },
  },
};
