// The question of the area "changes": the yes that ends a key. The person types the PIN of the card that signs, and the name.
import { pinField } from '../../engine/pin';
import type { QuestionParts } from '../part';
import { Pins } from '../Pins';
import { NOT_WEBSITES, pinProblemText } from '../words';
import { YesName } from '../YesName';

export const changes: QuestionParts = {
  end: {
    form: (ask, { secret, errorOf, showBox, button, others }) => (
      <>
        {ask.pins.length > 0 && (
          <>
            <Pins pins={ask.pins} secret={secret}>
              {NOT_WEBSITES}
            </Pins>
            {showBox}
          </>
        )}
        <YesName id="end-name" name={ask.name} error={errorOf('end-name')}>
          {button('danger')}
          {others}
        </YesName>
      </>
    ),
    problem: (ask, problem) => {
      const pin = ask.pins.find((p) => problem.field === pinField(p.card));
      return pin ? pinProblemText(pin, problem, false) : 'Type the name as it is written here.';
    },
  },
};
