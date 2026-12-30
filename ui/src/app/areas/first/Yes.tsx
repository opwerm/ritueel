// The question page of a plan that signs. It comes once, before the first step that signs, and says what the yes covers.
import { useOutfit } from '../../engine/context';
import { H1, Lead } from '../../ui/bits';
import { Kicker, Sure } from '../../ui/layout';
import type { StepProps } from '../area';

export function Yes({ step, now }: StepProps<'yes'>) {
  const { Question } = useOutfit();
  return (
    <>
      <Kicker>ritueel asks</Kicker>
      <H1>Say yes to this plan.</H1>
      <Lead>Nothing is signed yet. After your yes, ritueel does what the plan says, and asks you only for cards, PINs and touches.</Lead>
      <Sure lines={step.covers} />
      {now.ask && <Question ask={now.ask} go="Yes, start" />}
    </>
  );
}
