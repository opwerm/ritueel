// The question page of a plan that signs. It comes once, before the first step that signs, and says what the yes covers.
import { useOutfit } from '../../engine/context';
import { H1, Lead } from '../../ui/bits';
import { H2, Kicker } from '../../ui/layout';
import { T } from '../../ui/T';
import type { StepProps } from '../area';

export function Yes({ step, now }: StepProps<'yes'>) {
  const { Question } = useOutfit();
  return (
    <>
      <Kicker>ritueel asks</Kicker>
      <H1>Say yes to this plan.</H1>
      <Lead>Nothing is signed yet. After your yes, ritueel does what the plan says, and asks you only for cards, PINs and touches.</Lead>
      <div className="mb-1 max-w-[62ch] border-2 border-rule bg-paper px-5 py-4">
        <H2 className="mb-[.5em]">What happens when you say yes</H2>
        <ol className="list-decimal pl-[1.3em]">
          {step.covers.map((title, i) => (
            <li key={i} className="mb-[.35em]">
              <T>{title}</T>
            </li>
          ))}
        </ol>
      </div>
      {now.ask && <Question ask={now.ask} go="Yes, start" />}
    </>
  );
}
