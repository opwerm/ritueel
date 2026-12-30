import type { Left } from '../../engine/types';
import { to } from '../../lib/route';
import { GoTo } from '../../ui/bits';
import { Mono } from '../../ui/T';
import { TaskBox } from '../first/left';

export const UseLine = ({ left }: { left: Extract<Left, { kind: 'use-card' }> }) => (
  <TaskBox
    button={
      <GoTo tone="main" small to={to.area('use', left.card)}>
        Show me how
      </GoTo>
    }
  >
    <b>
      Use <Mono>{left.card}</Mono> on this computer:
    </b>{' '}
    for git, for SSH.
  </TaskBox>
);
