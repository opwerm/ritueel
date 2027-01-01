// The line of "Left to do" about a new signing key in AWS KMS: what the release workflow needs, to copy by hand. It has no
// button: ritueel cannot see the workflow.
import type { AwsLeft } from '../../engine/aws';
import { Mono } from '../../ui/T';
import { TaskBox } from '../first/left';

export const WorkflowLine = ({ left }: { left: AwsLeft }) => (
  <TaskBox button={null}>
    <b>Put these into your release workflow:</b>
    <span className="block text-small">
      Key: <Mono>{left.key}</Mono>
    </span>
    <span className="block text-small">
      Region: <Mono>{left.region}</Mono>
    </span>
    <span className="block text-small">
      Signing role: <Mono>{left.role}</Mono>
    </span>
  </TaskBox>
);
