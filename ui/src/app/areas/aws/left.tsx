// The lines of "Left to do" about a signing key in AWS KMS: what the release workflow needs, to copy by hand, and a key
// that a run left and that is not bound. They have no button: ritueel cannot see the workflow or delete a key.
import type { AwsLeft } from '../../engine/aws';
import { Mono } from '../../ui/T';
import { TaskBox } from '../first/left';

export const WorkflowLine = ({ left }: { left: Extract<AwsLeft, { kind: 'release-workflow' }> }) => (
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

export const KeyLeftLine = ({ left }: { left: Extract<AwsLeft, { kind: 'signing-key-left' }> }) => (
  <TaskBox button={null}>
    <b>A signing key {left.key ? 'is' : 'may be'} left in your AWS account. It costs money until it is deleted.</b>
    <span className="block text-small">
      {left.key ? (
        <>
          Key: <Mono>{left.key}</Mono>
        </>
      ) : (
        <>
          Its name did not come back. Look for the description <Mono>{`a signing key of ritueel: ${left.name}`}</Mono>.
        </>
      )}
    </span>
    <span className="block text-small">
      Account <Mono>{left.account}</Mono>, Region <Mono>{left.region}</Mono>
    </span>
    <span className="block text-small">
      {left.why === 'stands' ? '“Add a signing key” on the page of your key goes on with it. Or delete it:' : 'ritueel cannot use it. Delete it:'}{' '}
      the role <Mono>{left.role}</Mono> schedules the deletion, with a waiting period of 30 days, in the AWS console under KMS or with aws kms
      schedule-key-deletion.
    </span>
  </TaskBox>
);
