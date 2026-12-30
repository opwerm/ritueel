// The line of "Left to do" about a public key: why its page needs a look. With several owners it names the owner.
import type { PublishLeft } from '../../engine/publish';
import { to } from '../../lib/route';
import { GoTo } from '../../ui/bits';
import { T } from '../../ui/T';
import { TaskBox } from '../first/left';

const WHY: Record<PublishLeft['why'], (server: string) => string> = {
  new: () => 'Your public key is published. See where others find it.',
  changed: () => 'Your public key changed. See where others find it.',
  servers: () => 'Not every key server has your newest public key.',
  silent: (server) => `${server} gave no answer. ritueel does not know whether your key is there.`,
  nowhere: () => 'Your public key is on no key server. Nobody can find it there yet.',
  github: () => 'GitHub does not have your newest key.',
  mail: (server) => `${server} waits for your click in its mail. Until then nobody finds your address there.`,
};

export function PublishLine({ left: { key, why, owner, server = '' } }: { left: PublishLeft }) {
  const [who = '', tile = ''] = key.split('/');
  return (
    <>
      {owner && (
        <p className="mt-3.5 mb-1 text-label font-semibold tracking-[.02em] text-dim">
          <T>{owner}</T>
        </p>
      )}
      <TaskBox
        button={
          <GoTo tone="main" small to={to.area('publish', who, tile, 'home')}>
            Open Publish
          </GoTo>
        }
      >
        {WHY[why](server)}
      </TaskBox>
    </>
  );
}
