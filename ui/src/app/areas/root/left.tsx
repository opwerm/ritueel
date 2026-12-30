import { useEngine } from '../../engine/context';
import type { Left } from '../../engine/types';
import { Button, OutLink } from '../../ui/bits';
import { T } from '../../ui/T';
import { TaskBox } from '../first/left';

export function InstallLine({ left }: { left: Extract<Left, { kind: 'install-root' }> }) {
  const engine = useEngine();
  return (
    <TaskBox
      button={
        <Button tone="main" small onClick={() => void engine.act({ do: 'root-installed', root: left.root })}>
          It is done
        </Button>
      }
    >
      <b>{left.renewed ? 'Install the new root certificate on your machines, before the old one ends:' : 'Install the root certificate on your machines:'}</b> <T>{`“${left.root}”.`}</T>{' '}
      <span className="block text-small text-dim">
        ritueel cannot see which machines have it. How: <OutLink to={{ page: 'learn', slug: 'chain-private-pki' }} />
      </span>
    </TaskBox>
  );
}
