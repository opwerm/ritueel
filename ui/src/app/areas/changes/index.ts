// Area "changes": the sheet of a key ("key") and of a card ("card"), lost or stolen, add, renew, a new key, the end of an old
// one, practise ("practise"), files and settings ("files"), taking a folder off the list ("folder-off"), opening keys that were made before ("open"), and the plan before a
// root signs an intermediate ("sign"). Its steps: engine/changes.ts. Its part of the made-up engine: try/parts/changes.ts. A new
// root certificate is taken on the page of the area "root", which also has the steps of an intermediate.
import { area } from '../area';
import { CardPage } from './CardPage';
import { KeyPage } from './KeyPage';
import { BehindLine, DayLine, DueLine, EndReplacedLine, LoginLine, NoDayCardLine, PublishEndedLine, SoonLine, StoppedLine } from './left';
import { AddPage, FilesPage, FolderOffPage, FoundPage, OpenPage, PractisePage } from './pages';
import { RUNS } from './runs';
import { SignPage } from './Sign';
import { ByItself, CardBack, EndKey, NewCardNow, OldCards, OverlapDay } from './steps';

export const changes = area({
  steps: { 'new-card-now': NewCardNow, 'card-back': CardBack, 'old-cards': OldCards, 'by-itself': ByItself, 'end-key': EndKey, 'overlap-day': OverlapDay },
  runs: RUNS,
  pages: { key: KeyPage, card: CardPage, add: AddPage, practise: PractisePage, files: FilesPage, open: OpenPage, sign: SignPage, found: FoundPage, 'folder-off': FolderOffPage },
  left: { 'old-key-day': DayLine, 'old-key-due': DueLine, 'no-day-card': NoDayCardLine, 'old-login': LoginLine, 'card-behind': BehindLine, 'service-soon': SoonLine, 'publish-ended': PublishEndedLine, 'end-stopped': StoppedLine, 'end-replaced': EndReplacedLine },
});
