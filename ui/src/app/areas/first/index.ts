// Area "first": the first keys on cards, and the steps that every goal shares (a new card, the yes, touches, the files).
import { area } from '../area';
import { Choices } from './Choices';
import { EndPlaces, Files } from './Files';
import { CalendarLine, PlaceLine } from './left';
import { NewCard } from './NewCard';
import { OldKey } from './OldKey';
import { Passphrase } from './Passphrase';
import { RUNS } from './runs';
import { Touch } from './Touch';
import { Who } from './Who';
import { Yes } from './Yes';

export const first = area({
  steps: { 'old-key': OldKey, who: Who, passphrase: Passphrase, 'new-card': NewCard, 'end-places': EndPlaces, yes: Yes, touch: Touch, files: Files },
  runs: RUNS,
  left: { 'card-place': PlaceLine, calendar: CalendarLine },
  choices: { gpg: Choices },
});
