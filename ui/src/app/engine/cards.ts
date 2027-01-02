// The page of one card: what the program read from it, and what it offers. Each word is the program's.

export interface CardLine {
  text: string;
  /** A line that stands out. */
  warn?: boolean;
}

export interface CardRow {
  name: string;
  text: string;
}

export type CardPinName = 'piv' | 'puk' | 'management' | 'gpg' | 'gpg-admin';

export interface CardPinRow {
  pin: CardPinName;
  name: string;
  text: string;
  test?: boolean;
  change?: boolean;
}

export type CardEmptying = 'empty' | 'gpg-on';

export interface CardPart {
  name: string;
  lines: CardLine[];
  summary?: string;
  /** Why the part cannot be emptied here. */
  why: string[];
  act?: CardEmptying;
}

export interface CardSaid {
  words: string;
  why: string[];
  /** An end that is not good, also without a reason. */
  warn?: boolean;
}

export interface CardPage {
  id: string;
  /** "" for a card without a name. */
  name: string;
  /** The last digits of its serial number. */
  number?: string;
  /** While it is set the page offers nothing, and "emptying" cannot be stopped. */
  busy?: 'reading' | 'working' | 'emptying';
  why: string[];
  about: CardRow[];
  parts: CardPart[];
  pins: CardPinRow[];
  marked?: boolean;
  markable?: boolean;
  /** A card without a name that can be given one. */
  nameable?: boolean;
  markLost?: string;
  /** A stopped plan names the card. */
  waiting?: string;
  /** What is lost, before the yes. */
  ask: CardLine[];
  askAct?: CardEmptying;
  said?: CardSaid;
}

/** What the program says of the cards that blink for a touch, or that blinked last. Each word is the program's. */
export interface BlinkView {
  of: 'pick' | 'card' | 'all';
  on?: boolean;
  /** The cards that blink. */
  waits: string[];
  /** The card that was touched. */
  found?: string;
  lines: string[];
}

/** The acts of the page. Each names the card. The yes itself is typed on the page of ritueel, never here. */
export type CardAct =
  | { do: 'blink-pick' }
  | { do: 'blink-card'; card: string }
  | { do: 'blink-all' }
  | { do: 'blink-stop' }
  | { do: 'card-page'; card: string }
  | { do: 'card-name'; card: string; name: string }
  | { do: 'card-mark'; card: string }
  | { do: 'card-unmark'; card: string }
  | { do: 'card-pin'; card: string; pin: CardPinName; change: boolean }
  | { do: 'card-empty'; card: string }
  | { do: 'card-gpg-on'; card: string }
  | { do: 'card-empty-yes'; card: string };
