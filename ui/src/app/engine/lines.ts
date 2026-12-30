// The list of a step with touches: what the cards and the computer do in it, in that order. The engine gives codes, names and
// numbers. The words are in lines/words.ts, so the list of the real program and the one of "Try it" say the same.

/** The codes that the program has (internal/ceremony/events.go), as they are there. */
type ProgramCode =
  | 'check-management-key'
  | 'delete-half-born-key'
  | 'write-placeholder'
  | 'make-key'
  | 'seal-card-secrets'
  | 'set-puk'
  | 'set-management-key'
  | 'otp-off'
  | 'make-subkey'
  | 'make-encryption-key'
  | 'seal-backup'
  | 'sign-own-names'
  | 'sign-end-notices'
  | 'sign-own-certificate'
  | 'sign-root-list'
  | 'certify-key'
  | 'renew-certification'
  | 'confirm-subkey'
  | 'extend-key'
  | 'bind-subkey'
  | 'bind-encryption-key'
  | 'renew-subkey'
  | 'renew-encryption-key'
  | 'revoke-subkey'
  | 'unlock-pin'
  | 'read-keys';

/** Codes that the program does not have yet: a new day-to-day card, the certificate of a service, and the end of a main or a root key. */
type AppCode = 'set-up-card' | 'sign-certificate' | 'end-key';

export type LineCode = ProgramCode | AppCode;

export interface TouchLine {
  code: LineCode;
  /** The card that does the work and that is touched for it. Empty for work without a card, for example of a key in the cloud. */
  card: string;
  /** The main or root key that the line makes, or that signs. Empty while a card gets no key. */
  key: string;
  /**
   * What the line is about beside the key: the name of another key or of a service, or which key of a day-to-day card
   * ("sign", "login", "mail"). Empty for all keys of that card at once.
   */
  subject?: string;
  /** How many touches the line takes. 0 is a line without a touch, which the person waits for too. */
  touches: number;
  /** How many of them are done. */
  done: number;
  finished: boolean;
  /** The line was finished before the step stopped. It is done once more. */
  again?: boolean;
}
