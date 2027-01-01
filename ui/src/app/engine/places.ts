// Area "places": a key in a cloud key service or in a locked file, a signing key, and the GPG key for software.
import type { Place, StepBase, Thing, Want } from './types';

/** `sign-key`: a signing card makes its key, and the main key signs for it. `bind-key`: root-a signs for a signing key. */
export type PlacesRun = 'sign-key' | 'bind-key';

export type PlacesStep = StepBase &
  (
    /** The name and the release address of a project. */
    | { kind: 'project' }
    /** The cloud account of the main key. */
    | { kind: 'cloud-account' }
    /** The cloud account of a signing key. `own`: it is not the account of the main key. */
    | { kind: 'sign-account'; key: string; own: boolean }
    /**
     * ritueel or the cloud service does something by itself with the key `thing`: it makes a main key, locks an old key as the
     * main key, makes a signing key, or signs with the main key for the signing key `binds`.
     */
    | { kind: 'make-key'; which: 'main' | 'old' | 'sign' | 'bind'; thing: Thing; binds?: string; signer?: string }
    /** What the workflow of the person needs to use a signing key. */
    | { kind: 'use-key'; key: Thing; own: boolean }
    /** The one file with the public keys of a project, that the person publishes (Now.keyring). */
    | { kind: 'keyring' }
  );

export type PlacesAct =
  | { do: 'project'; name: string; address: string }
  /** The person looked at the account of now, and it is the right one. */
  | { do: 'account-yes' }
  | { do: 'account-other' }
  | { do: 'use-read' }
  | { do: 'keyring-place' }
  | { do: 'keyring-save' };

/** The keyring file of a project. `prints` are the fingerprints of the main keys. */
export interface Keyring {
  project: string;
  address: string;
  /** Where the file will be saved, or is saved. */
  savedIn: string;
  file: string;
  prints: { name: string; text: string }[];
}

export type PlacesLeft = never;
export type PlacesAsk = never;

/** A cloud account, as ritueel sees it. It reads names and not the rules of a role: those the person checks. */
export interface CloudAccount {
  name: string;
  number: string;
  /** Which key service, and where. */
  service?: string;
  /** The role that may make a key, and the role that may sign. */
  makes: string;
  signs: string;
  /** ritueel proposes this account: the person is signed in to it on this computer. */
  proposed?: boolean;
  /** For a signing key: the one workflow that may take the role. */
  only?: string;
  /** For a signing key while the main key is in the cloud too: whether both are in this account. */
  withMain?: boolean;
}

/** What a workflow needs: where the signing key is (nothing for a card), and the name of the public key file. */
export interface KeyUse {
  at?: string;
  publicKey: string;
}

/** Where the signing key of a software key lives. Nothing chosen means: in the cloud. */
export const signPlaceOf = (want: Want): Place => want.signPlace ?? 'cloud';
/** Only when both keys are in the cloud can they share an account. ritueel proposes two. */
export const twoAccounts = (want: Want): boolean => want.sharedAccount !== true;
