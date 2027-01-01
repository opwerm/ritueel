// Choosing a folder or a file. A browser gives no path of a file that is chosen there, so ritueel lists the names itself
// (internal/places) and the page draws them. The page never makes up a path: it sends back a place exactly as ritueel
// listed it, and names that ritueel listed.

/** What is chosen. An old key and a request are files, everything else is a folder. */
export type ChooseKind = 'old-key' | 'backup-place' | 'keys-folder' | 'certificate-place' | 'request' | 'answer-place' | 'end-place' | 'keyring-place';

export type PlaceKind = 'stick' | 'disk' | 'desktop' | 'documents' | 'downloads' | 'home';

/** Where a choice begins: places.Place as JSON. */
export interface ChoosePlace {
  kind: PlaceKind;
  /** The last part of the path. For a stick it is the name that the person gave to it. */
  name: string;
  path: string;
}

export interface ChooseEntry {
  name: string;
  folder: boolean;
}

/** The folder that the person looks at: places.Listing as JSON, with where it is. */
export interface ChooseFolder {
  /** The `path` of one of the places. */
  place: string;
  /** The folders from the place to this one. None: the place itself. */
  names: string[];
  /** The folders and then the files, in the order of ritueel. */
  entries: ChooseEntry[];
  /** How many names are there and cannot be chosen: links, devices, names that a page cannot show. */
  notShown: number;
  /** The folder has more names than one list may have. */
  more: boolean;
}

export interface ChooseView {
  kind: ChooseKind;
  /** For a "backup-place": the first or the second copy, from 1. */
  nth?: number;
  /** The places that are there now, in the order of ritueel. */
  places: ChoosePlace[];
  /** Without it the places are shown. */
  folder?: ChooseFolder;
  /**
   * The last press did not work. "gone": the place or the folder is not there any more, so there is no `folder`. "closed":
   * that folder may not be opened, and `folder` is still the one before. "same": it is the other place already.
   */
  why?: 'gone' | 'closed' | 'same';
  /** Names of files that were dropped on the page and could not be told apart by their names. */
  dropped?: string[];
  /** One more line, for "Try it". */
  hint?: string;
}

export type ChooseAct =
  /** To the list of places, which ritueel looks up anew. */
  | { do: 'choose-places' }
  | { do: 'choose-open'; place: string; names: string[] }
  /** A folder: the names to it. A file: the names to it, and its own name last. */
  | { do: 'choose-use'; place: string; names: string[] }
  /** Leave without a choice. */
  | { do: 'choose-back' };
