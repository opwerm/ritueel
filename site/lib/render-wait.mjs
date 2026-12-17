// When the render check may read the page of /status/: has the page script finished? Plain Node,
// no dependency: scripts/check-render.mjs imports it, and the tests import it.
//
// "Not the snapshot" is not the same as "done". A tab that shows no status page yet (about:blank,
// or a document that is not parsed) has no state at all, so its live state reads as null, and
// null is not "snapshot". Waiting for "not the snapshot" would stop at the first poll, before the
// script has swapped anything in. So the question is "has the script finished". It always ends in
// one of two ways: the live parts are swapped in, or the snapshot stays and the note is shown.
//
// settled(state, st) is true when the check may read the page. `state` is the case: 'live', 'down'
// or 'nojs'. `st` is what the check read from the page, or null or undefined when the read gave
// nothing. With scripts off ('nojs') no script can finish, so the document must be loaded and the
// parts must be there. Any other `state` throws an Error that names it.

/** Has the page script of the case `state` finished, judging by the page state `st`? Always true or false. */
export function settled(state, st) {
  if (state !== 'live' && state !== 'down' && state !== 'nojs') {
    throw new Error(`unknown render case ${JSON.stringify(state)}, expected live, down or nojs`);
  }
  if (st === null || st === undefined) return false;
  if (st.ready !== 'complete') return false;
  if (state === 'nojs') return Array.isArray(st.parts) && st.parts.length > 0;
  return st.live === 'live' || st.note === true;
}
