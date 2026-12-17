// The time of a build of the site, as the status page prints it. Plain Node, no dependency:
// src/lib-status.ts imports it, and the tests import it.
//
// builtAt() returns a UTC time with seconds and no milliseconds, such as 2026-01-02T03:04:05Z.
// It is the clock, unless the setting SITE_BUILT_AT holds a time.
//
// The setting exists so that two builds of the same site, made a few seconds apart, can come out
// the same. Then a comparison of the built output can say "identical". The real deploy does not
// set it, so the live status page shows the real time of its build.
//
// A wrong value fails the build with an error. It never falls back to the clock, because that
// would hide the mistake and make the comparison differ again.

const FORM = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** An ISO time without its milliseconds: 2026-01-02T03:04:05.678Z -> 2026-01-02T03:04:05Z. */
const withoutMilliseconds = (date) => date.toISOString().replace(/\.\d{3}Z$/, 'Z');

/** Is `value` of the form YYYY-MM-DDTHH:MM:SSZ and a real time? Month 13 is not a Date at all; 02-30 rolls over. */
function isRealTime(value) {
  if (typeof value !== 'string' || !FORM.test(value)) return false;
  const date = new Date(value);
  return !Number.isNaN(date.getTime()) && withoutMilliseconds(date) === value;
}

/**
 * The time of this build, as YYYY-MM-DDTHH:MM:SSZ (UTC). It is `env.SITE_BUILT_AT` when that is
 * set, and `now()` when it is unset or empty; `now` is not called for a set value. A set value must
 * have that form and be a real time (2026-02-30 and month 13 are refused), or this throws an Error
 * that starts with SITE_BUILT_AT.
 */
export function builtAt(env = process.env, now = () => new Date()) {
  const value = env.SITE_BUILT_AT;
  if (value === undefined || value === '') return withoutMilliseconds(now());
  if (!isRealTime(value)) {
    throw new Error(
      `SITE_BUILT_AT is ${JSON.stringify(value)}, which is not a UTC time of the form YYYY-MM-DDTHH:MM:SSZ, for example 2026-01-02T03:04:05Z`,
    );
  }
  return value;
}
