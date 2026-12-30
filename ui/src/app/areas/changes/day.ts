// The day on which an old key ends, as a person types it.
import type { Day } from '../../engine/changes';

export const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export interface TypedDay {
  day: string;
  month: string;
  year: string;
}
export type DayProblem = { field: keyof TypedDay; text: string };

const number = ({ year, month, day }: Day) => year * 10_000 + month * 100 + day;

/** The day, or what is wrong with it and in which field. */
export function readDay(typed: TypedDay, today: Day): Day | DayProblem {
  const said = typed.day.trim();
  const day = /^\d{1,2}$/.test(said) ? Number(said) : 0;
  const month = Number(typed.month);
  const year = Number(typed.year);
  if (day < 1 || day > 31 || !month || !year) return { field: day < 1 || day > 31 ? 'day' : month ? 'year' : 'month', text: 'Give the day, the month and the year.' };
  if (new Date(Date.UTC(year, month - 1, day)).getUTCMonth() !== month - 1) return { field: 'day', text: `${MONTHS[month - 1]} ${year} has no day ${day}.` };
  if (number({ year, month, day }) <= number(today)) return { field: 'day', text: 'Choose a day after today.' };
  return { year, month, day };
}
