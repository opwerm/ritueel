# 0038 — A person picks among several new cards, and gives each one a look

**Status:** Accepted
**Date:** 2027-01-02

## Decision

1. Several new cards may be plugged in at once. The app and the terminal show them in a list, and the person picks the one of the step with a click. Later they can also pick it with a touch of the card itself, while the cards blink. Nothing is written to a card by the pick, and a pick is never the yes to a write. When one new card is plugged in, it is taken as before.
2. From the pick on, ritueel holds the whole serial number of the card, never its place or its port. When the card is taken out, or another card takes its port, the step says so and goes back to the list. It never goes on with another card.
3. A card that cannot take the key of the step is listed with the reason and cannot be picked. The reason follows from what the card says it can do over USB: a root card needs the PIV part, a day-to-day card the OpenPGP part. A key that holds passkeys only is such a card, and does not count as a new card.
4. The window shows the last four digits of the serial number and the firmware of a card that is plugged in: in the list, on the page of the look and beside the drawing of the computer. Two cards with the same last four digits show more digits. The digits stand in no terminal text, no error, no saved plan, no log and no file. This amends the rule of the app that no serial number stands in what the page gets.
5. A terminal tells cards apart by their look, the person's words, their size and plug and their firmware. When two are still alike, it asks the person to unplug one.
6. A person may say how a card looks: the name of a cover, and up to 30 characters of their own. The list of owners keeps both for the serial number, as the members `look` and `note` of a card. This amends rule 2 of [record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md).
7. The look is a help for the person and no proof. Nothing is decided by it, and no bundle, record or plan holds it. A name is shown with it, such as "root-a (Polka Green)". When the list is built again, the looks do not come back (rule 12 of record 0020).
8. The drawings of the covers are our own. ritueel shows no picture and no logo of a maker, loads nothing from a maker's shop and says that it is not connected with it.

## Why

- A person with two root cards and a day-to-day card often has all of them in one hub. "Unplug all but one" is easy to get wrong.
- Cards of one model look the same to a program. A person tells them apart by what is on them and by the number printed on them.
- A wrong card is set up for good. So the program holds the card by its serial number, and asks the person before it writes.

## What it costs

- A part of a serial number reaches the page, and a person may take a picture of the window.
- Two more members of the list of owners. A version of ritueel that does not know them calls the list damaged.
- A look can be wrong: a cover can be taken off one card and put on another.

## Roads not taken

- **Take the card that was plugged in last.** The order of the ports says nothing that a person can see.
- **Pick by touch only.** The surest way to know a card, but not every card can blink for it, and a person may not reach the card.
- **Keep the look on the card.** It would be a write to the card before the yes.
- **Pictures of the maker.** They are not ours to use.

## Not yet proven or only proposed

- **Not yet proven.** All of this record on real cards; it was tried with simulated cards only ([#307](https://github.com/opwerm/ritueel/issues/307)).
- **Not yet proven.** The pick by a touch. It is not built ([#307](https://github.com/opwerm/ritueel/issues/307)).
- **Not yet proven.** What a key that holds passkeys only answers when it gives no serial number: ritueel does not list such a key ([#307](https://github.com/opwerm/ritueel/issues/307)).
