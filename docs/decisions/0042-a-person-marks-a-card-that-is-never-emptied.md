# 0042 — A person marks a card that is never emptied

**Status:** Accepted
**Date:** 2027-01-02

## Decision

1. A person can mark a card in their own list with "Never empty this card". The mark belongs to the serial number, so a card without a name can have it too. This adds to rule 2 of [record 0020](0020-a-list-of-owners-and-cards-in-the-persons-own-folder.md).
2. ritueel empties no part of a marked card. It says so before every other check, and says where the mark is taken away. This adds to rule 9 of [record 0037](0037-ritueel-shows-one-card-and-empties-a-part-of-it.md).
3. ritueel never offers a marked card as a new card, because setting a card up changes its PINs.
4. A marked card is used as before: it signs, it renews, and a plan can name it.
5. Setting the mark needs no yes. Taking it away needs the typed name of the card, or its role when it has no name. The page that empties a card cannot take the mark away.
6. When the list cannot be read, no card is emptied. When the list was built again, its marks are gone: ritueel says so, and asks the person to set them again.
7. In the list the mark is the member `never_empty`. It is `true` or absent.

## Why

- Other programs keep keys on the same cards. ritueel sees such a key and does not know whose it is. The person knows, and can say it once, on a quiet day.
- A question at the moment of emptying is answered in a hurry. A mark that was set before is not.

## What it costs

- The mark protects in ritueel only. The maker's tool and every other program can still empty the card.
- The mark is not on the card. A new computer, or a list that was lost, does not know it.

## Roads not taken

- **Write the mark on the card.** It would go with the card to each computer, but it takes a place that another program may use, and no other program would obey it.
- **Mark each card with an unknown key by itself.** Nothing to remember, but the card of a program that is long gone could never be used again, which [record 0037](0037-ritueel-shows-one-card-and-empties-a-part-of-it.md) already refused.
- **Let the yes to emptying also take the mark away.** One step less, and the mark would stop nobody.

## Not yet proven or only proposed

None.
