# Prepare your cards

## Prepare your cards

A card comes from the shop with a PIN that everyone knows. Set your own PIN first. ritueel refuses a factory PIN.

| Card | Job | What you need |
|---|---|---|
| Two root cards | Hold the keys that sign rarely. | New cards, YubiKey 5 with firmware 5.7.4 or newer. |
| Day-to-day card | Signs and logs in for a GPG key. | The same, one or more. Never a root card. |

- A certificate root needs the two root cards only.
- Two root cards of one person can serve a GPG key and up to three certificate roots.
- Real cards were [tested](../tested.md) with firmware 5.8.0 only, with test keys.

<div data-way="app">

<!-- picture: try-walk 10-pin | The app asks for the PIN of a new card. -->

**What to prepare:** the new cards, and a PIN for each. A root card takes 6 to 8 characters. A day-to-day card takes 6 or more. Write the PINs down where you keep secrets.

**What happens:** you plug in one new card at a time. The app shows which card it becomes, and asks for its PIN.

</div>

<div data-way="cli">

You need `ykman`, the tool of the card maker, on your computer. Stop other programs that hold the card: `gpgconf --kill scdaemon`.

1. **Look at the card.** You see its serial number and firmware. A new card also shows `WARNING: Using default PIN!`

   ```sh
   ykman list
   ykman piv info
   ```

2. **Root card: set your PIN.** It asks for the old PIN, then the new one. Leave the PUK and the management key: ritueel replaces them.

   ```sh
   ykman piv access change-pin
   ```

3. **Root card: switch the one-time password off.** A touch could type characters into a question.

   ```sh
   ykman config usb --disable OTP
   ```

4. **Day-to-day card: set your user PIN.** Leave the Admin PIN: ritueel replaces it.

   ```sh
   ykman openpgp access change-pin
   ```

5. **Note each serial number.** The card files need it.

Three wrong PINs block a card. Do not guess.

</div>
