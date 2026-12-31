# Prepare your cards

## Prepare your cards

A card comes from the shop with a PIN that everyone knows. Your cards need a PIN of your own. Who sets it depends on the way you work.

| Card | Job | What you need |
|---|---|---|
| Two root cards | Hold the keys that sign rarely. | New cards, YubiKey 5 with firmware 5.7.4 or newer. |
| Day-to-day card | Signs and logs in for a GPG key. | The same, one or more. Never a root card. |

- A certificate root needs the two root cards only.
- Two root cards of one person can serve a GPG key and up to three certificate roots.
- Real cards were [tested](../tested.md) with firmware 5.8.0 only, with test keys. What is new since 0.2.0 was tried on simulated cards only.

<div data-way="app">

<span data-until="next-release">Not in 0.2.0.</span>

<!-- picture: try-walk 10-pin | The app asks for the PIN of a new card. -->

**What to prepare:** new cards that still have the PIN they came with. Do not set a PIN first: the app does not take a card that has one. Think of a PIN for each card. A root card takes 6 to 8 characters. A day-to-day card takes 6 or more. Write the PINs down where you keep secrets. The app makes test keys on test cards only, so use spare cards.

**What happens:** you plug in one new card at a time. The app shows which card it becomes, and asks for its PIN.

**When it stops:** a card with too few tries left, or with a PIN of another person, is not used. ritueel cannot make a card new again. Take another new card.

</div>

<div data-way="cli">

`ritueel keys make` sets the PINs itself, so its new cards must still have the PIN they came with<span data-until="next-release">. It is not in 0.2.0</span>. The steps below are for the `apply` way, which refuses a factory PIN.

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
