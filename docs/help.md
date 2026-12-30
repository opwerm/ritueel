# Help codes

When a step cannot go on, the app of ritueel first says what is unchanged, then what to do, and then a short code. This page has one entry for each code.

The app is not built yet. You can meet these codes in [Try it](/try/), with made-up cards. The commands of ritueel 0.2.0 show no codes.

## touch-late

**The touch came too late.** A card waits about 15 seconds for a touch.

- **What is unchanged:** nothing is lost, and nothing that is published has changed. The steps that are done stay done.
- **What to do:** go on with the same step. It starts again from its first touch. Touch the card that blinks, on its round contact.

## card-unplugged

**A card was unplugged** while ritueel needed it. The app names the card.

- **What is unchanged:** nothing is lost, and nothing that is published has changed. The steps that are done stay done.
- **What to do:** plug the same card in again, and go on with the same step. It starts again from its first touch.

## fingerprint-differs

**The fingerprints differ. Nothing is signed.** The request file is not from the key that the service showed you.

- **What is unchanged:** your root signed nothing, and nothing is published.
- **What to do:** do not use this file. End this plan. Make a new request on the service, and bring it here yourself. Compare the fingerprints again.

If they differ again, find out who can change the file on its way to you, before you sign anything.
