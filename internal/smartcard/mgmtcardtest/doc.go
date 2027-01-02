// Package mgmtcardtest is TEST-ONLY support: a model, in software, of the management application of a
// YubiKey 5, for the tests of package mgmtapp and of the reader under it. No program imports it, and a
// program that links it panics at its start (guard.go). It opens no device, and its serial number is made up.
//
// # What it models
//
// The selection of the application, the read of a page of the device information, and the write of the
// enabled applications with the restart object. Anything else is refused and logged.
//
// # What is assumed
//
// Each line is something that only a real card can confirm.
//
//	A1  The answer to the selection is a text with the firmware version.
//	A2  A write is one length byte and then the objects 0C, 03 and 0E, each at most once.
//	A3  A card with a configuration lock refuses a write without the code, with 6982.
//	A4  A write with the restart object is answered with 9000, and the card leaves the bus after the answer.
//	A5  A write without the restart object takes effect at once.
//	A6  A card without a serial number leaves the object 02 out.
//	A7  A card that is not of the FIPS series and has no reset blocked gives the objects 14, 15 and 18 with zero.
//	    Nobody has looked at it on a real card, so only [Options.SaysAll] makes such a card.
package mgmtcardtest
