// Package app is the program behind the app page: it leads one sitting, in which a person with cards in the hand reaches one
// goal. [Sitting] is the window.Program of the app, which the command `ritueel app` opens the window with (package appcmd).
//
// # What it does itself, and what it asks others
//
// The package holds no rule about keys. It writes wanted files, asks package next which ceremony that makes, asks the person
// all questions of that ceremony before its first touch, runs it, and shows what the run tells as the list of touches. Then it
// asks package next again. The bundle says what is done. A plan file helps only to find the goal again after a restart, and is
// never a yes.
//
// The state for the page ([View]) has the JSON form of ui/src/app/engine/types.ts. That file is the truth. Whole states stand
// in testdata/app-views, and a test makes them.
//
// # A goal is one file
//
// A goal is something that a person wants to have, such as "your own GPG key on cards" (goal_gpg.go). To add one:
//
//  1. Make a file goal_NAME.go with a type that is a [Goal]: its ID, Read, which takes the wish of the page or says that the wish
//     is not for this goal, and Resume, which takes the plan file of a goal that stopped. Both give a [Job].
//  2. Give the job its two methods. Preview returns the plan for the page and changes nothing. Outline returns the words of the goal
//     and its steps in their order, each one a [Work].
//  3. Add the type to the list goals in goal.go.
//
// No other file changes for that, unless the page has a kind of step or an act that this package does not know: then view.go gets
// a type for the step, and act.go the word.
//
// A Work has three members. View is what the page shows. Done says from [Facts] that the bundle proves the step; nil is a step that
// leaves no trace. Do does the step and returns when it is finished. Do is straight code on the goroutine of the goal, with a
// [Leader]: Until and Form wait for the person or for a card, NewCard prepares a card that is new, and Ceremony runs the ceremony
// that the wanted files of the step make.
//
// The Leader does the steps one after the other. After a stop or a restart it asks for the Outline again and begins behind the last
// step that is proven, so a goal keeps no state of its own. What lives only in one try, such as the two places for files, must be asked
// again: Outline adds a step for it when the Facts say that it is still needed.
//
// A variant of a goal is a branch in its Outline and not a goal of its own. The birth of a GPG key without an old key is one: in
// goal_gpg.go it takes the place of the steps "open your old key" and "adopt it", and everything after them is the same.
//
// # The rules that hold for every goal
//
//   - A stop is always possible. Between two ceremonies it costs nothing. In a ceremony it leaves an open attempt, which the next
//     try closes with a question of its own.
//   - A card is known by its serial number and shown by its name. The order in which cards are plugged in means nothing. A
//     ceremony can open only the cards that its plan names, whatever a driver is asked for, and a card that nobody called new
//     is never written.
//   - A root card that is no test card is refused ([Config].RealRootCards), when it is chosen and again before a run opens it.
//   - A PIN is asked for one ceremony and wiped with it. The one passphrase of the owner is held until the plan ends or stops
//     (record 0026), in the memory that the program protects. The passphrase of the locked old key is another one, and is not held after its ceremony.
//   - No secret, no serial number and no path stands in a View, in an error or in the plan file. Two exceptions are made for the
//     person's own screen. The page that chooses a folder or a file (choose.go) has the paths of the places, and sends one of them
//     back. A card that is plugged in has the last digits of its serial number in the View (cards.go, lastDigits), so that a person
//     tells two equal cards apart; they stand in no error, plan, log or file.
package app
