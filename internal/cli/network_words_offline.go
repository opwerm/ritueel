//go:build offline

package cli

import "slices"

// keysNetworkSubs is empty in the offline build: it has no word that reaches the network.
var keysNetworkSubs []spec

// absentWord says of a command of publishing that this program does not have it; nil for other words.
func absentWord(words []string) error {
	if len(words) > 0 && words[0] == "publish" || len(words) > 1 && slices.Equal(words[:2], []string{"keys", "publish"}) {
		return UsageError{Msg: "ritueel keys publish is not in this program: it was built without the network, with the tag offline"}
	}
	return nil
}
