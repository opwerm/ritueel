//go:build !offline

package cli

// keysNetworkSubs are the words below keys that reach the network. The offline build has none of them (record 0011, rule 3): the
// tag offline leaves out this file, the files of the words and the client.
var keysNetworkSubs = []spec{publishSpec}

// absentWord is the usage error of a word that looks like a command of publishing and is none; nil for other words. The word
// publish alone was never released: the command is below keys (record 0022, rule 3).
func absentWord(words []string) error {
	if len(words) > 0 && words[0] == "publish" {
		return UsageError{Msg: "publish is not a command: it is ritueel keys publish"}
	}
	return nil
}
