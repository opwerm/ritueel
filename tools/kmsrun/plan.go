package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// maxKeys is the most keys that the run may have made, each counted once with its replica. Keys that wait for their
// deletion count.
const maxKeys = 6

// call is what a step asks of the service that changes something, or that signs. The reads are not listed.
type call struct {
	role, action string
	n            int
	// refused is how many of them have to be refused.
	refused int
}

// step is one part of the run. A step that was done is not done again.
type step struct {
	name, words string
	// keys are the keys that it makes, and replicas those of them that get a replica.
	keys, replicas int
	calls          []call
	do             func(r *runner, ctx context.Context) error
}

// steps are the steps of a run in their order. A test holds the calls to what a run does.
var steps = []step{
	{
		name: "probe", keys: 1, replicas: 1, do: (*runner).probe,
		words: "makes one key whose replica is made by the break-glass role, runs the nine checks of the ceremony role on it, and asks for what the key policy has to refuse",
		calls: []call{
			{"admin", "CreateKey", 1, 0}, {"break-glass", "ReplicateKey", 1, 0}, {"admin", "PutKeyPolicy", 2, 0},
			{"ceremony", "Sign", 4, 3}, {"admin", "Sign", 1, 1}, {"reader", "Sign", 1, 1}, {"break-glass", "Sign", 1, 1}, {"deletion", "Sign", 1, 1},
			{"admin", "ReplicateKey", 1, 1}, {"ceremony", "ReplicateKey", 1, 1}, {"ceremony", "PutKeyPolicy", 1, 1},
			{"ceremony", "ScheduleKeyDeletion", 1, 1}, {"admin", "ScheduleKeyDeletion", 1, 1},
		},
	},
	{
		name: "birth", keys: 2, replicas: 2, do: (*runner).birth,
		words: "ritueel new --test-root, ritueel apply --plan-only, ritueel apply: the two keys of a test root, with their replicas",
		calls: []call{{"admin", "CreateKey", 2, 0}, {"admin", "ReplicateKey", 2, 0}, {"admin", "PutKeyPolicy", 2, 0}, {"ceremony", "Sign", 6, 0}},
	},
	{
		name: "signing key", keys: 1, do: (*runner).signingKey,
		words: "makes one single key, for a release file and for the request of a service",
		calls: []call{{"admin", "CreateKey", 1, 0}},
	},
	{
		name: "request with a proof", do: (*runner).proof,
		words: "the single key signs a request; ritueel check request; ritueel apply: the root signs an intermediate, and two answer files stand",
		calls: []call{{"ceremony", "Sign", 6, 0}},
	},
	{
		name: "plain request", do: (*runner).plain,
		words: "ritueel apply with a folder that takes no file: it has to stop before the first signature; then ritueel apply again, and one answer file stands",
		calls: []call{{"ceremony", "Sign", 5, 0}},
	},
	{
		name: "release", do: (*runner).release,
		words: "ritueel sign release with the single key, below a main key that the script makes in memory",
		calls: []call{{"ceremony", "Sign", 2, 0}},
	},
	{
		name: "renewal", do: (*runner).renewal,
		words: "the yearly renewal on a copy of the bundle, inside this script and not with the program file, because its clock has to stand ten months ahead",
		calls: []call{{"ceremony", "Sign", 4, 0}},
	},
}

// cleanCalls are the calls of the clean-up of a whole run.
func cleanCalls() []call {
	keys, replicas := need(nil)
	return []call{{"admin", "PutKeyPolicy", keys + replicas, 0}, {"deletion", "ScheduleKeyDeletion", keys + replicas, 0}, {"ceremony", "Sign", 1, 1}}
}

// need is how many keys and replicas the steps make that are not done.
func need(done []string) (keys, replicas int) {
	for _, s := range steps {
		if !slices.Contains(done, s.name) {
			keys, replicas = keys+s.keys, replicas+s.replicas
		}
	}
	return keys, replicas
}

func (c call) String() string {
	out := fmt.Sprintf("%2d  %-20s %s role", c.n, c.action, c.role)
	switch {
	case c.refused == c.n:
		out += ", has to be refused"
	case c.refused > 0:
		out += fmt.Sprintf(", %d have to be refused", c.refused)
	}
	return out
}

// dryRun prints what a run does. It asks nothing of the service and starts no program.
func dryRun(s *settings, say func(string, ...any)) {
	say("dry run: no call is made, no program is started and nothing is written")
	say("primary keys in %s, replicas in %s, every key with the tag ritueel-test=true", s.cloud.Region, s.cloud.ReplicaRegion)
	say("")
	say("first: whose session each of the five profiles is (GetCallerIdentity), then the test keys of the account in both Regions (ListKeys, ListResourceTags, DescribeKey)")
	print := func(title, words string, calls []call) {
		say("")
		say("%s: %s", title, words)
		for _, c := range calls {
			say("  %s", c)
		}
	}
	for i, x := range steps {
		print(fmt.Sprintf("%d. %s", i+1, x.name), x.words, x.calls)
	}
	print(fmt.Sprintf("%d. clean-up", len(steps)+1),
		fmt.Sprintf("gives each key and each replica back to the account, reads both policies back, schedules each deletion with a wait of %d days, reads the states, and prints the list", s.days()),
		cleanCalls())
	keys, replicas := need(nil)
	mails := 0
	for _, x := range append(slices.Clone(steps), step{calls: cleanCalls()}) {
		for _, c := range x.calls {
			if c.action == "PutKeyPolicy" || c.action == "ScheduleKeyDeletion" {
				mails += c.n
			}
		}
	}
	say("")
	say("keys: %d, with %d replicas; the limit is %d keys, so %d are left for a step that has to be done again", keys, replicas, maxKeys, maxKeys-keys)
	say("calls that change a key policy or schedule a deletion, which an account may report by mail: %d", mails)
	say("cost: AWS asks USD 1 a month for each key and for each replica, by the hour, so about one US cent an hour for these %d; nothing while they wait for deletion", keys+replicas)
	if replicas > 0 {
		say("a key with a replica is gone after %d days at the earliest: AWS starts its wait when its replica is gone", 2*s.days())
	}
	say("")
	say("nothing was asked and nothing was made. The real run is: %s", strings.Join([]string{"kmsrun", "-env", "FILE", "-yes", "run"}, " "))
}
