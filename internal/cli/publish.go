//go:build !offline

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/personalstate"
	"ritueel.id/ritueel/internal/publish"
	"ritueel.id/ritueel/internal/publish/statekeys"
	"ritueel.id/ritueel/internal/wanted"
)

// The names of the flags of publish.
const (
	flagLook      = "look"
	flagLeaveOut  = "leave-out"
	flagKey       = "key"
	flagNewMail   = "new-mail"
	flagSave      = "save"
	flagGitHub    = "github"
	flagOlder     = "older"
	flagServers   = "servers"
	flagAddServer = "add-server"
	flagTakeOff   = "take-off"
	flagFindOlder = "find-older"
	flagNotMine   = "not-mine"
	// flagForApp makes the run the publish process of `ritueel app`. It is hidden: a person has no use for it.
	flagForApp = "for-app"
)

// answerFlags are what a person says about a key that was found, each with its flag.
var answerFlags = []struct {
	flag string
	say  publish.Say
}{{flagUnused, publish.SayUnused}, {flagLost, publish.SayLost}, {flagMine, publish.SayMine}, {flagNotMine, publish.SayNotMine}}

// The reasons of a refusal of publish.
const (
	// ReasonNoPublicKey is a bundle that holds no public key yet.
	ReasonNoPublicKey = "no-public-key"
	// ReasonBundleState is a bundle whose history or files do not hold, so its public key is not sure.
	ReasonBundleState = "bundle-state"
	// ReasonBundleSettings is a ritueel.yaml that is not there or cannot be read, so it is not known whether the bundle names
	// servers of its own.
	ReasonBundleSettings = "bundle-settings"
	// ReasonOpenCeremony is a bundle with an attempt that nothing settles.
	ReasonOpenCeremony = "unfinished-ceremony"
	// ReasonTestKey is a test key: it is never sent.
	ReasonTestKey = "test-key"
	// ReasonServerList is an own list of servers that cannot be used.
	ReasonServerList = "server-list"
	// ReasonServerSilent and ReasonNoKeyServer are a server that is not put on the list.
	ReasonServerSilent = "server-silent"
	ReasonNoKeyServer  = "no-key-server"
	// ReasonFileExists and ReasonInBundle are a file that --save does not write.
	ReasonFileExists = "file-exists"
	ReasonInBundle   = "in-bundle"
)

// WarnNoAnswer is the warning of a run in which it is not known what some server has.
const WarnNoAnswer = "no-answer"

// WarnKeyNotYours is the warning of a run in which a copy has a day-to-day key that the public key of the bundle lacks.
const WarnKeyNotYours = "key-only-there"

// publishSpec is the word publish: a process of its own that opens no card and no key file and asks for no PIN and no
// passphrase (record 0021, rule 1).
var publishSpec = spec{
	name:  "publish",
	usage: "show what the key servers have of your public OpenPGP key, send it to them after one yes, and read it back",
	argsUsage: "[--key LABEL] [--leave-out SERVER...] [--new-mail] | --look [--github NAME] | --github NAME | --older SERVER... [--github NAME] | " +
		"--find-older [--older SERVER...] [--github NAME] [--unused|--lost|--mine|--not-mine FINGERPRINT...] [--save FILE] | " +
		"--save FILE | --servers | --add-server SERVER | --take-off SERVER",
	flags:   publishFlags,
	run:     runPublish,
	secrets: opensNothing,
}

func publishFlags() []ucli.Flag {
	return []ucli.Flag{
		&ucli.BoolFlag{Name: flagLook, Usage: "only look what each server has, and send nothing"},
		&ucli.StringSliceFlag{Name: flagLeaveOut, Usage: "ask and send nothing at `SERVER` in this run; can be given again"},
		&ucli.StringFlag{Name: flagKey, Usage: "only the main key with this `LABEL`, as ritueel status shows it; without it every main key, and a standby key is looked for but never sent"},
		&ucli.BoolFlag{Name: flagNewMail, Usage: "also send again to a server that waits for a click in its mail, which makes it send a new mail"},
		&ucli.StringFlag{Name: flagSave, Usage: "write the public key into the new `FILE` as text, and ask no server; with --find-older or --older: write the keys of --mine into it, for ritueel revoke --mine and --found"},
		&ucli.StringFlag{Name: flagGitHub, Usage: "read the public list of keys of the GitHub user `NAME`, and say what to do there by hand; ritueel never signs in"},
		&ucli.StringSliceFlag{Name: flagOlder, Usage: "look for older copies of your key at `SERVER`, on your list or not; can be given again; it sends no key, and the server sees which key is looked for"},
		&ucli.BoolFlag{Name: flagFindOlder, Usage: "look for older copies of your key at the servers of your list and at those that ritueel only reads; it names them first and sends no key"},
		&ucli.StringSliceFlag{Name: flagUnused, Usage: "with --older or --find-older: you do not use the day-to-day key with this `FINGERPRINT` any more; can be given again"},
		&ucli.StringSliceFlag{Name: flagLost, Usage: "the day-to-day key with this `FINGERPRINT` is lost or stolen; can be given again"},
		&ucli.StringSliceFlag{Name: flagMine, Usage: "you made the key with this `FINGERPRINT`, which your own copy lacks; can be given again"},
		&ucli.StringSliceFlag{Name: flagNotMine, Usage: "you did not make the key with this `FINGERPRINT`; can be given again"},
		&ucli.BoolFlag{Name: flagServers, Usage: "show the list of key servers of this computer"},
		&ucli.StringFlag{Name: flagAddServer, Usage: "ask `SERVER` for your key, and put it on your own list when it answers as a key server"},
		&ucli.StringFlag{Name: flagTakeOff, Usage: "take `SERVER` off your own list; what was sent there stays there"},
		&ucli.BoolFlag{Name: flagForApp, Hidden: true},
	}
}

// serveApp is one task of `ritueel app`, read from standard input. It reads no bundle and no file of the person: the task
// has the public keys and the names of the servers. The app has the yes of the person before it gives a task that sends.
func serveApp(ctx context.Context, c *Call) (*Result, error) {
	others := []string{flagLook, flagSave, flagGitHub, flagOlder, flagServers, flagAddServer, flagTakeOff, flagFindOlder, flagLeaveOut, flagKey, flagNewMail,
		flagUnused, flagLost, flagMine, flagNotMine}
	if len(c.Args) > 0 || c.Global.Dir != "" || slices.ContainsFunc(others, c.FlagSet) {
		return nil, UsageError{Msg: "--" + flagForApp + " is for ritueel app alone and goes with no other word"}
	}
	if c.Env.Network == nil {
		return nil, errors.New("this program cannot reach the network")
	}
	if err := publish.Serve(ctx, c.Env.Network, c.Env.Stdin, c.Env.Stdout); err != nil {
		return nil, err
	}
	return &Result{ExitCode: ExitOK}, nil
}

// publishMode is what one run of publish does.
type publishMode string

// publishModes are the flags that each make a run of their own. A run with none of them sends.
// --save comes after the two that it can go with.
var publishModes = []string{flagLook, flagFindOlder, flagOlder, flagSave, flagServers, flagAddServer, flagTakeOff}

const modeSend publishMode = "send"

// publishAlso are the flags that a mode takes beside its own.
var publishAlso = map[publishMode][]string{
	modeSend:      {flagLeaveOut, flagKey, flagNewMail},
	flagLook:      {flagLeaveOut, flagKey, flagGitHub},
	flagSave:      {flagKey},
	flagGitHub:    {flagKey},
	flagOlder:     {flagKey, flagGitHub, flagUnused, flagLost, flagMine, flagNotMine, flagSave},
	flagFindOlder: {flagKey, flagGitHub, flagLeaveOut, flagOlder, flagUnused, flagLost, flagMine, flagNotMine, flagSave},
	flagServers:   nil,
	flagAddServer: nil,
	flagTakeOff:   nil,
}

// modeOf reads which run the flags ask for. A flag that the run does not take is a usage error, never ignored.
func modeOf(c *Call) (publishMode, error) {
	if len(c.Args) > 0 {
		return "", UsageError{Msg: "keys publish takes no argument; the bundle folder is given with --dir"}
	}
	mode := modeSend
	for _, name := range publishModes {
		if !c.FlagSet(name) || mode == flagFindOlder && name == flagOlder || (mode == flagFindOlder || mode == flagOlder) && name == flagSave {
			continue // --older names more servers for --find-older, and --save takes the keys of --mine
		}
		if mode != modeSend {
			return "", UsageError{Msg: fmt.Sprintf("--%s and --%s are two runs: give one of them", mode, name)}
		}
		mode = publishMode(name)
	}
	if mode == modeSend && c.FlagSet(flagGitHub) {
		mode = flagGitHub
	}
	for _, name := range append(slices.Clone(publishModes), flagLeaveOut, flagKey, flagNewMail, flagGitHub, flagUnused, flagLost, flagMine, flagNotMine) {
		if c.FlagSet(name) && name != string(mode) && !slices.Contains(publishAlso[mode], name) {
			if mode == modeSend {
				return "", UsageError{Msg: fmt.Sprintf("--%s is not for a run that sends", name)}
			}
			return "", UsageError{Msg: fmt.Sprintf("--%s does not go with --%s", name, mode)}
		}
	}
	for _, name := range []string{flagKey, flagSave, flagGitHub, flagAddServer, flagTakeOff} {
		if c.FlagCount(name) > 1 {
			return "", UsageError{Msg: "--" + name + " is given once"}
		}
		if c.FlagSet(name) && c.FlagString(name) == "" {
			return "", UsageError{Msg: "--" + name + " needs a value"}
		}
	}
	if mode != flagSave && c.FlagSet(flagSave) && !c.FlagSet(flagMine) {
		return "", UsageError{Msg: fmt.Sprintf("--%s with --%s writes the keys that you made: name each with --%s", flagSave, mode, flagMine)}
	}
	return mode, nil
}

// runPublish is publish. The usage errors come first and read nothing.
func runPublish(ctx context.Context, c *Call) (*Result, error) {
	if c.FlagSet(flagForApp) {
		return serveApp(ctx, c)
	}
	mode, err := modeOf(c)
	if err != nil {
		return nil, err
	}
	switch mode {
	case flagServers:
		return showServerList(c)
	case flagTakeOff:
		return takeOffServer(c)
	}
	p := &publishing{Call: c, mode: mode}
	if err := p.readFlags(); err != nil {
		return nil, err
	}
	if err := p.readBundle(ctx); err != nil {
		return nil, err
	}
	if mode == flagSave {
		return p.save()
	}
	if c.Env.Network == nil {
		return nil, errors.New("this program cannot reach the network, so keys publish can do nothing")
	}
	switch mode {
	case flagAddServer:
		return p.addServer(ctx)
	case flagGitHub:
		return p.lookAtGitHub(ctx)
	case flagOlder:
		return p.lookForOlder(ctx, p.older)
	case flagFindOlder:
		servers, err := p.findServers()
		if err != nil {
			return nil, err
		}
		if len(servers) == 0 && p.github == "" {
			return &Result{ExitCode: ExitOK, Text: p.words().noServer(len(p.leaveOut) > 0)}, nil
		}
		return p.lookForOlder(ctx, servers)
	}
	if err := p.readServers(); err != nil {
		return nil, err
	}
	if mode == flagLook {
		return p.look(ctx)
	}
	return p.send(ctx)
}

// publishing is one run of publish that works on a bundle.
type publishing struct {
	*Call
	mode publishMode
	// github, add, older and leaveOut are the names of the flags, checked.
	github, add     string
	older, leaveOut []string
	// said is what the person said about keys that were found.
	said []publish.Choice

	dir   string
	state *personalstate.State
	// keys are the public keys of the run, and cards the names of the cards of their day-to-day keys.
	keys  []*publish.Key
	cards map[string]string
	// encryption is the fingerprint of the encryption key that the cards hold, "" for none.
	encryption string
	servers    []string
}

// readFlags checks the names that the flags give, before anything is read.
func (p *publishing) readFlags() error {
	var err error
	if p.FlagSet(flagGitHub) {
		if p.github, err = publish.GitHubName(p.FlagString(flagGitHub)); err != nil {
			return UsageError{Msg: "--github: " + err.Error()}
		}
	}
	if p.FlagSet(flagAddServer) {
		if p.add, err = publish.ServerName(p.FlagString(flagAddServer)); err != nil {
			return UsageError{Msg: "--add-server: " + err.Error()}
		}
	}
	if p.older, err = serverNames(p.Call, flagOlder); err != nil {
		return err
	}
	if p.leaveOut, err = serverNames(p.Call, flagLeaveOut); err != nil {
		return err
	}
	for _, a := range answerFlags {
		if !p.FlagSet(a.flag) {
			continue
		}
		for _, typed := range p.FlagStrings(a.flag) {
			fp, err := readFingerprint(typed)
			if err != nil {
				return UsageError{Msg: "--" + a.flag + " " + err.Error() + ", as the look shows it"}
			}
			p.said = append(p.said, publish.Choice{Fingerprint: fp, Say: a.say})
		}
	}
	if p.mode == modeSend && !p.Env.StdinIsTerminal {
		return UsageError{Msg: "keys publish asks a person for a yes at a terminal, and standard input is not one: a script can only look, with keys publish --look"}
	}
	return nil
}

// serverNames reads the servers of a flag that can be given again.
func serverNames(c *Call, flag string) ([]string, error) {
	var out []string
	for _, typed := range c.FlagStrings(flag) {
		name, err := publish.ServerName(typed)
		if err != nil {
			return nil, UsageError{Msg: "--" + flag + ": " + err.Error()}
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	if len(out) > publish.MaxServers {
		return nil, UsageError{Msg: fmt.Sprintf("--%s names more than %d servers", flag, publish.MaxServers)}
	}
	return out, nil
}

// readBundle reads the public keys from the verified history of the bundle, never from the wanted files.
func (p *publishing) readBundle(ctx context.Context) error {
	dir, err := bundleDir(p.Call)
	if err != nil {
		return err
	}
	p.dir = dir
	fsys, err := fsx.OpenFS(dir)
	if err != nil {
		return err
	}
	defer func() {
		// The folder was opened to read it only; nothing was written, so a failed close loses nothing.
		_ = fsys.Close()
	}()
	if p.state, err = personalstate.Read(ctx, fsys); err != nil {
		return bundleRefusal(err)
	}
	if err := p.refuseBundle(fsys); err != nil {
		return err
	}
	p.cards = p.state.SubkeyCards()
	if e := p.state.Facts.Encryption.Current; e != nil {
		p.encryption = e.Fingerprint
	}
	return p.takeKeys()
}

// bundleRefusal says why a bundle gives no public key.
func bundleRefusal(err error) error {
	var e *personalstate.Error
	switch {
	case errors.Is(err, personalstate.ErrNotPersonal):
		return Refusal{Reasons: []string{ReasonNotPersonal}, Msg: "keys publish is for a person's own OpenPGP key, and this is a company's bundle"}
	case errors.Is(err, personalstate.ErrNoAdoption):
		return Refusal{Reasons: []string{ReasonNoPublicKey}, Msg: "this bundle holds no public key yet: ritueel apply makes or takes in the key"}
	case errors.As(err, &e) && !e.ReadFault:
		return Refusal{Reasons: []string{ReasonBundleState}, Msg: e.Reason + "; ritueel check history says more; no server was asked"}
	}
	return err
}

// refuseBundle holds a bundle to what the run needs. A look and a file on the disk give nothing away that the person cannot
// take back, so they are allowed for a test key and beside an open ceremony.
func (p *publishing) refuseBundle(fsys fsx.FS) error {
	if p.mode == modeSend {
		if err := refuseToSend(p.state); err != nil {
			return err
		}
	}
	if p.mode != modeSend && p.mode != flagLook && p.mode != flagFindOlder {
		return nil
	}
	// A bundle may name its servers in ritueel.yaml, and then they win over every other list (record 0021, rule 7). The
	// member is not built, and a file with it does not read. So only a file that reads is known to name none.
	if _, err := wanted.LoadSettings(fsys); errors.Is(err, fs.ErrNotExist) {
		return Refusal{Reasons: []string{ReasonBundleSettings}, Msg: wanted.SettingsPath + " is not in the bundle folder, so it is not known whether the bundle names key servers of its own; no server was asked"}
	} else if err != nil {
		return Refusal{Reasons: []string{ReasonBundleSettings}, Msg: "it is not known whether the bundle names key servers of its own, because its settings do not read: " + err.Error() + "; no server was asked"}
	}
	return nil
}

// refuseToSend refuses to send a test key, and to send while a ceremony is open (record 0011).
func refuseToSend(st *personalstate.State) error {
	switch {
	case st.Test:
		return Refusal{Reasons: []string{ReasonTestKey}, Msg: "this is a test key (TEST ONLY), and a test key is never sent: nobody could take it back"}
	case st.AttemptOpen:
		return Refusal{Reasons: []string{ReasonOpenCeremony}, Msg: "a ceremony of this bundle is not settled, so its public key may change: ritueel status shows it; no server was asked"}
	}
	return nil
}

// takeKeys takes the public keys of the run: every main key, a former and a standby one too, or the one of --key. A main key that
// ended is sent as well, because others must see its end. A standby key is looked for, and sent only when --key names it.
func (p *publishing) takeKeys() error {
	keys, err := statekeys.KeysOf(p.state.MainKeys, p.FlagString(flagKey))
	if err != nil {
		return err
	}
	if p.keys = keys; len(p.keys) == 0 {
		return UsageError{Msg: "no main key of this bundle has the label of --key; ritueel status shows the labels"}
	}
	return nil
}

// activeKey is the key in use, or the one of --key. A standby key that nobody named does not take its place.
func (p *publishing) activeKey() (*publish.Key, error) {
	if k := publish.ActiveOf(p.keys); k != nil {
		return k, nil
	}
	return nil, Refusal{Reasons: []string{ReasonNoPublicKey}, Msg: "the only main key that is left in this bundle is a standby key, and others do not need it before it takes over. " +
		"No file was written, and no server was asked. ritueel keys publish --key LABEL --save FILE writes it on purpose"}
}

// readServers takes the list that applies, without the servers of --leave-out.
func (p *publishing) readServers() error {
	l, err := serverList(p.Call)
	if err != nil {
		return err
	}
	for _, s := range p.leaveOut {
		if !slices.Contains(l.Servers, s) {
			return UsageError{Msg: "--leave-out: " + s + " is not on your list; keys publish --servers shows it"}
		}
	}
	p.servers = slices.DeleteFunc(slices.Clone(l.Servers), func(s string) bool { return slices.Contains(p.leaveOut, s) })
	return nil
}

// findServers are the servers that --find-older asks: the list that applies, the servers that are only read, and those of
// --older, without the servers of --leave-out.
func (p *publishing) findServers() ([]string, error) {
	l, err := serverList(p.Call)
	if err != nil {
		return nil, err
	}
	all := publish.LookingAt(publish.List{Servers: publish.LookingAt(l, publish.ReadOnly())}, p.older)
	for _, s := range p.leaveOut {
		if !slices.Contains(all, s) {
			return nil, UsageError{Msg: "--leave-out: " + s + " is not a server that would be asked; keys publish --servers shows your list"}
		}
	}
	return slices.DeleteFunc(all, func(s string) bool { return slices.Contains(p.leaveOut, s) }), nil
}

func serverList(c *Call) (publish.List, error) {
	l, err := publish.LoadList(c.Env.ConfigDir)
	if err != nil {
		return l, listRefusal(err)
	}
	return l, nil
}

func listRefusal(err error) error {
	if errors.Is(err, publish.ErrList) {
		return Refusal{Reasons: []string{ReasonServerList}, Msg: err.Error() + "; no other list takes its place, and nothing was sent"}
	}
	return err
}

// noAnswerAtAll is the last line of a look in which nobody answered.
const noAnswerAtAll = "no server gave an answer that says what it has"

// look is publish --look: what each server has, and nothing is sent.
func (p *publishing) look(ctx context.Context) (*Result, error) {
	seen := publish.Look(ctx, p.Env.Network, p.servers, p.keys)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w := p.words()
	res := &Result{ExitCode: ExitOK, Servers: serverRefs(seen, nil), Warnings: seenWarnings(seen)}
	res.Text = w.looked(seen)
	if len(p.servers) == 0 {
		res.Text = w.noServer(len(p.leaveOut) > 0)
	}
	answered := slices.ContainsFunc(seen, publish.ServerSeen.Known)
	if p.github != "" {
		g := publish.LookAtGitHub(ctx, p.Env.Network, p.github, p.keys)
		res.GitHub = gitHubRef(g)
		res.Text += w.gitHub(g)
		answered = answered || g.State == "" || g.State == publish.StateNotThere
	}
	if !answered && (len(p.servers) > 0 || p.github != "") {
		return nil, failed(res, noAnswerAtAll)
	}
	return res, nil
}

// send is publish: look, show, ask once, send, read back.
func (p *publishing) send(ctx context.Context) (*Result, error) {
	w := p.words()
	if len(p.servers) == 0 {
		return &Result{ExitCode: ExitOK, Text: w.noServer(len(p.leaveOut) > 0)}, nil
	}
	seen := publish.Look(ctx, p.Env.Network, p.servers, p.keys)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	_, _ = io.WriteString(p.Env.Stderr, w.looked(seen))
	orders := p.orders(seen)
	silent := slices.ContainsFunc(seen, func(s publish.ServerSeen) bool { return !s.Known() })
	if len(orders) == 0 {
		res := &Result{ExitCode: ExitOK, Servers: serverRefs(seen, nil), Warnings: seenWarnings(seen), Text: "There is nothing to send.\n"}
		if silent {
			res.Text = ""
			return nil, failed(res, "nothing was sent: it is not known what every server has")
		}
		return res, nil
	}
	_, _ = io.WriteString(p.Env.Stderr, w.question(orders))
	if !readYes(p.Env.Stdin) {
		_, _ = io.WriteString(p.Env.Stderr, "Nothing was sent.\n")
		return nil, NotConfirmed{}
	}
	sent := publish.Send(ctx, p.Env.Network, orders, p.keys)
	for _, s := range sent {
		seen[slices.IndexFunc(seen, func(o publish.ServerSeen) bool { return o.Server == s.Server })] = s.After
	}
	res := &Result{ExitCode: ExitOK, Servers: serverRefs(seen, sent), Warnings: seenWarnings(seen), Text: w.sent(sent)}
	if silent || slices.ContainsFunc(sent, func(s publish.Sent) bool { return !s.Good() }) {
		return nil, failed(res, "not every server has your newest public key now")
	}
	return res, nil
}

// orders are what the one yes is about: each server that said what it has, with the keys that a send brings something of. With
// --new-mail a server that waits for a click gets the active key again.
func (p *publishing) orders(seen []publish.ServerSeen) []publish.Order {
	var out []publish.Order
	for _, s := range seen {
		keys := s.ToSend()
		if active := publish.ActiveOf(p.keys); active != nil && p.FlagBool(flagNewMail) && s.Known() && s.WaitsForMail() && !slices.Contains(keys, active) {
			keys = append(keys, active)
		}
		if len(keys) > 0 {
			out = append(out, publish.Order{Server: s.Server, Keys: keys})
		}
	}
	return out
}

// maxYes is the most bytes of the line with the yes.
const maxYes = 64

// readYes reads one line and reports whether it is the word yes and nothing more. The caller has checked that a terminal
// is there.
func readYes(in io.Reader) bool {
	line, err := bufio.NewReaderSize(io.LimitReader(in, maxYes), maxYes).ReadString('\n')
	return err == nil && strings.TrimRight(line, "\r\n") == "yes"
}

// lookAtGitHub is publish --github.
func (p *publishing) lookAtGitHub(ctx context.Context) (*Result, error) {
	g := publish.LookAtGitHub(ctx, p.Env.Network, p.github, p.keys)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res := &Result{ExitCode: ExitOK, GitHub: gitHubRef(g), Text: p.words().gitHub(g)}
	if g.State == publish.StateNoAnswer || g.State == publish.StateNotRead {
		return nil, failed(res, "it is not known what the public list on GitHub has")
	}
	return res, nil
}

// lookForOlder is publish --older and --find-older: the copies at the servers, the day-to-day keys in them, and with answers
// the one plan.
func (p *publishing) lookForOlder(ctx context.Context, servers []string) (*Result, error) {
	w := p.words()
	if p.FlagSet(flagSave) { // looked at before a server is asked
		if err := p.newFile(p.FlagString(flagSave)); err != nil {
			return nil, err
		}
	}
	_, _ = io.WriteString(p.Env.Stderr, w.beforeOlder(servers, p.github != ""))
	seen := publish.Look(ctx, p.Env.Network, servers, p.keys)
	res := &Result{ExitCode: ExitOK, Servers: serverRefs(seen, nil), Warnings: seenWarnings(seen), Text: w.looked(seen)}
	answered := slices.ContainsFunc(seen, publish.ServerSeen.Known)
	var g *publish.GitHubSeen
	if p.github != "" {
		list := publish.LookAtGitHub(ctx, p.Env.Network, p.github, p.keys)
		g = &list
		res.GitHub = gitHubRef(list)
		res.Text += w.gitHub(list)
		answered = answered || list.State == "" || list.State == publish.StateNotThere
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !answered {
		return nil, failed(res, noAnswerAtAll)
	}
	found := publish.Sort(seen, g, func(fp string) bool { return p.cards[fp] != "" || fp == p.encryption }, p.Env.Now())
	res.FoundKeys = foundRefs(found)
	res.Text += w.found(found, silentServers(seen))
	if len(p.said) == 0 {
		return res, nil
	}
	plan, err := publish.Decide(found, p.said)
	if err != nil {
		_, _ = io.WriteString(p.Env.Stderr, res.Text)
		return nil, UsageError{Msg: "these answers make no plan: " + err.Error()}
	}
	res.EndPlan = endPlanRef(plan)
	if p.FlagSet(flagSave) && len(plan.Add) > 0 {
		if res.Saved, err = p.saveFound(plan); err != nil {
			return nil, err
		}
	}
	ways := p.waysOf(plan)
	res.Text += w.plan(plan, ways)
	if !ways.built() {
		return nil, failed(res, "nothing was ended or added: a part of this plan is not built yet")
	}
	return res, nil
}

func silentServers(seen []publish.ServerSeen) []string {
	var out []string
	for _, s := range seen {
		if !s.Known() {
			out = append(out, s.Server)
		}
	}
	return out
}

// publishFailed is a run of publish that ended with exit code 1 and still says what each server has.
type publishFailed struct {
	res *Result
	msg string
}

// failed ends a run with exit code 1, with the warnings and the members of the result.
func failed(res *Result, msg string) error {
	return WithWarnings(&publishFailed{res: res, msg: msg}, res.Warnings...)
}

// Error is the last line.
func (e *publishFailed) Error() string { return e.msg }

func (e *publishFailed) carried() *Result { return e.res }
