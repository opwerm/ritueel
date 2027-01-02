package cli

import (
	"time"
)

// The members of the JSON object of ritueel alone, keys, cards and files (docs/reference/cli.md, "Machine-readable output").

// OwnerRef is an owner with the folders of its keys.
type OwnerRef struct {
	Name    string      `json:"name"`
	GitHub  string      `json:"github,omitempty"`
	Bundles []BundleRef `json:"bundles"`
	// Plan is a plan that is not finished; absent without one.
	Plan *UnfinishedPlanRef `json:"unfinished_plan,omitempty"`
}

// BundleRef is one folder of keys.
type BundleRef struct {
	Path string `json:"path"`
	// State is read, missing, no-keys, not-judged or unreadable. Kind is gpg or root, and absent when it is not known.
	State string `json:"state"`
	Kind  string `json:"kind,omitempty"`
	// Roots and Findings are as status gives them. Left are the things to do, and FirstEnd is when the first live key ends.
	Roots    []RootRef    `json:"roots,omitempty"`
	Findings []FindingRef `json:"findings,omitempty"`
	Left     []LeftRef    `json:"left"`
	FirstEnd string       `json:"first_end,omitempty"`
}

// LeftRef is one thing that is left to do. Object is what it is about, At its date, and Command the command that goes on.
type LeftRef struct {
	Code    string `json:"code"`
	Object  string `json:"object,omitempty"`
	At      string `json:"at,omitempty"`
	Command string `json:"command,omitempty"`
}

// UnfinishedPlanRef is a plan that is not finished. Done and Next are read from the bundle, not from the plan.
type UnfinishedPlanRef struct {
	Goal     string   `json:"goal"`
	Bundle   string   `json:"bundle"`
	AgreedAt string   `json:"agreed_at"`
	Done     []string `json:"done"`
	Next     string   `json:"next,omitempty"`
}

// CardRef is one card, with what each folder says about it.
type CardRef struct {
	Serial string        `json:"serial,omitempty"`
	Name   string        `json:"name,omitempty"`
	Colour string        `json:"colour,omitempty"`
	Look   string        `json:"look,omitempty"`
	Note   string        `json:"note,omitempty"`
	Kind   string        `json:"kind,omitempty"`
	Holds  []CardHoldRef `json:"holds"`
}

// CardHoldRef is what one folder says that a card holds.
type CardHoldRef struct {
	Owner  string `json:"owner"`
	Bundle string `json:"bundle"`
	// Keys are the kinds of key, [] when it holds none. Lost says that keys of the card were revoked, and Unknown that what
	// it holds cannot be read.
	Keys    []string `json:"keys"`
	Lost    bool     `json:"lost,omitempty"`
	Unknown bool     `json:"unknown,omitempty"`
}

// FilesRef is where ritueel keeps its own files.
type FilesRef struct {
	List string `json:"list"`
	// ListState is read, missing, damaged or newer; absent when the list was not looked at.
	ListState string `json:"list_state,omitempty"`
	// Default is the folder in which a new owner gets a folder.
	Default string `json:"default"`
}

func (l *looked) ownerRefs() *[]OwnerRef {
	out := make([]OwnerRef, 0, len(l.owners))
	for i := range l.owners {
		o := &l.owners[i]
		ref := OwnerRef{Name: o.name, GitHub: o.github, Bundles: make([]BundleRef, 0, len(o.bundles))}
		for j := range o.bundles {
			ref.Bundles = append(ref.Bundles, o.bundles[j].ref(l.now))
		}
		if o.plan != nil {
			t, done, _ := o.planThing()
			ref.Plan = planOf(o.plan, t, done)
		}
		out = append(out, ref)
	}
	return &out
}

func (b *bundleLook) ref(now time.Time) BundleRef {
	ref := BundleRef{Path: b.path, State: b.state, Kind: string(b.kind), Left: []LeftRef{}}
	if b.state != folderRead {
		return ref
	}
	as := statusResult(b.res)
	ref.Roots = as.Roots
	ref.Findings = *as.Findings
	for _, t := range b.left {
		r := LeftRef{Code: t.code, Object: t.object, At: t.at}
		if t.next != "" {
			r.Command = commandAt(b.path, t.next)
		}
		ref.Left = append(ref.Left, r)
	}
	if _, at, ok := b.firstEnd(now); ok {
		ref.FirstEnd = at.UTC().Format(time.RFC3339)
	}
	return ref
}

func cardRefs(cards []oneCard) *[]CardRef {
	out := make([]CardRef, 0, len(cards))
	for _, c := range cards {
		ref := CardRef{Serial: c.serial, Name: c.name, Colour: c.colour, Look: c.look, Note: c.note, Kind: string(c.kind), Holds: []CardHoldRef{}}
		for _, h := range c.held {
			ref.Holds = append(ref.Holds, CardHoldRef{Owner: h.owner, Bundle: h.path, Keys: append([]string{}, h.card.holds...), Lost: h.card.lost, Unknown: h.card.unknown})
		}
		out = append(out, ref)
	}
	return &out
}

// filesRef is nil when the list was not looked at.
func (l *looked) filesRef() *FilesRef {
	if l.list == nil {
		return nil
	}
	return &FilesRef{List: l.list.path, ListState: l.list.state, Default: l.list.place}
}

// warnings are the codes for a list or a plan that cannot be used. A list that never was is no warning.
func (l *looked) warnings() []string {
	var out []string
	if l.list != nil {
		switch l.list.state {
		case listMissing:
			if len(l.owners) > 0 {
				out = append(out, warnListMissing)
			}
		case listDamaged:
			out = append(out, warnListDamaged)
		case listNewer:
			out = append(out, warnListNewer)
		}
		if len(l.list.left) > 0 {
			out = append(out, warnFolderLeftOut)
		}
	}
	for _, o := range l.owners {
		for _, b := range o.bundles {
			if b.state != folderRead {
				out = append(out, "folder-"+b.state)
			}
		}
		if o.planFault != "" {
			out = append(out, warnPlanUnreadable)
		}
	}
	return out
}
