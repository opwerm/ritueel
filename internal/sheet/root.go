package sheet

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"slices"
	"time"

	"ritueel.id/ritueel/internal/ceremony"
	"ritueel.id/ritueel/internal/ceremony/files"
	"ritueel.id/ritueel/internal/fsx"
	"ritueel.id/ritueel/internal/guide"
	"ritueel.id/ritueel/internal/history"
	"ritueel.id/ritueel/internal/rootlist"
)

// company adds the sheets of a company's root that ritueel made on two root cards, and reports whether the bundle is
// one. It reads the state as status does. A root in the cloud key service has no card: its sheet is that of [reader.root].
func (r *reader) company(st *history.State) bool {
	c, err := ceremony.ReadCompanyState(r.fsys, st, r.now)
	if err != nil || !c.Made || c.Cloud {
		return false
	}
	var names []string
	var things []Thing
	var pins, prints []Fingerprint
	var certEnds, primaryEnds []time.Time
	for _, k := range c.Keys {
		names = append(names, k.Card)
		things = append(things, Thing{Name: k.Card, Kind: "card", Role: "root"})
		pins = append(pins, Fingerprint{Name: k.Card, Text: k.Pin})
		if k.Fingerprint != "" {
			prints = append(prints, Fingerprint{Name: k.Card, Text: k.Fingerprint})
		}
		certEnds, primaryEnds = append(certEnds, k.CertificateEnd), append(primaryEnds, k.PrimaryEnd)
	}
	title := escaped(c.Name)
	kinds := []struct {
		tile  string
		way   guide.KeyType
		text  string
		ends  []time.Time
		marks []Fingerprint
	}{
		{"root-main", guide.KeyRoot, title + ", root key", certEnds, pins},
		{"software-main", guide.KeySoftware, title + ", software key", primaryEnds, prints},
	}
	if c.CertificateOnly || len(prints) == 0 {
		kinds = kinds[:1] // a certificate root has no key for software
	}
	for _, kind := range kinds {
		k := Key{
			ID: r.id(kind.tile), Kind: "top", Way: string(kind.way), Place: "cards", Title: title, Test: c.Test,
			Names: names, Things: things, Fingerprints: kind.marks,
			Until: day(earliest(kind.ends...)), RenewBy: day(c.First),
		}
		if s := r.settings(); s != nil && kind.way == guide.KeySoftware {
			k.Address = escaped(s.ReleaseAddress)
		}
		for _, name := range names {
			others := []string{}
			for _, o := range kinds {
				if o.tile != kind.tile {
					others = append(others, o.text)
				}
			}
			k.Cards = append(k.Cards, KeyCard{ID: name, Name: name, Others: others})
			r.onCard(name, rootCardPin, CardKey{ID: k.ID, Text: kind.text})
		}
		if kind.way == guide.KeyRoot {
			k.Doings = append(k.Doings, doing("sign", guide.GoalSignIntermediate, kind.way, k.Place))
		}
		k.Doings = append(k.Doings,
			doing("renew", guide.GoalRenew, kind.way, k.Place),
			doing("replace", guide.GoalReplace, kind.way, k.Place),
			doing("end", guide.GoalEnd, kind.way, k.Place),
		)
		if kind.way == guide.KeySoftware {
			k.Doings = append(k.Doings, doing("publish", guide.GoalPublish, kind.way, k.Place))
		}
		k.Doings = append(k.Doings, doing("lost-card", guide.GoalLostCard, kind.way, k.Place))
		r.add(k)
	}
	for i := range r.facts.Cards {
		r.facts.Cards[i].Doings = []Doing{doing("lost-card", guide.GoalLostCard, guide.KeyRoot, "cards")}
	}
	return true
}

// root adds the sheet of a certificate root that is not one on two root cards, such as a test root in files: from the
// newest trust set and the root files. It reports whether all of them could be read.
func (r *reader) root(set *history.SetInfo) bool {
	list, err := rootlist.ParseList(set.ListJSON)
	if err != nil {
		return false
	}
	ends, err := r.certificateEnds("trust/" + set.Name + "/ca-bundle.pem")
	if err != nil {
		return false
	}
	k := Key{ID: r.id("root-main"), Kind: "top", Way: string(guide.KeyRoot), Title: NotKnown}
	if s := r.settings(); s != nil && s.Name != "" {
		k.Title = escaped(s.Name)
	}
	var until []time.Time
	for _, entry := range list.Roots {
		data, err := fsx.ReadFile(r.fsys, "roots/"+entry.Label+"/root.json")
		if err != nil {
			return false
		}
		file, err := files.ReadRootJSON(data)
		if err != nil || file.Label != entry.Label || file.X509SPKISHA256 != entry.X509SPKISHA256 {
			return false
		}
		place := map[string]string{files.StoreSoftware: "file", files.StorePIV: "cards", files.StoreAWSKMS: "cloud"}[file.Store]
		end, ok := ends[entry.X509SPKISHA256]
		if place == "" || !ok || k.Place != "" && k.Place != place {
			return false
		}
		k.Place, k.Test = place, k.Test || file.Test
		until = append(until, end)
		// The bundle does not say which card holds which of these keys, so a key is named by its label.
		kind := map[string]string{"file": "file", "cards": "card", "cloud": "cloud"}[place]
		k.Names = append(k.Names, entry.Label)
		k.Things = append(k.Things, Thing{Name: entry.Label, Kind: kind, Role: "root"})
		k.Fingerprints = append(k.Fingerprints, Fingerprint{Name: entry.Label, Text: entry.X509SPKISHA256})
	}
	first := earliest(until...)
	k.Until, k.RenewBy = day(first), day(earliest(first, list.ExpiresAt))
	k.Doings = []Doing{
		doing("sign", guide.GoalSignIntermediate, guide.KeyRoot, k.Place),
		doing("renew", guide.GoalRenew, guide.KeyRoot, k.Place),
		doing("replace", guide.GoalReplace, guide.KeyRoot, k.Place),
		doing("end", guide.GoalEnd, guide.KeyRoot, k.Place),
	}
	r.add(k)
	return true
}

// certificateEnds are the ends of the certificates of the bundle file, by the pin of the key.
func (r *reader) certificateEnds(name string) (map[string]time.Time, error) {
	data, err := fsx.ReadFile(r.fsys, name)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		key := hex.EncodeToString(pin[:])
		out[key] = slices.MaxFunc([]time.Time{out[key], cert.NotAfter}, time.Time.Compare)
	}
	return out, nil
}
