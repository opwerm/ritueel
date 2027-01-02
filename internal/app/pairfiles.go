package app

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"ritueel.id/ritueel/internal/fsx"
)

// This file is what "a new pair of main keys" writes into the file of the main keys, and takes out again. The entries that the
// new pair takes out, and the number of the key for mail before it, stay in the file as comments, so that ending the plan can
// put them back. A comment has "~ " in place of ": ", so that no other reader of the lines of this file takes it for an entry.

const pairKept = "#new-pair-"

var (
	entryCard    = regexp.MustCompile(`\bcard: ([^ ,}]+)`)
	entryReplace = regexp.MustCompile(`\breplaces: ([^ ,}]+)`)
	entryOverlap = regexp.MustCompile(`\boverlap_until: "?([0-9-]+)"?`)
	entryUsers   = regexp.MustCompile(`user_ids: \[[^\]]*\]`)
	generationAt = regexp.MustCompile(`^encryption_generation: (\d+)$`)
)

func isEntry(line string) bool {
	return strings.Contains(line, "{label: ") && !strings.HasPrefix(strings.TrimSpace(line), "#")
}

func submatch(re *regexp.Regexp, line string) string {
	if m := re.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return ""
}

// askedPair are the cards of the new pair that the file of the main keys asks for in place of the key on the card old, and
// the last day of the overlap.
func askedPair(f *Facts, old string) (pub, standby, day string, ok bool) {
	label := f.labelOf(old)
	text, err := fromBundle(f.Dir, openpgpRootPath)
	if label == "" || err != nil {
		return "", "", "", false
	}
	lines := strings.Split(string(text), "\n")
	for _, line := range lines {
		if isEntry(line) && strings.Contains(line, "role: published") && submatch(entryReplace, line) == label {
			pub, day, ok = submatch(entryCard, line), submatch(entryOverlap, line), true
		}
	}
	if !ok {
		return "", "", "", false
	}
	for _, line := range lines {
		if isEntry(line) && strings.Contains(line, "role: standby") {
			standby = submatch(entryCard, line)
		}
	}
	return pub, standby, day, standby != ""
}

// newLabels are two labels that no main key had and no entry or file of the bundle has.
func newLabels(f *Facts, text string) (out []string) {
	for l := 'A'; l <= 'Z' && len(out) < 2; l++ {
		label := string(l)
		if !slices.Contains(f.MainLabels, label) && !strings.Contains(text, "{label: "+label+",") && !holdsAFile(f.Dir, label) {
			out = append(out, label)
		}
	}
	return out
}

// pairText is the file of the main keys that asks for a new pair on the cards pub and standby in place of the key on old.
func pairText(f *Facts, old, pub, standby, until string) (string, error) {
	data, err := fromBundle(f.Dir, openpgpRootPath)
	if err != nil {
		return "", err
	}
	// what is there of this pair already, after an end of the program in the middle of "End this plan", is undone first
	text, label := undoPair(string(data), pub, standby), f.labelOf(old)
	labels := newLabels(f, text)
	if label == "" || len(labels) != 2 {
		return "", errHandEdited
	}
	var out []string
	users, encrypts, generation := "", false, false
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		encrypts = encrypts || line == "encryption: true"
		switch {
		case strings.HasPrefix(line, "#"):
		case generationAt.MatchString(line):
			n, err := strconv.Atoi(submatch(generationAt, line))
			if err != nil {
				return "", errHandEdited
			}
			generation = true
			out = append(out, pairKept+pub+": "+strings.ReplaceAll(line, ": ", "~ "))
			line = "encryption_generation: " + strconv.Itoa(n+1)
		case strings.Contains(line, "role:"):
			if !strings.HasPrefix(line, "  - {label: ") || !strings.HasSuffix(line, "}") {
				return "", errHandEdited
			}
			if strings.HasPrefix(line, "  - {label: "+label+",") {
				if !strings.Contains(line, "role: published") {
					return "", errHandEdited
				}
				users = entryUsers.FindString(line)
				break
			}
			if users == "" {
				users = entryUsers.FindString(line)
			}
			line = pairKept + pub + ": " + strings.ReplaceAll(line, ": ", "~ ")
		}
		out = append(out, line)
	}
	if encrypts && !generation {
		return "", errHandEdited
	}
	if users == "" {
		users = "user_ids: [" + quoted(f.Address) + "]"
	}
	out = append(out,
		fmt.Sprintf("  - {label: %s, role: published, card: %s, replaces: %s, overlap_until: %s, %s}", labels[0], pub, label, quoted(until), users),
		fmt.Sprintf("  - {label: %s, role: standby, card: %s, %s}", labels[1], standby, users))
	return strings.Join(out, "\n") + "\n", nil
}

// writePair writes it, in one write.
func writePair(f *Facts, old, pub, standby, until string) error {
	text, err := pairText(f, old, pub, standby, until)
	if err != nil {
		return err
	}
	return change(f.Dir, func(w *fsx.Writer) error { return put(w, f.Dir, openpgpRootPath, text) })
}

// dropPair puts the file of the main keys back as it was before the new pair on the cards pub and standby.
func dropPair(dir, pub, standby string) error {
	if !exists(filepath.Join(dir, filepath.FromSlash(openpgpRootPath))) {
		return nil
	}
	return change(dir, func(w *fsx.Writer) error {
		return editRoot(w, dir, func(text string) (string, error) { return undoPair(text, pub, standby), nil })
	})
}

// undoPair is the text without the new pair on the cards pub and standby: the entries that it took out are back, and no
// entry names one of its cards, also not one that was kept for it.
func undoPair(text, pub, standby string) string {
	tag := pairKept + pub + ": "
	if !strings.Contains(text, tag) {
		return text // there is nothing of this pair in it
	}
	var kept, out []string
	for _, line := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(line, tag); ok {
			line = strings.ReplaceAll(rest, "~ ", ": ")
			if generationAt.MatchString(line) {
				kept = append(kept, line)
				continue
			}
		}
		if card := submatch(entryCard, line); isEntry(line) && (card == pub || card == standby) {
			continue
		}
		out = append(out, line)
	}
	for i, line := range out {
		if len(kept) > 0 && generationAt.MatchString(line) {
			out[i] = kept[0]
		}
	}
	return strings.Join(out, "\n")
}

// writeDay writes the last day of the overlap into the entry of the new published key on the card pub.
func writeDay(dir, pub, day string) error {
	return change(dir, func(w *fsx.Writer) error {
		return editRoot(w, dir, func(text string) (string, error) {
			lines := strings.Split(text, "\n")
			for i, line := range lines {
				if isEntry(line) && submatch(entryCard, line) == pub && entryOverlap.MatchString(line) {
					lines[i] = entryOverlap.ReplaceAllLiteralString(line, "overlap_until: "+quoted(day))
					return strings.Join(lines, "\n"), nil
				}
			}
			return "", errHandEdited
		})
	})
}
