package cloudkms

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"ritueel.id/ritueel/internal/keystore/port"
)

// The names of the tags of a key that ritueel makes (docs/reference/kms-root.md, "What ritueel creates").
const (
	TagRoot           = "ritueel:root"
	TagPurpose        = "ritueel:purpose"
	TagOpenPGPCreated = "ritueel:openpgp-created"
	// TagTest with the value "true" marks a key of a test. It is given at the birth of a key and never later, a
	// ceremony that does not ask for a test key refuses a key that has it, and [Admin.EndTestKey] ends no key without it.
	TagTest = "ritueel-test"
)

const testValue = "true"

// ErrTags marks tags that a key cannot be made or checked with.
var ErrTags = errors.New("cloudkms: the label, the purpose, the OpenPGP creation time or an extra tag of the key cannot be used")

// Tags are what the tags of a key say.
type Tags struct {
	// Root is the label of the root.
	Root string
	// Purpose is x509-root, openpgp-primary or ssh-break-glass, and [PurposeSigning] for a signing key.
	Purpose string
	// OpenPGPCreated is the OpenPGP creation time of the key, in whole seconds. An openpgp-primary and a signing key must
	// have it. A key of another purpose has no such time in the bundle, and then it is zero and the tag is not there.
	OpenPGPCreated time.Time
	// Test marks a key of a test.
	Test bool
	// Extra are more tags of the holder, by name. An account can refuse the making of a key that lacks one. A name
	// of ritueel is refused here: the fields above say those.
	Extra map[string]string
}

// maxExtra leaves room for the four tags above under the limit of AWS.
const maxExtra = maxTags - 4

// check judges the tags of a root key.
func (t Tags) check() error {
	return t.checkPurpose(port.PurposeX509Root, port.PurposeOpenPGPPrimary, port.PurposeSSHBreakGlass)
}

// checkPurpose judges the tags of a key whose purpose is one of the list.
func (t Tags) checkPurpose(purposes ...string) error {
	if len(t.Extra) > maxExtra {
		return ErrTags
	}
	// AWS keeps the prefix aws: for itself. The characters are the ASCII part of what every AWS service takes.
	const signs = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 _.:/=+-@"
	for name, value := range t.Extra {
		low := strings.ToLower(name)
		if name == "" || len(name) > 128 || len(value) > 256 || strings.Trim(name, signs) != "" || strings.Trim(value, signs) != "" ||
			strings.HasPrefix(low, "aws:") || strings.HasPrefix(low, "ritueel:") || low == TagTest {
			return ErrTags
		}
	}
	plain := strings.Trim(t.Root, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") == ""
	known := slices.Contains(purposes, t.Purpose)
	timed := !t.OpenPGPCreated.IsZero()
	if t.Root == "" || len(t.Root) > 128 || !plain || !known ||
		(t.Purpose == port.PurposeOpenPGPPrimary || t.Purpose == PurposeSigning) && !timed ||
		(timed && (t.OpenPGPCreated.Nanosecond() != 0 || t.OpenPGPCreated.Unix() <= 0)) {
		return ErrTags
	}
	return nil
}

// values are the tags by name.
func (t Tags) values() map[string]string {
	m := map[string]string{TagRoot: t.Root, TagPurpose: t.Purpose}
	if !t.OpenPGPCreated.IsZero() {
		m[TagOpenPGPCreated] = t.OpenPGPCreated.UTC().Format("2006-01-02T15:04:05Z")
	}
	if t.Test {
		m[TagTest] = testValue
	}
	maps.Copy(m, t.Extra)
	return m
}

// list is the tags as the service takes them, in the order of their names.
func (t Tags) list() []types.Tag {
	m := t.values()
	var out []types.Tag
	for _, name := range slices.Sorted(maps.Keys(m)) {
		out = append(out, types.Tag{TagKey: ptr(name), TagValue: ptr(m[name])})
	}
	return out
}

var tagNames = []string{TagTest, TagOpenPGPCreated, TagPurpose, TagRoot}

// judge is check 7. A key that ritueel made has every tag. A key that was adopted has the tags that its holder gave
// it, and one of these names must then have the value of the bundle. The test tag is the same for both: it is there
// exactly when a test key is asked for.
func (t Tags) judge(got map[string]string, adopted bool) []finding {
	want := t.values()
	var out []finding
	for _, name := range tagNames {
		have, there := got[name]
		value, wanted := want[name]
		switch {
		case name == TagTest && there && !wanted:
			out = append(out, finding{CodeTags, "the key has the tag of a test key, and this is no test"})
		case name == TagTest && wanted && !there:
			out = append(out, finding{CodeTags, "the key has no tag of a test key, and this is a test"})
		case wanted && !there && !adopted:
			out = append(out, finding{CodeTags, "the tag " + name + " is missing"})
		case there && have != value:
			out = append(out, finding{CodeTags, "the tag " + name + " has another value than the bundle"})
		}
	}
	for name, value := range t.Extra {
		if have, there := got[name]; !adopted && !there || there && have != value {
			return append(out, finding{CodeTags, "a tag that the holder asked for is missing or has another value"})
		}
	}
	return out
}
