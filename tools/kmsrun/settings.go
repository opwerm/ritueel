package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"ritueel.id/ritueel/internal/cloudkms"
)

// settings are the lines of the environment file. It names an account, roles and profiles, so it stands outside the
// repository, and none of these names is ever printed.
type settings struct {
	cloud      cloudkms.Settings
	readerRole string
	// profiles are the AWS profiles by role: admin, ceremony, reader, break-glass and deletion.
	profiles  map[string]string
	awsConfig string
	binary    string
	work      string
	notBefore time.Time
	waitDays  int
}

// roles are the five roles, with the start of the names of their two lines in the file.
var roles = []struct{ name, line string }{
	{"admin", "ADMIN"}, {"ceremony", "CEREMONY"}, {"reader", "READER"}, {"break-glass", "BREAK_GLASS"}, {"deletion", "DELETION"},
}

// readSettings reads the file. Every line is NAME=value, a comment or empty.
func readSettings(path string) (*settings, error) {
	if inRepository(path) {
		return nil, errors.New("the environment file is in the repository of ritueel: it names an account, so keep it elsewhere")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("the environment file cannot be opened")
	}
	defer func() { _ = f.Close() }()
	lines := map[string]string{}
	scan := bufio.NewScanner(f)
	for n := 1; scan.Scan(); n++ {
		line := strings.TrimSpace(scan.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if _, twice := lines[name]; !ok || twice || value == "" {
			return nil, fmt.Errorf("line %d of the environment file is not NAME=value, or its name stands twice", n)
		}
		lines[name] = value
	}
	if err := scan.Err(); err != nil {
		return nil, errors.New("the environment file cannot be read")
	}

	var missing []string
	take := func(name string) string {
		v, ok := lines[name]
		if !ok {
			missing = append(missing, name)
		}
		delete(lines, name)
		return v
	}
	maybe := func(name string) string {
		v := lines[name]
		delete(lines, name)
		return v
	}
	s := &settings{profiles: map[string]string{}}
	arns := map[string]string{}
	for _, r := range roles {
		arns[r.name], s.profiles[r.name] = take(r.line+"_ROLE"), take(r.line+"_PROFILE")
	}
	s.cloud = cloudkms.Settings{Account: take("ACCOUNT"), Region: take("REGION"), ReplicaRegion: take("REPLICA_REGION"),
		AdminRole: arns["admin"], CeremonyRole: arns["ceremony"], BreakGlassRole: arns["break-glass"], DeletionRole: arns["deletion"]}
	s.readerRole = arns["reader"]
	s.binary, s.work = take("RITUEEL"), take("WORK")
	day, wait := take("NOT_BEFORE"), maybe("WAIT_DAYS")
	s.awsConfig = maybe("AWS_CONFIG_FILE")
	if len(missing) > 0 {
		return nil, errors.New("the environment file lacks " + strings.Join(missing, ", "))
	}
	for name := range lines {
		return nil, fmt.Errorf("the environment file has a line %q that this script does not know", name)
	}
	if err := s.cloud.Check(); err != nil {
		return nil, err
	}
	if s.notBefore, err = time.ParseInLocation(time.DateOnly, day, time.Local); err != nil {
		return nil, errors.New("NOT_BEFORE is not a day such as 2030-01-31")
	}
	if wait != "" {
		if s.waitDays, err = strconv.Atoi(wait); err != nil || s.waitDays < 7 || s.waitDays > 30 {
			return nil, errors.New("WAIT_DAYS is 7 to 30")
		}
	}
	if !filepath.IsAbs(s.work) || !filepath.IsAbs(s.binary) {
		return nil, errors.New("WORK and RITUEEL are whole paths")
	}
	if inRepository(s.work) {
		return nil, errors.New("WORK is in the repository of ritueel: it takes files that name an account, so choose another folder")
	}
	return s, nil
}

// days is the waiting period of a deletion.
func (s *settings) days() int {
	if s.waitDays == 0 {
		return 30
	}
	return s.waitDays
}

// inRepository reports whether path is in a clone of ritueel, also through a link and when it is not there yet.
func inRepository(path string) bool {
	path, err := filepath.Abs(path)
	if err != nil {
		return true
	}
	for dir := path; ; dir = filepath.Dir(dir) {
		if real, err := filepath.EvalSymlinks(dir); err == nil && hasModule(real) {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

// hasModule looks for the go.mod of ritueel in dir and above it.
func hasModule(dir string) bool {
	for ; ; dir = filepath.Dir(dir) {
		if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil && strings.HasPrefix(string(data), "module ritueel.id/ritueel\n") {
			return true
		}
		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

var sessionName = regexp.MustCompile(`(:assumed-role/<[a-z-]+ role>/)[A-Za-z0-9+=,.@_-]+`)

// mask takes the names of the account, the roles, the sessions and the profiles out of a text.
func (s *settings) mask(text string) string {
	type name struct{ in, out string }
	var names []name
	for _, r := range roles {
		arn := map[string]string{"admin": s.cloud.AdminRole, "ceremony": s.cloud.CeremonyRole, "reader": s.readerRole,
			"break-glass": s.cloud.BreakGlassRole, "deletion": s.cloud.DeletionRole}[r.name]
		names = append(names, name{arn, "<" + r.name + " role>"}, name{arn[strings.LastIndexByte(arn, '/')+1:], "<" + r.name + " role>"},
			name{s.profiles[r.name], "<" + r.name + " profile>"})
	}
	// the longest first: a name can be a part of another one
	slices.SortStableFunc(names, func(a, b name) int { return len(b.in) - len(a.in) })
	var pairs []string
	for _, n := range names {
		pairs = append(pairs, n.in, n.out)
	}
	pairs = append(pairs, s.cloud.Account, "<account>")
	return sessionName.ReplaceAllString(strings.NewReplacer(pairs...).Replace(text), "$1<session>")
}
