package publish

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"ritueel.id/ritueel/internal/strictjson"
)

// ListFile is the name of the file with the person's own list of servers, in the person's folder of ritueel
// (record 0021, rule 7).
const ListFile = "keyservers.json"

// maxListFile is the size of that file.
const maxListFile = 16 << 10

// listVersion is the version of its form.
const listVersion = 1

// listForm is the form of the file.
type listForm struct {
	Version int64    `json:"version"`
	Servers []string `json:"servers"`
}

// List is the list of servers that applies on this computer.
type List struct {
	Servers []string
	// Own is true when the person changed the list: it then replaces the built-in one as a whole, and may be empty.
	Own bool
}

// The faults of the list.
var (
	// ErrList marks an own list that cannot be used. No other list takes its place: a person who took a server off must
	// not find it on again.
	ErrList = errors.New("your own list of key servers cannot be used")
	// ErrOnList and ErrNotOnList mark a change that changes nothing.
	ErrOnList    = errors.New("this server is on your list already")
	ErrNotOnList = errors.New("this server is not on your list")
	// ErrListFull marks a list that has [MaxServers].
	ErrListFull = errors.New("your list has no room for one more server")
)

func listFault(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrList, fmt.Sprintf(format, args...))
}

// LoadList reads the list from the folder. With no file there the built-in list applies. No folder at all is a fault: an own
// list may stand where this run cannot look.
func LoadList(folder string) (List, error) {
	if folder == "" {
		return List{}, listFault("this computer names no folder for it")
	}
	if err := checkFolder(folder); errors.Is(err, fs.ErrNotExist) {
		return List{Servers: BuiltIn()}, nil
	} else if err != nil {
		return List{}, err
	}
	data, err := readListFile(filepath.Join(folder, ListFile))
	if errors.Is(err, fs.ErrNotExist) {
		return List{Servers: BuiltIn()}, nil
	}
	if err != nil {
		return List{}, err
	}
	var form listForm
	if err := strictjson.Unmarshal(data, &form, strictjson.Options{MaxBytes: maxListFile}); err != nil {
		return List{}, listFault("%s is not in its form: %v", ListFile, err)
	}
	if form.Version != listVersion {
		return List{}, listFault("%s has a version that this ritueel does not know", ListFile)
	}
	if len(form.Servers) > MaxServers {
		return List{}, listFault("%s has more than %d servers", ListFile, MaxServers)
	}
	for i, s := range form.Servers {
		if name, err := ServerName(s); err != nil || name != s || slices.Contains(form.Servers[:i], s) {
			return List{}, listFault("entry %d of %s is not the name of a server, or is there twice", i+1, ListFile)
		}
	}
	return List{Servers: form.Servers, Own: true}, nil
}

// With is the list with one more server.
func (l List) With(server string) (List, error) {
	if slices.Contains(l.Servers, server) {
		return List{}, ErrOnList
	}
	if len(l.Servers) >= MaxServers {
		return List{}, ErrListFull
	}
	return List{Servers: append(slices.Clone(l.Servers), server), Own: true}, nil
}

// Without is the list with one server less.
func (l List) Without(server string) (List, error) {
	i := slices.Index(l.Servers, server)
	if i < 0 {
		return List{}, ErrNotOnList
	}
	return List{Servers: slices.Delete(slices.Clone(l.Servers), i, i+1), Own: true}, nil
}

// SaveList writes the list as the person's own. The folder is made when it is not there, for the person alone. The new
// file takes the place of the old one in one step, so a run that is cut leaves one of the two whole.
func SaveList(folder string, l List) error {
	if folder == "" {
		return listFault("this computer names no folder for it")
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return listFault("%v", err)
	}
	if err := checkFolder(folder); err != nil {
		return err
	}
	servers := l.Servers
	if servers == nil {
		servers = []string{}
	}
	data, err := json.MarshalIndent(listForm{Version: listVersion, Servers: servers}, "", "  ")
	if err != nil {
		return listFault("%v", err)
	}
	if err := replaceFile(folder, append(data, '\n')); err != nil {
		return listFault("%v", err)
	}
	return nil
}

// replaceFile writes a new file for the person alone beside the list and gives it the list's name.
func replaceFile(folder string, data []byte) error {
	f, err := os.CreateTemp(folder, "."+ListFile+"-*") // made new, for the person alone (0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), filepath.Join(folder, ListFile))
	}
	if err != nil {
		_ = os.Remove(f.Name()) // the file that this run made and that never became the list
		return err
	}
	d, err := os.Open(folder)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

// checkFolder refuses a folder that is a link or that others can write to: who can write there can add a server.
func checkFolder(folder string) error {
	info, err := os.Lstat(folder)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return err
	case err != nil:
		return listFault("%v", err)
	case !info.IsDir():
		return listFault("the folder for it is a link or no folder")
	case othersCanWrite(info):
		return listFault("other users of this computer can write in the folder for it")
	}
	return nil
}

func othersCanWrite(info fs.FileInfo) bool {
	return runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0
}

// readListFile reads the file when it is a plain file that only the person can write.
func readListFile(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, err
	case err != nil:
		return nil, listFault("%v", err)
	case !before.Mode().IsRegular():
		return nil, listFault("%s is a link or no plain file", ListFile)
	case othersCanWrite(before):
		return nil, listFault("other users of this computer can write to %s", ListFile)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, listFault("%v", err)
	}
	defer func() { _ = f.Close() }()
	if after, err := f.Stat(); err != nil || !os.SameFile(before, after) {
		return nil, listFault("%s changed while it was read", ListFile)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxListFile+1))
	if err != nil {
		return nil, listFault("%v", err)
	}
	if len(data) > maxListFile {
		return nil, listFault("%s is longer than %d bytes", ListFile, maxListFile)
	}
	return data, nil
}
