package owners

import (
	"os"
	"path/filepath"
)

// keyServers is the person's own list of key servers, which package publish keeps in the same folder as the list.
const keyServers = "keyservers.json"

// SettingsDir is ritueel's folder of settings, for the person with this home folder and this value of XDG_CONFIG_HOME:
// ritueel below XDG_CONFIG_HOME when that is a whole path, and else ~/.config/ritueel (record 0020, rule 2). A list
// that stands in ~/.config/ritueel already is still found there while the other folder has none. It is "" when neither
// names a folder.
func SettingsDir(home, xdg string) string {
	usual := ""
	if filepath.IsAbs(home) {
		usual = filepath.Join(home, filepath.Join(settingsPath...))
	}
	if !filepath.IsAbs(xdg) {
		return usual
	}
	chosen := filepath.Join(xdg, settingsPath[len(settingsPath)-1])
	if usual != "" && !holdsSettings(chosen) && holdsSettings(usual) {
		return usual
	}
	return chosen
}

func holdsSettings(folder string) bool {
	for _, name := range []string{listName, keyServers} {
		if _, err := os.Lstat(filepath.Join(folder, name)); err == nil {
			return true
		}
	}
	return false
}
