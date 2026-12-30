//go:build !linux && !darwin

package owners

import (
	"fmt"
	"runtime"
	"time"
)

// errSystem says that the calls that follow no link are wired for Linux and macOS only.
var errSystem = fmt.Errorf("the list of owners is not built for %s", runtime.GOOS)

type folder struct{}

func openFolder(string, []string, bool) (*folder, error) { return nil, errSystem }

func isLinkError(error) bool { return false }

func (*folder) close()                             {}
func (*folder) judge(bool) error                   { return errSystem }
func (*folder) read(string) ([]byte, error)        { return nil, errSystem }
func (*folder) lock(time.Duration) (func(), error) { return nil, errSystem }
func (*folder) write(string, []byte) error         { return errSystem }
func (*folder) holds(string) (bool, error)         { return false, errSystem }
func (*folder) rename(string, string) error        { return errSystem }
func (*folder) remove(string) error                { return errSystem }
