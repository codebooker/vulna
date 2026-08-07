//go:build !windows

package hostagent

import (
	"errors"
	"io"
	"runtime"

	"github.com/codebooker/vulna/scout/internal/config"
)

// Service integration is a Windows concept. Elsewhere the agent runs in the
// foreground and is supervised by whatever the platform already uses, so these
// are honest stubs rather than partial implementations.

func runAsServiceIfManaged(config.Config, io.Writer, io.Writer) (bool, int) {
	return false, 0
}

func InstallService(string, io.Writer) error {
	return errors.New("service installation requires Windows (running " + runtime.GOOS + ")")
}

func UninstallService(io.Writer) error {
	return errors.New("service removal requires Windows (running " + runtime.GOOS + ")")
}

func serviceSupported() bool { return false }
