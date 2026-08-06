//go:build !windows

package traymenu

import (
	"errors"
	"runtime"
)

// The notification area is a Windows concept; elsewhere this is an honest stub so
// the package still builds and its portable logic stays testable.
func Run(string) error {
	return errors.New("the tray companion requires Windows (running " + runtime.GOOS + ")")
}
