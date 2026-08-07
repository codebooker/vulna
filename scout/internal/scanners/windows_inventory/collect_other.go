//go:build !windows

package windows_inventory

import (
	"context"
	"errors"
	"runtime"
)

// unsupportedCollector keeps the package building on every platform so the
// normalization logic — which is where the decisions live — can be developed and
// tested anywhere, while collection itself stays honest about needing Windows.
type unsupportedCollector struct{}

func newPlatformCollector() Collector { return &unsupportedCollector{} }

func (c *unsupportedCollector) Collect(context.Context) (RawOS, []RawPackage, error) {
	return RawOS{}, nil, errors.New(
		"Windows software inventory requires a Windows host (running " + runtime.GOOS + ")",
	)
}
