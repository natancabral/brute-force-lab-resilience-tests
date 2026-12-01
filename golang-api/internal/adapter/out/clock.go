// Package adapterout holds small shared adapters that don't warrant their
// own subpackage.
package adapterout

import "time"

// SystemClock implements out.Clock using the real wall clock.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }
