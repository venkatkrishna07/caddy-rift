package caddyrift

import (
	"fmt"
	"regexp"
)

// tunnelNameRe allows lowercase alphanumeric, hyphens, and underscores.
// Must start and end with a letter or digit, max 63 chars (DNS label safe).
var tunnelNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$`)

func validateTunnelName(name string) error {
	if !tunnelNameRe.MatchString(name) {
		return fmt.Errorf("invalid tunnel name %q: must be 1-63 lowercase alphanumeric characters, hyphens, or underscores, starting with a letter or digit", name)
	}
	return nil
}
