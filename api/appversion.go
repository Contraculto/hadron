package api

import (
	"fmt"
	"regexp"
)

// AppVersionShape is the required x-pm-appversion layout for third-party
// external Drive clients.
const AppVersionShape = "external-drive-{name}@{semver}-{channel}"

var appVersionRE = regexp.MustCompile(`^external-drive-[a-z_]+@(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(stable|beta|alpha))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// ValidateAppVersion checks that an x-pm-appversion value follows Proton's
// third-party Drive identity format: external-drive-{name}@{semver}-{channel}
// with lowercase/underscore names, a three-part non-leading-zero SemVer
// version, an optional -stable/-beta/-alpha channel, and optional SemVer build
// metadata (+suffix).
func ValidateAppVersion(s string) error {
	if !appVersionRE.MatchString(s) {
		return fmt.Errorf("api: AppVersion %q must match %s (name: lowercase letters/underscores; optional +build suffix)", s, AppVersionShape)
	}
	return nil
}
