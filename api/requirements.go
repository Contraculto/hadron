package api

import (
	"net/http"
	"strconv"
	"strings"
)

// Requirements holds the parsed values of Proton's Drive requirement headers.
type Requirements struct {
	// DriveHeader is the raw x-pm-drive-requirements value (may be empty).
	DriveHeader string
	// PlatformHeader is the raw x-pm-drive-platform-requirements value (may be empty).
	PlatformHeader string
	// FeatureMasks maps parsed scope names (lowercased, e.g. "drive",
	// "photos", "docs") to their positive integer required feature bitmask.
	FeatureMasks map[string]int
	// RequiredVersion is the minimum SDK version from required=..., if present.
	RequiredVersion string
	// SuggestedVersion is the suggested SDK version from suggested=..., if present.
	SuggestedVersion string
}

func parseRequirements(h http.Header) (Requirements, bool) {
	rawFeatures := h.Get("x-pm-drive-requirements")
	rawPlatform := h.Get("x-pm-drive-platform-requirements")
	if rawFeatures == "" && rawPlatform == "" {
		return Requirements{}, false
	}
	r := Requirements{
		DriveHeader:    rawFeatures,
		PlatformHeader: rawPlatform,
		FeatureMasks:   make(map[string]int),
	}
	featureFields := parseKVFields(rawFeatures)
	for k, v := range featureFields {
		mask, err := strconv.Atoi(v)
		if err != nil || mask <= 0 {
			continue
		}
		r.FeatureMasks[k] = mask
	}
	platformFields := parseKVFields(rawPlatform)
	r.RequiredVersion = platformFields["required"]
	r.SuggestedVersion = platformFields["suggested"]
	return r, true
}

func parseKVFields(raw string) map[string]string {
	out := make(map[string]string)
	for _, token := range strings.Fields(strings.TrimSpace(raw)) {
		parts := strings.Split(token, "=")
		if len(parts) != 2 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.TrimSpace(parts[1])
		if key == "" || val == "" {
			continue
		}
		out[key] = val
	}
	return out
}
