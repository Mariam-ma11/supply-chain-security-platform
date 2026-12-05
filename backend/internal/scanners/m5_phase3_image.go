package scanners

import (
	"errors"
	"regexp"
	"strings"
)

// Conservative Docker/OCI reference syntax for operator-configured images only.
// This is not an authorization or network allowlist. Never expose this config as user input.
var m5Repository = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
var m5Registry = regexp.MustCompile(`^[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?$`)
var m5Tag = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
var m5Digest = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

func m5ValidateImageReference(ref string) error {
	bad := errors.New("invalid operator-configured container image reference")
	if len(ref) == 0 || len(ref) > 512 || strings.TrimSpace(ref) != ref || strings.ContainsAny(ref, "\\\r\n\t ") {
		return bad
	}
	name, digest, hasDigest := strings.Cut(ref, "@")
	if hasDigest && !m5Digest.MatchString(digest) {
		return bad
	}
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		if !m5Tag.MatchString(name[i+1:]) {
			return bad
		}
		name = name[:i]
	}
	if len(name) > 255 {
		return bad
	}
	first, rest, slash := strings.Cut(name, "/")
	if slash && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !m5Registry.MatchString(first) {
			return bad
		}
		name = rest
	}
	if !m5Repository.MatchString(name) {
		return bad
	}
	return nil
}
