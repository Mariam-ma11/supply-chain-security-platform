package scanners

import (
	"strings"
	"testing"
)

func TestM5Phase3ReferenceSyntax(t *testing.T) {
	for _, s := range []string{"alpine:3.17.1", "docker.io/library/alpine:3.17.1", "localhost:5000/team/image:RC1", "registry.example.org/team/my_image@sha256:" + strings.Repeat("a", 64)} {
		if err := m5ValidateImageReference(s); err != nil {
			t.Errorf("valid reference rejected: %q", s)
		}
	}
	for _, s := range []string{"", "--help", "-q", "https://registry.example/image", "/tmp/image.tar", "../image", "repo:tag --debug", "repo\nother", "user:password@registry/image", "repo@sha256:abc", "UPPER/image", "repo:", "repo//image"} {
		if err := m5ValidateImageReference(s); err == nil {
			t.Errorf("invalid reference accepted: %q", s)
		}
	}
}
