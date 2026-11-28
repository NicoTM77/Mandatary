package authz_test

import (
	"database/sql"
	"testing"

	"github.com/NicoTM77/Mandatary/internal/authz"
	"github.com/NicoTM77/Mandatary/internal/docker"
	"github.com/NicoTM77/Mandatary/internal/store"
)

// Pre-Phase-2 correction pass, finding 4. The rule editor's "Start from a running container" now fills the image
// pattern of a non-Compose container with that container's CURRENT image reference, exactly as Docker reports it:
// no wildcard and no digest. The matcher is unchanged; this pins what that default means to it. The reference is
// an exact (glob-free) pattern, so the same image matches and anything else fails closed, including another tag
// of the same repository, a longer tag, another registry and a re-pointed mutable tag that now names another image.
func TestSelectorExactImageReferenceFromPickerMatchesOnlyThatReference(t *testing.T) {
	const current = "registry.example.invalid/sample/db:16"
	sel := store.ContainerSelector{
		ID:            string(testSelectorID1),
		EndpointID:    testLocalEndpointID,
		ContainerName: "sample-db",
		ImagePattern:  sql.NullString{String: current, Valid: true},
	}
	target := func(image string) docker.ContainerSummary {
		return docker.ContainerSummary{
			EndpointID:  testLocalEndpointID,
			ContainerID: testEdgeProxyID,
			Name:        "sample-db",
			State:       "running",
			Image:       image,
			ImageDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		}
	}
	cases := []struct {
		name  string
		image string
		want  bool
	}{
		{"the same reference matches", current, true},
		{"another tag of the same repository is refused", "registry.example.invalid/sample/db:17", false},
		{"a longer tag is refused (no implicit wildcard)", "registry.example.invalid/sample/db:16-alpine", false},
		{"the untagged repository is refused", "registry.example.invalid/sample/db", false},
		{"another registry is refused", "other.example.invalid/sample/db:16", false},
		{"another repository is refused", "registry.example.invalid/sample/db-admin:16", false},
		{"the same image pinned by digest is a different reference and is refused", "registry.example.invalid/sample/db@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", false},
		{"an empty image never matches", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := authz.MatchSelector(sel, target(c.image))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != c.want {
				t.Fatalf("MatchSelector(%q) = %v, want %v", c.image, got, c.want)
			}
		})
	}
	// A mutable tag is not a digest pin: the reference keeps matching whatever image the tag points at today. That is
	// exactly why the editor says so; a pin needs the digest guardrail, which the picker does not add.
	repointed := target(current)
	repointed.ImageDigest = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	if got, err := authz.MatchSelector(sel, repointed); err != nil || !got {
		t.Fatalf("a re-pointed mutable tag keeps matching a tag pattern: %v %v", got, err)
	}
	pinned := sel
	pinned.PinnedImageDigest = sql.NullString{String: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Valid: true}
	if got, err := authz.MatchSelector(pinned, repointed); err != nil || got {
		t.Fatalf("a digest pin refuses the re-pointed image: %v %v", got, err)
	}
}
