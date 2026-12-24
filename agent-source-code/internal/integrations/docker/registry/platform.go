package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Platform is the operating system and CPU an image is built for.
type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Variant      string `json:"variant"`
}

// normalise removes the spelling differences Docker ignores when it picks a platform.
func (p Platform) normalise() Platform {
	p.Variant = strings.TrimPrefix(p.Variant, "v")
	switch p.Architecture + "/" + p.Variant {
	case "arm/":
		p.Variant = "7"
	case "arm64/8", "arm64/8.0", "amd64/1":
		p.Variant = ""
	}
	return p
}

// Image is the image a host holds for one platform.
type Image struct {
	Platform Platform
	// ManifestDigest is empty when Docker uses its classic image store, which does not keep it.
	ManifestDigest string
	// ConfigDigest identifies an image that has no ManifestDigest.
	ConfigDigest string
}

// manifest holds the digests in an index (Manifests) or in the manifest of one image (Config).
type manifest struct {
	Manifests []struct {
		Digest   string   `json:"digest"`
		Platform Platform `json:"platform"`
	} `json:"manifests"`
	Config struct {
		Digest string `json:"digest"`
	} `json:"config"`
}

// imageFor returns the first image listed for p, the one Docker pulls, or "" if there is none. Build attestations are
// listed under the platform unknown/unknown, so they never match.
func (m manifest) imageFor(p Platform) string {
	for _, entry := range m.Manifests {
		if entry.Platform.normalise() == p.normalise() {
			return entry.Digest
		}
	}
	return ""
}

// ServesImages reports whether digest, which ManifestDigest returned for ref, serves the same images as the host holds.
// The digest of a multi-platform tag covers every platform, so it also changes when only other platforms are rebuilt.
//
// It returns false if the registry has another image for one of the platforms, and an error if that is not clear. If
// held is empty or digest is not an index, there is nothing to compare, and it returns false without a request.
//
// It reads the index and, for an image without a ManifestDigest, also the manifest for its platform. Docker Hub counts
// these reads as pulls, so call it only when the host does not have digest.
func (c *Client) ServesImages(ctx context.Context, ref Ref, digest string, held []Image) (bool, error) {
	if len(held) == 0 || !c.isIndex(digest) {
		return false, nil
	}
	index, err := c.readManifest(ctx, ref, digest)
	if err != nil {
		return false, err
	}
	for _, img := range held {
		same, err := c.listsImage(ctx, ref, index, img)
		if err != nil || !same {
			return false, err
		}
	}
	return true, nil
}

func (c *Client) listsImage(ctx context.Context, ref Ref, index manifest, img Image) (bool, error) {
	current := index.imageFor(img.Platform)
	if !digestRe.MatchString(current) {
		return false, fmt.Errorf("%w: the index names no image for this platform", ErrNoDigest)
	}
	if img.ManifestDigest != "" {
		return current == img.ManifestDigest, nil
	}
	m, err := c.readManifest(ctx, ref, current)
	if err != nil {
		return false, err
	}
	if m.Config.Digest == "" {
		return false, fmt.Errorf("%w: the manifest for this platform names no image", ErrNoDigest)
	}
	return m.Config.Digest == img.ConfigDigest, nil
}

// readManifest returns the index or image manifest stored under digest.
func (c *Client) readManifest(ctx context.Context, ref Ref, digest string) (manifest, error) {
	return withScheme(c, ref.Host, func(scheme string, insecure bool) (manifest, error) {
		var m manifest
		resp, err := c.requestManifest(ctx, http.MethodGet, scheme, insecure, ref, digest)
		if errors.Is(err, ErrNotFound) {
			// The tag exists, so do not report it as deleted.
			return m, fmt.Errorf("%w: manifest is missing", ErrNoDigest)
		}
		if err != nil {
			return m, err
		}
		defer drain(resp, maxManifestBody)
		// A manifest over the limit is cut short, so it does not match its digest.
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBody))
		if err != nil {
			return m, fmt.Errorf("%w: reading manifest: %s", ErrUnreachable, redact(err))
		}
		if sum := sha256.Sum256(body); "sha256:"+hex.EncodeToString(sum[:]) != digest {
			return m, fmt.Errorf("%w: manifest does not match its digest or is too large", ErrNoDigest)
		}
		if err := json.Unmarshal(body, &m); err != nil {
			return m, fmt.Errorf("%w: manifest is malformed", ErrNoDigest)
		}
		return m, nil
	})
}
