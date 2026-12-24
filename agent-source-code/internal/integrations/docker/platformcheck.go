package docker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"patchmon-agent/internal/integrations/docker/registry"
	"patchmon-agent/internal/logutil"
	"patchmon-agent/pkg/models"

	"github.com/moby/moby/client"
	"github.com/sirupsen/logrus"
)

// platformAnswers keeps what registry.Client.ServesImages answered, across runs. The content of a digest never changes,
// so an answer stays right, while asking again would count as another pull on Docker Hub.
var platformAnswers answerCache

// maxPlatformAnswers is enough for every image in one run.
const maxPlatformAnswers = models.MaxImageCheckResults

type answerCache struct {
	mu      sync.Mutex
	answers map[string]bool
}

func (c *answerCache) get(question string) (same, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	same, ok = c.answers[question]
	return same, ok
}

func (c *answerCache) put(question string, same bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.answers == nil || len(c.answers) >= maxPlatformAnswers {
		c.answers = make(map[string]bool)
	}
	c.answers[question] = same
}

// checkPlatforms looks again at each image whose tag has a new digest, and marks it up to date if the image for its own
// platform is still the same. results holds the result of each target, in the same order.
func (d *Integration) checkPlatforms(ctx context.Context, targets []checkTarget, results []models.DockerImageCheckResult, reg *registry.Client) {
	rateLimited := make(map[string]bool)
	for i, t := range targets {
		r := &results[i]
		if r.Status != models.ImageCheckUpdateAvailable {
			continue
		}
		held := d.heldImages(ctx, t)
		question := fmt.Sprintf("%s %q", r.RemoteDigest, held)
		same, ok := platformAnswers.get(question)
		if !ok {
			err := registry.ErrRateLimited
			if !rateLimited[t.ref.Host] {
				same, err = reg.ServesImages(ctx, t.ref, r.RemoteDigest, held)
			}
			if err != nil {
				rateLimited[t.ref.Host] = errors.Is(err, registry.ErrRateLimited)
				d.logger.WithFields(logrus.Fields{
					"repository": logutil.Sanitize(r.Repository),
					"tag":        logutil.Sanitize(r.Tag),
					"error":      logutil.Sanitize(err.Error()),
				}).Debug("Could not compare a Docker image with the registry's image for its platform")
				r.Status = models.ImageCheckUnknown
				r.Reason = reasonFor(err)
				continue
			}
			platformAnswers.put(question, same)
		}
		if same {
			r.Status = models.ImageCheckUpToDate
		}
	}
}

// heldImages returns the images Docker holds for a target, one per platform, or none if Docker does not say.
func (d *Integration) heldImages(ctx context.Context, t checkTarget) []registry.Image {
	ctx, cancel := context.WithTimeout(ctx, containerInspectTimeout)
	defer cancel()
	id := "sha256:" + t.result.ImageID
	res, err := d.client.ImageInspect(ctx, id, client.ImageInspectWithManifests(true))
	if err != nil {
		// Docker before version 28 cannot list the manifests.
		res, err = d.client.ImageInspect(ctx, id)
	}
	if err != nil {
		d.logger.WithError(err).Debug("Could not inspect Docker image")
		return nil
	}

	var held []registry.Image
	for _, m := range res.Manifests {
		// ImageData is set for images only, not for build attestations.
		if m.Available && m.ImageData != nil {
			p := m.ImageData.Platform
			held = append(held, registry.Image{
				Platform:       registry.Platform{OS: p.OS, Architecture: p.Architecture, Variant: p.Variant},
				ManifestDigest: m.ID,
			})
		}
	}
	// In the containerd image store the image ID is the digest the tag had. In the classic store it is the digest of
	// the image's config.
	if len(held) == 0 && !slices.Contains(t.localDigest, id) {
		held = append(held, registry.Image{
			Platform:     registry.Platform{OS: res.Os, Architecture: res.Architecture, Variant: res.Variant},
			ConfigDigest: id,
		})
	}
	return held
}
