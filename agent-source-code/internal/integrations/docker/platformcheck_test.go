package docker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"patchmon-agent/pkg/models"

	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/client"
	"github.com/sirupsen/logrus"
)

const (
	ociIndex    = "application/vnd.oci.image.index.v1+json"
	ociManifest = "application/vnd.oci.image.manifest.v1+json"
)

// fakeRegistry serves the repository "app" over HTTPS and records the requests it gets.
type fakeRegistry struct {
	host string
	salt string // keeps digests apart between tests, because answers about a digest are kept

	mu        sync.Mutex
	tags      map[string]string
	manifests map[string]fakeManifest
	onGet     func(w http.ResponseWriter) // replaces the answer to every GET
	requests  []string
}

type fakeManifest struct{ mediaType, body string }

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	r := &fakeRegistry{salt: rand.Text(), tags: map[string]string{}, manifests: map[string]fakeManifest{}}
	srv := httptest.NewTLSServer(r)
	t.Cleanup(srv.Close)
	r.host = strings.TrimPrefix(srv.URL, "https://")
	return r
}

func (r *fakeRegistry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ref := strings.TrimPrefix(req.URL.Path, "/v2/app/manifests/")
	r.requests = append(r.requests, req.Method+" "+ref)
	digest, ok := r.tags[ref]
	if !ok {
		digest = ref
	}
	m, ok := r.manifests[digest]
	switch {
	case req.Method == http.MethodGet && r.onGet != nil:
		r.onGet(w)
	case !ok:
		w.WriteHeader(http.StatusNotFound)
	default:
		w.Header().Set("Content-Type", m.mediaType)
		w.Header().Set("Docker-Content-Digest", digest)
		if req.Method == http.MethodGet {
			_, _ = io.WriteString(w, m.body)
		}
	}
}

func (r *fakeRegistry) answerGets(with func(w http.ResponseWriter)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onGet = with
}

// counts returns how many HEAD and GET requests arrived since the last call.
func (r *fakeRegistry) counts() (heads, gets int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, req := range r.requests {
		if strings.HasPrefix(req, "HEAD ") {
			heads++
		} else {
			gets++
		}
	}
	r.requests = nil
	return heads, gets
}

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r *fakeRegistry) push(mediaType, body string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	digest := digestOf(body)
	r.manifests[digest] = fakeManifest{mediaType, body}
	return digest
}

func (r *fakeRegistry) tag(tag, digest string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tags[tag] = digest
	return digest
}

func (r *fakeRegistry) configDigest(platform, build string) string {
	return digestOf(r.salt + platform + build)
}

func (r *fakeRegistry) pushImage(platform, build string) string {
	return r.push(ociManifest, `{"schemaVersion":2,"config":{"digest":"`+r.configDigest(platform, build)+`"}}`)
}

func splitPlatform(platform string) (os, architecture, variant string) {
	parts := append(strings.Split(platform, "/"), "")
	return parts[0], parts[1], parts[2]
}

func indexEntry(digest, platform string) string {
	os, architecture, variant := splitPlatform(platform)
	return fmt.Sprintf(`{"digest":%q,"platform":{"os":%q,"architecture":%q,"variant":%q}}`, digest, os, architecture, variant)
}

func indexOf(entries ...string) string {
	return `{"schemaVersion":2,"manifests":[` + strings.Join(entries, ",") + `]}`
}

// pushIndex tags an index with an image for each platform in builds, and a new attestation like those BuildKit adds.
func (r *fakeRegistry) pushIndex(tag string, builds map[string]string) string {
	entries := []string{indexEntry(digestOf(rand.Text()), "unknown/unknown")}
	for _, platform := range slices.Sorted(maps.Keys(builds)) {
		entries = append(entries, indexEntry(r.pushImage(platform, builds[platform]), platform))
	}
	return r.tag(tag, r.push(ociIndex, indexOf(entries...)))
}

// Docker's image stores.
const (
	classic    = "classic"
	containerd = "containerd"
)

// pulled describes what store holds after a pull of tag. The containerd store lists every platform in builds, but only
// those in held are available. The classic store holds one.
func (r *fakeRegistry) pulled(store, tag string, builds map[string]string, held ...string) image.InspectResponse {
	img := image.InspectResponse{
		RepoTags:    []string{r.host + "/app:" + tag},
		RepoDigests: []string{r.host + "/app@" + r.tags[tag]},
	}
	if store == classic {
		img.ID = r.configDigest(held[0], builds[held[0]])
		img.Os, img.Architecture, img.Variant = splitPlatform(held[0])
		return img
	}
	img.ID = r.tags[tag]
	img.Manifests = []image.ManifestSummary{{ID: digestOf(tag), Kind: image.ManifestKindAttestation, Available: true}}
	for _, platform := range slices.Sorted(maps.Keys(builds)) {
		data := &image.ImageProperties{}
		data.Platform.OS, data.Platform.Architecture, data.Platform.Variant = splitPlatform(platform)
		img.Manifests = append(img.Manifests, image.ManifestSummary{
			ID:        r.pushImage(platform, builds[platform]),
			Kind:      image.ManifestKindImage,
			Available: slices.Contains(held, platform),
			ImageData: data,
		})
	}
	return img
}

// checkImages runs the update check on a Docker daemon that holds images and offers Engine API version api.
func checkImages(t *testing.T, api string, images ...image.InspectResponse) []models.DockerImageCheckResult {
	t.Helper()
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", api)
		w.Header().Set("Content-Type", "application/json")
		reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch path := strings.TrimPrefix(r.URL.Path, "/v"+api); path {
		case "/_ping":
		case "/info":
			reply(map[string]any{"RegistryConfig": map[string]any{"InsecureRegistryCIDRs": []string{"127.0.0.0/8"}}})
		case "/containers/json":
			reply([]any{})
		case "/images/json":
			var list []image.Summary
			for _, img := range images {
				list = append(list, image.Summary{ID: img.ID, RepoTags: img.RepoTags, RepoDigests: img.RepoDigests})
			}
			reply(list)
		default:
			i := slices.IndexFunc(images, func(img image.InspectResponse) bool { return path == "/images/"+img.ID+"/json" })
			if i < 0 {
				t.Errorf("unexpected Docker request %s", r.URL)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			img := images[i]
			if r.URL.Query().Get("manifests") == "" {
				img.Manifests = nil
			}
			reply(img)
		}
	}))
	defer srv.Close()
	cli, err := client.New(client.WithHost("tcp://" + strings.TrimPrefix(srv.URL, "http://")))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Close() }()
	logger := logrus.New()
	logger.SetOutput(io.Discard)
	payload, err := (&Integration{client: cli, logger: logger}).CheckImageUpdates(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(payload.Results) != len(images) {
		t.Fatalf("%d results for %d images", len(payload.Results), len(images))
	}
	return payload.Results
}

func TestNewIndexIsComparedForTheHeldPlatform(t *testing.T) {
	tests := []struct {
		name    string
		store   string
		api     string
		held    []string
		rebuilt []string
		want    string
		gets    int
	}{
		{"other platform", classic, "1.52", []string{"linux/amd64"}, []string{"linux/arm64/v8"}, models.ImageCheckUpToDate, 2},
		{"other platform", containerd, "1.52", []string{"linux/amd64"}, []string{"linux/arm64/v8"}, models.ImageCheckUpToDate, 1},
		{"held platform", classic, "1.52", []string{"linux/amd64"}, []string{"linux/amd64"}, models.ImageCheckUpdateAvailable, 2},
		{"held platform", containerd, "1.52", []string{"linux/amd64"}, []string{"linux/amd64"}, models.ImageCheckUpdateAvailable, 1},
		{"only attestations", classic, "1.52", []string{"linux/amd64"}, nil, models.ImageCheckUpToDate, 2},
		{"only attestations", containerd, "1.52", []string{"linux/amd64"}, nil, models.ImageCheckUpToDate, 1},
		{"other arm variant", classic, "1.52", []string{"linux/arm/v6"}, []string{"linux/arm/v7", "linux/arm64/v8"}, models.ImageCheckUpToDate, 2},
		{"other arm variant", containerd, "1.52", []string{"linux/arm/v7"}, []string{"linux/arm/v6", "linux/arm64/v8"}, models.ImageCheckUpToDate, 1},
		{"held arm variant", classic, "1.52", []string{"linux/arm/v7"}, []string{"linux/arm/v7"}, models.ImageCheckUpdateAvailable, 2},
		{"held arm variant", containerd, "1.52", []string{"linux/arm/v6"}, []string{"linux/arm/v6"}, models.ImageCheckUpdateAvailable, 1},
		{"neither of two held", containerd, "1.52", []string{"linux/amd64", "linux/arm64/v8"}, []string{"linux/arm/v7"}, models.ImageCheckUpToDate, 1},
		{"second of two held", containerd, "1.52", []string{"linux/amd64", "linux/arm64/v8"}, []string{"linux/arm64/v8"}, models.ImageCheckUpdateAvailable, 1},
		{"older Docker", classic, "1.43", []string{"linux/amd64"}, []string{"linux/arm64/v8"}, models.ImageCheckUpToDate, 2},
		// This Docker cannot say which platforms it holds, so the answer for the whole tag stands.
		{"older Docker", containerd, "1.47", []string{"linux/amd64"}, []string{"linux/arm64/v8"}, models.ImageCheckUpdateAvailable, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name+" rebuilt/"+tc.store, func(t *testing.T) {
			reg := newFakeRegistry(t)
			builds := map[string]string{"linux/amd64": "1", "linux/arm/v6": "1", "linux/arm/v7": "1", "linux/arm64/v8": "1"}
			oldIndex := reg.pushIndex("latest", builds)
			img := reg.pulled(tc.store, "latest", builds, tc.held...)
			for _, platform := range tc.rebuilt {
				builds[platform] = "2"
			}
			newIndex := reg.pushIndex("latest", builds)

			// The second run must not ask the registry for the same index again.
			for run, wantGets := range []int{tc.gets, 0} {
				got := checkImages(t, tc.api, img)[0]
				if got.Status != tc.want || got.Reason != "" {
					t.Errorf("run %d: status = %q, reason = %q, want %q", run+1, got.Status, got.Reason, tc.want)
				}
				if got.LocalDigest != oldIndex || got.RemoteDigest != newIndex {
					t.Errorf("run %d: digests = %s, %s, want those of the tag: %s, %s", run+1, got.LocalDigest, got.RemoteDigest, oldIndex, newIndex)
				}
				if heads, gets := reg.counts(); heads != 1 || gets != wantGets {
					t.Errorf("run %d: %d HEAD and %d GET requests, want 1 and %d", run+1, heads, gets, wantGets)
				}
			}
		})
	}
}

func TestManifestsAreReadOnlyForANewIndex(t *testing.T) {
	reg := newFakeRegistry(t)
	builds := map[string]string{"linux/amd64": "1"}
	reg.pushIndex("same", builds)
	reg.tag("single", reg.pushImage("linux/amd64", "1"))
	images := []image.InspectResponse{
		reg.pulled(classic, "same", builds, "linux/amd64"),
		reg.pulled(classic, "single", builds, "linux/amd64"),
		reg.pulled(containerd, "single", builds, "linux/amd64"),
	}
	reg.tag("single", reg.pushImage("linux/amd64", "2"))

	want := []string{models.ImageCheckUpToDate, models.ImageCheckUpdateAvailable, models.ImageCheckUpdateAvailable}
	for i, img := range images {
		if got := checkImages(t, "1.52", img)[0]; got.Status != want[i] {
			t.Errorf("%s: status = %q, want %q", got.Tag, got.Status, want[i])
		}
		if heads, gets := reg.counts(); heads != 1 || gets != 0 {
			t.Errorf("%s: %d HEAD and %d GET requests, want only one HEAD", img.RepoTags[0], heads, gets)
		}
	}
}

func TestInconclusivePlatformCheckIsUnknown(t *testing.T) {
	status := func(code int) func(*fakeRegistry) {
		return func(reg *fakeRegistry) {
			reg.answerGets(func(w http.ResponseWriter) { w.WriteHeader(code) })
		}
	}
	index := func(body string) func(*fakeRegistry) {
		return func(reg *fakeRegistry) { reg.tag("latest", reg.push(ociIndex, body)) }
	}
	attestation := indexEntry(digestOf("attestation"), "unknown/unknown")
	tests := []struct {
		name   string
		fail   func(*fakeRegistry)
		reason string
		gets   int
	}{
		{"rate limited", status(http.StatusTooManyRequests), models.ImageCheckReasonRateLimited, 1},
		{"refused", status(http.StatusForbidden), models.ImageCheckReasonAuthFailed, 1},
		{"server error", status(http.StatusBadGateway), models.ImageCheckReasonUnreachable, 1},
		{"index missing", status(http.StatusNotFound), models.ImageCheckReasonNoDigest, 1},
		{"index with another digest", func(reg *fakeRegistry) {
			body := indexOf(indexEntry(reg.pushImage("linux/amd64", "1"), "linux/amd64"))
			reg.answerGets(func(w http.ResponseWriter) { _, _ = io.WriteString(w, body) })
		}, models.ImageCheckReasonNoDigest, 1},
		{"index too large", func(reg *fakeRegistry) {
			body := indexOf(indexEntry(reg.pushImage("linux/amd64", "1"), "linux/amd64"))
			index(body + strings.Repeat(" ", 4<<20))(reg)
		}, models.ImageCheckReasonNoDigest, 1},
		{"index not JSON", index("<html>"), models.ImageCheckReasonNoDigest, 1},
		{"index partly malformed", func(reg *fakeRegistry) {
			index(indexOf(indexEntry(reg.pushImage("linux/amd64", "1"), "linux/amd64"), `{"digest":5}`))(reg)
		}, models.ImageCheckReasonNoDigest, 1},
		{"index empty", index(`{}`), models.ImageCheckReasonNoDigest, 1},
		{"platform missing", index(indexOf(attestation, indexEntry(digestOf("arm"), "linux/arm64/v8"))), models.ImageCheckReasonNoDigest, 1},
		{"platform manifest missing", index(indexOf(indexEntry(digestOf("gone"), "linux/amd64"))), models.ImageCheckReasonNoDigest, 2},
		{"platform digest invalid", index(indexOf(indexEntry("../../other/manifests/1", "linux/amd64"))), models.ImageCheckReasonNoDigest, 1},
		{"platform manifest without config", func(reg *fakeRegistry) {
			index(indexOf(indexEntry(reg.push(ociManifest, `{}`), "linux/amd64")))(reg)
		}, models.ImageCheckReasonNoDigest, 2},
	}
	check := func(t *testing.T, store string, fail func(*fakeRegistry), reason string, wantGets int) {
		reg := newFakeRegistry(t)
		builds := map[string]string{"linux/amd64": "1"}
		reg.pushIndex("latest", builds)
		img := reg.pulled(store, "latest", builds, "linux/amd64")
		newIndex := reg.pushIndex("latest", builds)
		fail(reg)

		got := checkImages(t, "1.52", img)[0]
		if got.Status != models.ImageCheckUnknown || got.Reason != reason {
			t.Errorf("status = %q, reason = %q, want %q with %q", got.Status, got.Reason, models.ImageCheckUnknown, reason)
		}
		if got.RemoteDigest != reg.tags["latest"] {
			t.Errorf("remote digest = %q, want that of the tag", got.RemoteDigest)
		}
		if heads, gets := reg.counts(); heads != 1 || gets != wantGets {
			t.Errorf("%d HEAD and %d GET requests, want 1 and %d", heads, gets, wantGets)
		}

		// A failure is not an answer: the next run asks again, about the same index if that was not the problem.
		reg.answerGets(nil)
		reg.tag("latest", newIndex)
		if got := checkImages(t, "1.52", img)[0]; got.Status != models.ImageCheckUpToDate || got.Reason != "" {
			t.Errorf("after recovery: status = %q, reason = %q", got.Status, got.Reason)
		}
	}
	for _, tc := range tests {
		t.Run(tc.name+"/"+classic, func(t *testing.T) { check(t, classic, tc.fail, tc.reason, tc.gets) })
		if tc.gets == 1 { // the containerd store needs only the index
			t.Run(tc.name+"/"+containerd, func(t *testing.T) { check(t, containerd, tc.fail, tc.reason, 1) })
		}
	}
}

func TestRateLimitStopsManifestReads(t *testing.T) {
	limited, other := newFakeRegistry(t), newFakeRegistry(t)
	builds := map[string]string{"linux/amd64": "1", "linux/arm64/v8": "1"}
	var images []image.InspectResponse
	pull := func(reg *fakeRegistry, tag string) {
		reg.pushIndex(tag, builds)
		images = append(images, reg.pulled(containerd, tag, builds, "linux/amd64"))
		reg.pushIndex(tag, builds)
	}
	pull(limited, "1")
	checkImages(t, "1.52", images...)
	limited.counts()
	pull(limited, "2")
	pull(limited, "3")
	pull(other, "1")

	check := func(want []string, wantGets int) {
		t.Helper()
		for i, got := range checkImages(t, "1.52", images...) {
			if got.Status+got.Reason != want[i] {
				t.Errorf("image %d: status = %q, reason = %q, want %q", i+1, got.Status, got.Reason, want[i])
			}
		}
		if heads, gets := limited.counts(); heads != 3 || gets != wantGets {
			t.Errorf("%d HEAD and %d GET requests, want 3 and %d", heads, gets, wantGets)
		}
	}
	// The first image was answered before the limit applied, and the other registry is not affected.
	limited.answerGets(func(w http.ResponseWriter) { w.WriteHeader(http.StatusTooManyRequests) })
	check([]string{"up_to_date", "unknownrate_limited", "unknownrate_limited", "up_to_date"}, 1)
	limited.answerGets(nil)
	check([]string{"up_to_date", "up_to_date", "up_to_date", "up_to_date"}, 2)
}
