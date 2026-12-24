package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func digestOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestImageFor(t *testing.T) {
	var index manifest
	err := json.Unmarshal([]byte(`{"manifests":[
		{"digest":"attestation","platform":{"os":"unknown","architecture":"unknown"}},
		{"digest":"windows","platform":{"os":"windows","architecture":"amd64","os.version":"10.0.20348.1"}},
		{"digest":"amd64v3","platform":{"os":"linux","architecture":"amd64","variant":"v3"}},
		{"digest":"amd64","platform":{"os":"linux","architecture":"amd64"}},
		{"digest":"amd64 again","platform":{"os":"linux","architecture":"amd64"}},
		{"digest":"armv5","platform":{"os":"linux","architecture":"arm","variant":"v5"}},
		{"digest":"armv7","platform":{"os":"linux","architecture":"arm","variant":"v7"}},
		{"digest":"armv6","platform":{"os":"linux","architecture":"arm","variant":"v6"}},
		{"digest":"arm64","platform":{"os":"linux","architecture":"arm64","variant":"v8"}},
		{"digest":"no platform"}
	]}`), &index)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		platform Platform
		want     string
	}{
		{Platform{"linux", "amd64", ""}, "amd64"},
		{Platform{"linux", "amd64", "v1"}, "amd64"},
		{Platform{"linux", "amd64", "v2"}, ""},
		{Platform{"linux", "amd64", "v3"}, "amd64v3"},
		{Platform{"windows", "amd64", ""}, "windows"},
		{Platform{"linux", "arm", "v5"}, "armv5"},
		{Platform{"linux", "arm", "v6"}, "armv6"},
		{Platform{"linux", "arm", "6"}, "armv6"},
		{Platform{"linux", "arm", "v7"}, "armv7"},
		{Platform{"linux", "arm", ""}, "armv7"},
		{Platform{"linux", "arm", "v8"}, ""},
		{Platform{"linux", "arm64", ""}, "arm64"},
		{Platform{"linux", "arm64", "v8"}, "arm64"},
		{Platform{"linux", "arm64", "v9"}, ""},
		{Platform{"linux", "s390x", ""}, ""},
	}
	for _, tc := range tests {
		if got := index.imageFor(tc.platform); got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc.platform, got, tc.want)
		}
	}
}

func TestServesImagesWithoutDigestHeader(t *testing.T) {
	platform := Platform{OS: "linux", Architecture: "amd64"}
	index := `{"manifests":[{"digest":"` + testDigest + `","platform":{"os":"linux","architecture":"amd64"}}]}`
	for _, mediaType := range []string{ociIndex, dockerList + "; charset=utf-8"} {
		reg := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", mediaType)
			if r.Method == http.MethodGet {
				_, _ = fmt.Fprint(w, index)
			}
		}))
		defer reg.Close()

		c, ref := newClient(reg, nil), refFor(reg, "a", "multi")
		digest, err := c.ManifestDigest(context.Background(), ref)
		if err != nil {
			t.Fatal(err)
		}
		for held, want := range map[string]bool{testDigest: true, digestOf("old"): false} {
			got, err := c.ServesImages(context.Background(), ref, digest, []Image{{Platform: platform, ManifestDigest: held}})
			if err != nil || got != want {
				t.Errorf("%s: %s served = %v, err = %v, want %v", mediaType, held, got, err, want)
			}
		}
		if got, err := c.ServesImages(context.Background(), ref, digest, nil); err != nil || got {
			t.Errorf("%s: nothing held: served = %v, err = %v, want false", mediaType, got, err)
		}
	}
}

func TestServesImagesKeepsCredentialsOnTheRegistry(t *testing.T) {
	platformManifest := `{"config":{"digest":"` + testDigest + `"}}`
	index := `{"manifests":[{"digest":"` + digestOf(platformManifest) + `","platform":{"os":"linux","architecture":"amd64"}}]}`
	held := []Image{{Platform: Platform{OS: "linux", Architecture: "amd64"}, ConfigDigest: testDigest}}

	var elsewhere []string
	other := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		elsewhere = append(elsewhere, r.Method+" "+r.URL.Path)
	}))
	defer other.Close()

	var tokens int
	var requests []string
	var redirect string // the digest whose manifest is served from the other host
	var reg *httptest.Server
	reg = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if _, pass, _ := r.BasicAuth(); pass != "s3cret" {
				t.Error("token request without the credentials")
			}
			tokens++
			_, _ = fmt.Fprint(w, `{"token":"T0K"}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer T0K" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+reg.URL+`/token"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		requests = append(requests, r.Method+" "+strings.TrimPrefix(r.URL.Path, "/v2/a/manifests/"))
		body := index
		if strings.HasSuffix(r.URL.Path, digestOf(platformManifest)) {
			body = platformManifest
		}
		if redirect == digestOf(body) {
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", ociIndex)
		w.Header().Set("Docker-Content-Digest", digestOf(body))
		if r.Method == http.MethodGet {
			_, _ = fmt.Fprint(w, body)
		}
	}))
	defer reg.Close()

	c, ref := newClient(reg, &Credential{Username: "u", Password: "s3cret"}), refFor(reg, "a", "1")
	digest, err := c.ManifestDigest(context.Background(), ref)
	if err != nil {
		t.Fatal(err)
	}
	if same, err := c.ServesImages(context.Background(), ref, digest, held); err != nil || !same {
		t.Errorf("served = %v, err = %v, want true", same, err)
	}
	want := []string{"HEAD 1", "GET " + digestOf(index), "GET " + digestOf(platformManifest)}
	if strings.Join(requests, "\n") != strings.Join(want, "\n") {
		t.Errorf("requests = %q, want %q", requests, want)
	}
	if tokens != 1 {
		t.Errorf("%d token requests, want 1", tokens)
	}

	for _, redirect = range []string{digestOf(index), digestOf(platformManifest)} {
		if same, err := c.ServesImages(context.Background(), ref, digest, held); same || !errors.Is(err, ErrUnreachable) {
			t.Errorf("redirect to another host: served = %v, err = %v", same, err)
		}
	}
	if len(elsewhere) != 0 {
		t.Errorf("the other host got %q", elsewhere)
	}
}
