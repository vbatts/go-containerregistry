// Copyright 2026 Google LLC All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package remote_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/redigest"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// digestRegistry records uploads and manifest pushes. Blobs are never found,
// so every blob is uploaded.
type digestRegistry struct {
	mu sync.Mutex
	// "POST <digest-algorithm>", "PUT blob <digest>", "PUT manifest <path>?<query>"
	requests   []string
	confirmTag bool
}

func (d *digestRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, _ = io.Copy(io.Discard, r.Body)
	switch {
	case r.URL.Path == "/v2/":
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodHead:
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/blobs/uploads/"):
		d.requests = append(d.requests, "POST "+r.URL.Query().Get("digest-algorithm"))
		w.Header().Set("Location", "/v2/repo/blobs/uploads/session")
		w.WriteHeader(http.StatusAccepted)
	case r.Method == http.MethodPatch:
		w.Header().Set("Location", "/v2/repo/blobs/uploads/session")
		w.WriteHeader(http.StatusAccepted)
	case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/blobs/uploads/"):
		d.requests = append(d.requests, "PUT blob "+r.URL.Query().Get("digest"))
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/manifests/"):
		d.requests = append(d.requests, "PUT manifest "+strings.TrimPrefix(r.URL.Path, "/v2/repo/manifests/")+"?"+r.URL.RawQuery)
		if tag := r.URL.Query().Get("tag"); tag != "" && d.confirmTag {
			w.Header().Set("OCI-Tag", tag)
		}
		w.WriteHeader(http.StatusCreated)
	default:
		http.Error(w, r.Method+" "+r.URL.Path, http.StatusBadRequest)
	}
}

func (d *digestRegistry) find(prefix string) []string {
	var out []string
	for _, r := range d.requests {
		if strings.HasPrefix(r, prefix) {
			out = append(out, strings.TrimPrefix(r, prefix))
		}
	}
	return out
}

func TestWriteSHA512Image(t *testing.T) {
	src, err := random.Image(256, 2)
	if err != nil {
		t.Fatal(err)
	}
	img, err := redigest.Image(src, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		confirmTag bool
		manifests  []string
	}{{
		name:       "registry confirms tag",
		confirmTag: true,
		manifests:  []string{digest.String() + "?tag=v1"},
	}, {
		name:       "registry ignores tag",
		confirmTag: false,
		manifests:  []string{digest.String() + "?tag=v1", "v1?"},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			reg := &digestRegistry{confirmTag: tc.confirmTag}
			s := httptest.NewServer(reg)
			defer s.Close()
			u, _ := url.Parse(s.URL)
			ref, err := name.NewTag(u.Host+"/repo:v1", name.Insecure)
			if err != nil {
				t.Fatal(err)
			}
			if err := remote.Write(ref, img); err != nil {
				t.Fatal(err)
			}

			// 2 layers and a config, all hashed with sha512
			if got := reg.find("POST "); !slices.Equal(got, []string{"sha512", "sha512", "sha512"}) {
				t.Errorf("digest-algorithm on POST = %q, want sha512 for each blob", got)
			}
			for _, d := range reg.find("PUT blob ") {
				if !strings.HasPrefix(d, "sha512:") {
					t.Errorf("blob committed with digest %s, want sha512", d)
				}
			}
			if got := reg.find("PUT manifest "); !slices.Equal(got, tc.manifests) {
				t.Errorf("manifest PUTs = %q, want %q", got, tc.manifests)
			}
		})
	}
}

func TestWriteSHA256ImageByTag(t *testing.T) {
	img, err := random.Image(256, 1)
	if err != nil {
		t.Fatal(err)
	}
	reg := &digestRegistry{confirmTag: true}
	s := httptest.NewServer(reg)
	defer s.Close()
	u, _ := url.Parse(s.URL)
	ref, err := name.NewTag(u.Host+"/repo:v1", name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatal(err)
	}
	if got := reg.find("POST "); !slices.Equal(got, []string{"", ""}) {
		t.Errorf("digest-algorithm on POST = %q, want none", got)
	}
	if got := reg.find("PUT manifest "); !slices.Equal(got, []string{"v1?"}) {
		t.Errorf("manifest PUTs = %q, want [v1?]", got)
	}
}

// contentRegistry serves fixed manifests (by tag or digest) and blobs.
type contentRegistry struct {
	manifests map[string]v1.Descriptor // tag or digest -> descriptor
	content   map[v1.Hash][]byte
}

func (c *contentRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v2/" {
		return
	}
	if ref, ok := strings.CutPrefix(r.URL.Path, "/v2/repo/manifests/"); ok {
		desc, ok := c.manifests[ref]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", string(desc.MediaType))
		w.Header().Set("Docker-Content-Digest", desc.Digest.String())
		w.Header().Set("Content-Length", strconv.FormatInt(desc.Size, 10))
		if r.Method == http.MethodGet {
			_, _ = w.Write(c.content[desc.Digest])
		}
		return
	}
	if d, ok := strings.CutPrefix(r.URL.Path, "/v2/repo/blobs/"); ok {
		h, err := v1.NewHash(d)
		if b, found := c.content[h]; err == nil && found {
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			if r.Method == http.MethodGet {
				_, _ = w.Write(b)
			}
			return
		}
	}
	http.NotFound(w, r)
}

func (c *contentRegistry) addManifest(t *testing.T, m interface {
	RawManifest() ([]byte, error)
	Digest() (v1.Hash, error)
	MediaType() (types.MediaType, error)
}) v1.Hash {
	t.Helper()
	raw, err := m.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	d, _ := m.Digest()
	mt, _ := m.MediaType()
	c.content[d] = raw
	c.manifests[d.String()] = v1.Descriptor{MediaType: mt, Digest: d, Size: int64(len(raw))}
	return d
}

func (c *contentRegistry) addImage(t *testing.T, img v1.Image) {
	t.Helper()
	c.addManifest(t, img)
	cn, _ := img.ConfigName()
	c.content[cn], _ = img.RawConfigFile()
	layers, _ := img.Layers()
	for _, l := range layers {
		d, _ := l.Digest()
		rc, err := l.Compressed()
		if err != nil {
			t.Fatal(err)
		}
		c.content[d], _ = io.ReadAll(rc)
		rc.Close()
	}
}

// Content pulled from a registry that uses sha512 keeps its sha512 digests,
// whether pulled by tag or by digest, or as the child of an index.
func TestReadSHA512Index(t *testing.T) {
	src, err := random.Index(256, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := redigest.Index(src, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	reg := &contentRegistry{manifests: map[string]v1.Descriptor{}, content: map[v1.Hash][]byte{}}
	idxDigest := reg.addManifest(t, idx)
	reg.manifests["multi"] = reg.manifests[idxDigest.String()]
	im, _ := idx.IndexManifest()
	for _, d := range im.Manifests {
		img, err := idx.Image(d.Digest)
		if err != nil {
			t.Fatal(err)
		}
		reg.addImage(t, img)
	}
	s := httptest.NewServer(reg)
	defer s.Close()
	u, _ := url.Parse(s.URL)

	for _, r := range []string{"repo:multi", "repo@" + idxDigest.String()} {
		ref, err := name.ParseReference(u.Host+"/"+r, name.Insecure)
		if err != nil {
			t.Fatal(err)
		}
		got, err := remote.Index(ref)
		if err != nil {
			t.Fatal(err)
		}
		if d, err := got.Digest(); err != nil || d != idxDigest {
			t.Errorf("%s: Digest() = %s, %v; want %s", r, d, err, idxDigest)
		}
		for _, want := range im.Manifests {
			img, err := got.Image(want.Digest)
			if err != nil {
				t.Fatal(err)
			}
			if d, err := img.Digest(); err != nil || d != want.Digest {
				t.Errorf("%s: child Digest() = %s, %v; want %s", r, d, err, want.Digest)
			}
			m, err := img.Manifest()
			if err != nil {
				t.Fatal(err)
			}
			if cn, err := img.ConfigName(); err != nil || cn != m.Config.Digest {
				t.Errorf("%s: ConfigName() = %s, %v; want %s", r, cn, err, m.Config.Digest)
			}
			if _, err := img.ConfigFile(); err != nil {
				t.Errorf("%s: ConfigFile() = %v", r, err)
			}
			layers, err := img.Layers()
			if err != nil {
				t.Fatal(err)
			}
			for i, l := range layers {
				if d, err := l.Digest(); err != nil || d != m.Layers[i].Digest {
					t.Errorf("%s: layer %d Digest() = %s, %v; want %s", r, i, d, err, m.Layers[i].Digest)
				}
			}
		}
	}
}
