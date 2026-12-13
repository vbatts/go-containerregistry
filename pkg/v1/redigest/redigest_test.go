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

package redigest_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/redigest"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func hashOf(t *testing.T, b []byte) v1.Hash {
	t.Helper()
	h, _, err := v1.HashOf("sha512", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func readAll(t *testing.T, open func() (io.ReadCloser, error)) []byte {
	t.Helper()
	rc, err := open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checkImage recomputes every digest of img with sha512 and compares it with
// what img and its manifest and config report.
func checkImage(t *testing.T, src, img v1.Image) {
	t.Helper()
	raw, err := img.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := img.Digest(); d != hashOf(t, raw) {
		t.Errorf("Digest() = %s, want %s", d, hashOf(t, raw))
	}
	if s, _ := img.Size(); s != int64(len(raw)) {
		t.Errorf("Size() = %d, want %d", s, len(raw))
	}
	m, err := img.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	rawConfig, err := img.RawConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	if want := hashOf(t, rawConfig); m.Config.Digest != want {
		t.Errorf("config digest = %s, want %s", m.Config.Digest, want)
	}
	if m.Config.Size != int64(len(rawConfig)) {
		t.Errorf("config size = %d, want %d", m.Config.Size, len(rawConfig))
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	srcLayers, err := src.Layers()
	if err != nil {
		t.Fatal(err)
	}
	if len(layers) != len(m.Layers) || len(layers) != len(cf.RootFS.DiffIDs) {
		t.Fatalf("%d layers, %d in manifest, %d diff_ids", len(layers), len(m.Layers), len(cf.RootFS.DiffIDs))
	}
	for i, l := range layers {
		compressed := readAll(t, l.Compressed)
		if !bytes.Equal(compressed, readAll(t, srcLayers[i].Compressed)) {
			t.Errorf("layer %d contents changed", i)
		}
		want := hashOf(t, compressed)
		if d, _ := l.Digest(); d != want {
			t.Errorf("layer %d Digest() = %s, want %s", i, d, want)
		}
		if m.Layers[i].Digest != want {
			t.Errorf("manifest layer %d digest = %s, want %s", i, m.Layers[i].Digest, want)
		}
		wantDiffID := hashOf(t, readAll(t, l.Uncompressed))
		if d, _ := l.DiffID(); d != wantDiffID {
			t.Errorf("layer %d DiffID() = %s, want %s", i, d, wantDiffID)
		}
		if cf.RootFS.DiffIDs[i] != wantDiffID {
			t.Errorf("diff_ids[%d] = %s, want %s", i, cf.RootFS.DiffIDs[i], wantDiffID)
		}
		if got, err := img.LayerByDigest(want); err != nil || got != l {
			t.Errorf("LayerByDigest(%s) = %v, %v", want, got, err)
		}
	}
	if _, err := img.LayerByDigest(m.Config.Digest); err != nil {
		t.Errorf("LayerByDigest(config) = %v", err)
	}
	// remote pushes the config through partial.ConfigLayer
	cl, err := partial.ConfigLayer(img)
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := cl.Digest(); d != m.Config.Digest {
		t.Errorf("partial.ConfigLayer digest = %s, want %s", d, m.Config.Digest)
	}
	if !bytes.Equal(readAll(t, cl.Compressed), rawConfig) {
		t.Error("partial.ConfigLayer contents differ from RawConfigFile")
	}
}

func TestImage(t *testing.T) {
	src, err := random.Image(1024, 3)
	if err != nil {
		t.Fatal(err)
	}
	src = mutate.Annotations(src, map[string]string{"a": "<b> & c"}).(v1.Image)
	img, err := redigest.Image(src, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	checkImage(t, src, img)

	// fields redigest does not change are kept
	m, _ := img.Manifest()
	if m.Annotations["a"] != "<b> & c" {
		t.Errorf("annotations were not kept: %v", m.Annotations)
	}
	srcCfg, _ := src.ConfigFile()
	cfg, _ := img.ConfigFile()
	if cfg.Created != srcCfg.Created || cfg.Architecture != srcCfg.Architecture || cfg.OS != srcCfg.OS {
		t.Errorf("config changed: %+v, was %+v", cfg, srcCfg)
	}
}

func TestIndex(t *testing.T) {
	inner, err := random.Index(512, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	img, err := random.Image(256, 2)
	if err != nil {
		t.Fatal(err)
	}
	src := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{MediaType: types.OCIManifestSchema1}},
		mutate.IndexAddendum{Add: inner, Descriptor: v1.Descriptor{MediaType: types.OCIImageIndex}},
	)
	idx, err := redigest.Index(src, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := idx.RawManifest()
	if d, _ := idx.Digest(); d != hashOf(t, raw) {
		t.Errorf("Digest() = %s, want %s", d, hashOf(t, raw))
	}
	im, err := idx.IndexManifest()
	if err != nil {
		t.Fatal(err)
	}
	if len(im.Manifests) != 2 {
		t.Fatalf("%d manifests, want 2", len(im.Manifests))
	}

	child, err := idx.Image(im.Manifests[0].Digest)
	if err != nil {
		t.Fatal(err)
	}
	checkImage(t, img, child)
	childRaw, _ := child.RawManifest()
	if im.Manifests[0].Size != int64(len(childRaw)) {
		t.Errorf("image size = %d, want %d", im.Manifests[0].Size, len(childRaw))
	}

	nested, err := idx.ImageIndex(im.Manifests[1].Digest)
	if err != nil {
		t.Fatal(err)
	}
	nestedRaw, _ := nested.RawManifest()
	if im.Manifests[1].Digest != hashOf(t, nestedRaw) {
		t.Errorf("nested index digest = %s, want %s", im.Manifests[1].Digest, hashOf(t, nestedRaw))
	}
	nim, _ := nested.IndexManifest()
	innerIM, _ := inner.IndexManifest()
	for i, d := range nim.Manifests {
		ci, err := nested.Image(d.Digest)
		if err != nil {
			t.Fatal(err)
		}
		si, err := inner.Image(innerIM.Manifests[i].Digest)
		if err != nil {
			t.Fatal(err)
		}
		checkImage(t, si, ci)
	}
}

func TestNonDistributable(t *testing.T) {
	src, err := random.Image(128, 1)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := random.Layer(64, types.DockerForeignLayer)
	if err != nil {
		t.Fatal(err)
	}
	src, err = mutate.AppendLayers(src, foreign)
	if err != nil {
		t.Fatal(err)
	}
	img, err := redigest.Image(src, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	m, _ := img.Manifest()
	fd, _ := foreign.Digest()
	if m.Layers[1].Digest != fd || m.Layers[0].Digest.Algorithm != "sha512" {
		t.Errorf("layers = %v; want sha512 then the foreign layer's %s", m.Layers, fd)
	}
	cf, _ := img.ConfigFile()
	fdiff, _ := foreign.DiffID()
	if cf.RootFS.DiffIDs[1] != fdiff || cf.RootFS.DiffIDs[0].Algorithm != "sha512" {
		t.Errorf("diff_ids = %v; want sha512 then the foreign layer's %s", cf.RootFS.DiffIDs, fdiff)
	}
}

func TestUnsupportedAlgorithm(t *testing.T) {
	src, _ := random.Image(16, 1)
	if _, err := redigest.Image(src, "md5"); err == nil {
		t.Error("md5: expected an error")
	}
	if _, err := redigest.Index(empty.Index, "md5"); err == nil {
		t.Error("md5: expected an error")
	}
}

func TestHashOf(t *testing.T) {
	h, n, err := v1.HashOf("sha512", bytes.NewReader([]byte("abc")))
	if err != nil {
		t.Fatal(err)
	}
	want := "sha512:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
	if h.String() != want || n != 3 {
		t.Errorf("HashOf = %s, %d; want %s, 3", h, n, want)
	}
	if _, err := v1.NewHash(want); err != nil {
		t.Errorf("NewHash(%s) = %v", want, err)
	}
	// the result can be used as JSON
	b, _ := json.Marshal(h)
	var back v1.Hash
	if err := json.Unmarshal(b, &back); err != nil || back != h {
		t.Errorf("round trip = %v, %v", back, err)
	}
}

func TestEmbeddedData(t *testing.T) {
	src, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := src.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	m = m.DeepCopy()
	if m.Config.Data, err = src.RawConfigFile(); err != nil {
		t.Fatal(err)
	}
	withData := &manifestImage{Image: src, manifest: m}
	img, err := redigest.Image(withData, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	rm, _ := img.Manifest()
	if got := hashOf(t, rm.Config.Data); got != rm.Config.Digest || rm.Config.Size != int64(len(rm.Config.Data)) {
		t.Errorf("config data has digest %s, size %d; descriptor says %s, %d", got, len(rm.Config.Data), rm.Config.Digest, rm.Config.Size)
	}

	raw, err := src.RawManifest()
	if err != nil {
		t.Fatal(err)
	}
	idx, err := redigest.Index(mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: src, Descriptor: v1.Descriptor{Data: raw}},
	), "sha512")
	if err != nil {
		t.Fatal(err)
	}
	im, _ := idx.IndexManifest()
	d := im.Manifests[0]
	if got := hashOf(t, d.Data); got != d.Digest || d.Size != int64(len(d.Data)) {
		t.Errorf("manifest data has digest %s, size %d; descriptor says %s, %d", got, len(d.Data), d.Digest, d.Size)
	}
}

// manifestImage is an image with another manifest.
type manifestImage struct {
	v1.Image
	manifest *v1.Manifest
}

func (i *manifestImage) Manifest() (*v1.Manifest, error) { return i.manifest, nil }
func (i *manifestImage) RawManifest() ([]byte, error)    { return json.Marshal(i.manifest) }

// noDiffID is a layer of an artifact: its config does not list diff_ids.
type noDiffID struct{ v1.Layer }

func (noDiffID) DiffID() (v1.Hash, error) { return v1.Hash{}, errors.New("no diff_id") }

// artifact is an image whose config is the empty JSON object.
type artifact struct{ manifestImage }

func (*artifact) RawConfigFile() ([]byte, error) { return []byte("{}"), nil }
func (a *artifact) Layers() ([]v1.Layer, error) {
	ls, err := a.Image.Layers()
	if err != nil {
		return nil, err
	}
	for i, l := range ls {
		ls[i] = noDiffID{l}
	}
	return ls, nil
}

func TestArtifact(t *testing.T) {
	src, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := src.Manifest()
	if err != nil {
		t.Fatal(err)
	}
	m = m.DeepCopy()
	m.Config.MediaType = "application/vnd.oci.empty.v1+json"
	img, err := redigest.Image(&artifact{manifestImage{Image: src, manifest: m}}, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	rm, _ := img.Manifest()
	if want := hashOf(t, []byte("{}")); rm.Config.Digest != want || rm.Config.Size != 2 {
		t.Errorf("config = %s, size %d; want %s, size 2", rm.Config.Digest, rm.Config.Size, want)
	}
	if rm.Layers[0].Digest.Algorithm != "sha512" {
		t.Errorf("layer digest = %s, want sha512", rm.Layers[0].Digest)
	}
}
