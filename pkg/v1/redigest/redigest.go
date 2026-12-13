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

// Package redigest rewrites images and indexes so that every digest they use
// is computed with a different algorithm, e.g. sha512 instead of sha256.
//
// Layer contents are not changed, only the digests that identify them. The
// config's rootfs.diff_ids, the config and layer descriptors in image
// manifests, and the manifest descriptors in indexes are rewritten, which in
// turn changes the digest of every manifest. Manifests and configs are
// rewritten as JSON, keeping fields this package does not know about.
//
// Non-distributable layers cannot be read, so their descriptors and diff_ids
// keep their original digests. A subject descriptor is also kept as-is, since
// it refers to content outside of the image being rewritten.
package redigest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Image returns img with every digest computed using algorithm.
func Image(img v1.Image, algorithm string) (v1.Image, error) {
	if _, err := v1.Hasher(algorithm); err != nil {
		return nil, err
	}
	m, err := img.Manifest()
	if err != nil {
		return nil, err
	}
	srcLayers, err := img.Layers()
	if err != nil {
		return nil, err
	}
	if len(srcLayers) != len(m.Layers) {
		return nil, fmt.Errorf("image has %d layers but its manifest lists %d", len(srcLayers), len(m.Layers))
	}

	// rehash each layer, remembering how its diff_id changed for the config
	layers := make([]v1.Layer, len(srcLayers))
	digests := make([]v1.Hash, len(srcLayers))
	diffIDs := map[v1.Hash]v1.Hash{}
	for i, l := range srcLayers {
		if !m.Layers[i].MediaType.IsDistributable() {
			layers[i] = l
			digests[i] = m.Layers[i].Digest
			continue
		}
		rl, err := rehashLayer(l, algorithm)
		if err != nil {
			return nil, fmt.Errorf("layer %d (%s): %w", i, m.Layers[i].Digest, err)
		}
		layers[i] = rl
		digests[i] = rl.digest
		// artifacts with another type of config have no diff_ids to rewrite
		if m.Config.MediaType.IsConfig() {
			oldDiffID, err := l.DiffID()
			if err != nil {
				return nil, fmt.Errorf("layer %d (%s): %w", i, m.Layers[i].Digest, err)
			}
			diffIDs[oldDiffID] = rl.diffID
		}
	}

	rawConfig, err := img.RawConfigFile()
	if err != nil {
		return nil, err
	}
	if m.Config.MediaType.IsConfig() {
		if rawConfig, err = rewriteDiffIDs(rawConfig, diffIDs); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
	}
	configName, _, err := v1.HashOf(algorithm, bytes.NewReader(rawConfig))
	if err != nil {
		return nil, err
	}

	rawManifest, err := img.RawManifest()
	if err != nil {
		return nil, err
	}
	rawManifest, err = rewriteImageManifest(rawManifest, configName, rawConfig, digests)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	digest, size, err := v1.HashOf(algorithm, bytes.NewReader(rawManifest))
	if err != nil {
		return nil, err
	}
	mt, err := img.MediaType()
	if err != nil {
		return nil, err
	}
	return &image{
		mediaType:   mt,
		rawManifest: rawManifest,
		digest:      digest,
		size:        size,
		rawConfig:   rawConfig,
		configName:  configName,
		layers:      layers,
	}, nil
}

// Index returns idx with every digest computed using algorithm, including the
// digests of every image and index it contains.
func Index(idx v1.ImageIndex, algorithm string) (v1.ImageIndex, error) {
	if _, err := v1.Hasher(algorithm); err != nil {
		return nil, err
	}
	im, err := idx.IndexManifest()
	if err != nil {
		return nil, err
	}
	digests := make([]v1.Hash, len(im.Manifests))
	contents := make([][]byte, len(im.Manifests))
	images := map[v1.Hash]v1.Image{}
	indexes := map[v1.Hash]v1.ImageIndex{}
	for i, desc := range im.Manifests {
		switch {
		case desc.MediaType.IsImage():
			src, err := idx.Image(desc.Digest)
			if err != nil {
				return nil, err
			}
			img, err := Image(src, algorithm)
			if err != nil {
				return nil, fmt.Errorf("manifest %s: %w", desc.Digest, err)
			}
			if digests[i], contents[i], err = describe(img); err != nil {
				return nil, err
			}
			images[digests[i]] = img
		case desc.MediaType.IsIndex():
			src, err := idx.ImageIndex(desc.Digest)
			if err != nil {
				return nil, err
			}
			ii, err := Index(src, algorithm)
			if err != nil {
				return nil, fmt.Errorf("index %s: %w", desc.Digest, err)
			}
			if digests[i], contents[i], err = describe(ii); err != nil {
				return nil, err
			}
			indexes[digests[i]] = ii
		default:
			return nil, fmt.Errorf("manifest %s: cannot rewrite digests of media type %q", desc.Digest, desc.MediaType)
		}
	}

	rawManifest, err := idx.RawManifest()
	if err != nil {
		return nil, err
	}
	rawManifest, err = rewriteIndexManifest(rawManifest, digests, contents)
	if err != nil {
		return nil, fmt.Errorf("index manifest: %w", err)
	}
	digest, size, err := v1.HashOf(algorithm, bytes.NewReader(rawManifest))
	if err != nil {
		return nil, err
	}
	mt, err := idx.MediaType()
	if err != nil {
		return nil, err
	}
	return &index{mediaType: mt, rawManifest: rawManifest, digest: digest, size: size, images: images, indexes: indexes}, nil
}

func describe(m interface {
	Digest() (v1.Hash, error)
	RawManifest() ([]byte, error)
}) (v1.Hash, []byte, error) {
	d, err := m.Digest()
	if err != nil {
		return v1.Hash{}, nil, err
	}
	b, err := m.RawManifest()
	return d, b, err
}

// ---- layers ----

type layer struct {
	v1.Layer
	digest, diffID v1.Hash
}

func (l *layer) Digest() (v1.Hash, error) { return l.digest, nil }
func (l *layer) DiffID() (v1.Hash, error) { return l.diffID, nil }

func rehashLayer(l v1.Layer, algorithm string) (*layer, error) {
	digest, err := hashStream(algorithm, l.Compressed)
	if err != nil {
		return nil, fmt.Errorf("hashing compressed contents: %w", err)
	}
	diffID, err := hashStream(algorithm, l.Uncompressed)
	if err != nil {
		return nil, fmt.Errorf("hashing uncompressed contents: %w", err)
	}
	return &layer{Layer: l, digest: digest, diffID: diffID}, nil
}

func hashStream(algorithm string, open func() (io.ReadCloser, error)) (v1.Hash, error) {
	rc, err := open()
	if err != nil {
		return v1.Hash{}, err
	}
	defer rc.Close()
	h, _, err := v1.HashOf(algorithm, rc)
	return h, err
}

// ---- JSON rewriting ----

// object is a JSON object whose members are kept as raw JSON, so members this
// package does not change are written back as they were.
type object map[string]json.RawMessage

func (o object) set(key string, v any) error {
	b, err := marshal(v)
	if err != nil {
		return err
	}
	o[key] = b
	return nil
}

// setContent updates the descriptor o for new content: its size, and its
// embedded data if it has any.
func (o object) setContent(content []byte) error {
	if err := o.set("size", len(content)); err != nil {
		return err
	}
	if _, ok := o["data"]; ok {
		return o.set("data", content)
	}
	return nil
}

// marshal encodes JSON without escaping <, >, and & as < etc, so
// annotations and other strings are written the way they were read.
func marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func rewriteDiffIDs(raw []byte, diffIDs map[v1.Hash]v1.Hash) ([]byte, error) {
	var cfg object
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	rawRootFS, ok := cfg["rootfs"]
	if !ok {
		return raw, nil
	}
	var rootfs object
	if err := json.Unmarshal(rawRootFS, &rootfs); err != nil {
		return nil, fmt.Errorf("rootfs: %w", err)
	}
	var ids []v1.Hash
	if err := json.Unmarshal(rootfs["diff_ids"], &ids); err != nil {
		return nil, fmt.Errorf("rootfs.diff_ids: %w", err)
	}
	for i, id := range ids {
		// diff_ids of layers that were not rehashed (non-distributable) are kept
		if n, ok := diffIDs[id]; ok {
			ids[i] = n
		}
	}
	if err := rootfs.set("diff_ids", ids); err != nil {
		return nil, err
	}
	if err := cfg.set("rootfs", rootfs); err != nil {
		return nil, err
	}
	return marshal(cfg)
}

func rewriteImageManifest(raw []byte, configName v1.Hash, rawConfig []byte, layerDigests []v1.Hash) ([]byte, error) {
	var m object
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	var config object
	if err := json.Unmarshal(m["config"], &config); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := config.set("digest", configName); err != nil {
		return nil, err
	}
	if err := config.setContent(rawConfig); err != nil {
		return nil, err
	}
	if err := m.set("config", config); err != nil {
		return nil, err
	}
	if len(layerDigests) > 0 {
		if err := rewriteDescriptors(m, "layers", layerDigests, nil); err != nil {
			return nil, err
		}
	}
	return marshal(m)
}

func rewriteIndexManifest(raw []byte, digests []v1.Hash, contents [][]byte) ([]byte, error) {
	var m object
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if len(digests) > 0 {
		if err := rewriteDescriptors(m, "manifests", digests, contents); err != nil {
			return nil, err
		}
	}
	return marshal(m)
}

// rewriteDescriptors sets the digest of each descriptor in the array m[key],
// and its size and embedded data when contents is not nil.
func rewriteDescriptors(m object, key string, digests []v1.Hash, contents [][]byte) error {
	var descs []object
	if err := json.Unmarshal(m[key], &descs); err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	if len(descs) != len(digests) {
		return fmt.Errorf("%s: expected %d descriptors, found %d", key, len(digests), len(descs))
	}
	for i, d := range descs {
		if err := d.set("digest", digests[i]); err != nil {
			return err
		}
		if contents != nil {
			if err := d.setContent(contents[i]); err != nil {
				return err
			}
		}
	}
	return m.set(key, descs)
}

// ---- v1.Image and v1.ImageIndex implementations ----

type image struct {
	mediaType   types.MediaType
	rawManifest []byte
	digest      v1.Hash
	size        int64
	rawConfig   []byte
	configName  v1.Hash
	layers      []v1.Layer
}

var _ v1.Image = (*image)(nil)

func (i *image) MediaType() (types.MediaType, error) { return i.mediaType, nil }
func (i *image) Size() (int64, error)                { return i.size, nil }
func (i *image) Digest() (v1.Hash, error)            { return i.digest, nil }
func (i *image) RawManifest() ([]byte, error)        { return i.rawManifest, nil }
func (i *image) ConfigName() (v1.Hash, error)        { return i.configName, nil }
func (i *image) RawConfigFile() ([]byte, error)      { return i.rawConfig, nil }
func (i *image) Layers() ([]v1.Layer, error)         { return i.layers, nil }

func (i *image) Manifest() (*v1.Manifest, error) {
	return v1.ParseManifest(bytes.NewReader(i.rawManifest))
}

func (i *image) ConfigFile() (*v1.ConfigFile, error) {
	return v1.ParseConfigFile(bytes.NewReader(i.rawConfig))
}

// ConfigLayer is used by partial.ConfigLayer, which would otherwise hash the
// config with sha256.
func (i *image) ConfigLayer() (v1.Layer, error) {
	m, err := i.Manifest()
	if err != nil {
		return nil, err
	}
	return &configLayer{content: i.rawConfig, digest: i.configName, mediaType: m.Config.MediaType}, nil
}

func (i *image) LayerByDigest(h v1.Hash) (v1.Layer, error) {
	if h == i.configName {
		return i.ConfigLayer()
	}
	for _, l := range i.layers {
		if d, err := l.Digest(); err == nil && d == h {
			return l, nil
		}
	}
	return nil, fmt.Errorf("layer %s not found", h)
}

func (i *image) LayerByDiffID(h v1.Hash) (v1.Layer, error) {
	for _, l := range i.layers {
		if d, err := l.DiffID(); err == nil && d == h {
			return l, nil
		}
	}
	return nil, fmt.Errorf("layer with diff_id %s not found", h)
}

// configLayer is the config blob as a v1.Layer, for uploading it.
type configLayer struct {
	content   []byte
	digest    v1.Hash
	mediaType types.MediaType
}

var _ v1.Layer = (*configLayer)(nil)

func (c *configLayer) Digest() (v1.Hash, error)            { return c.digest, nil }
func (c *configLayer) DiffID() (v1.Hash, error)            { return c.digest, nil }
func (c *configLayer) Size() (int64, error)                { return int64(len(c.content)), nil }
func (c *configLayer) MediaType() (types.MediaType, error) { return c.mediaType, nil }

func (c *configLayer) Compressed() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(c.content)), nil
}

func (c *configLayer) Uncompressed() (io.ReadCloser, error) { return c.Compressed() }

type index struct {
	mediaType   types.MediaType
	rawManifest []byte
	digest      v1.Hash
	size        int64
	images      map[v1.Hash]v1.Image
	indexes     map[v1.Hash]v1.ImageIndex
}

var _ v1.ImageIndex = (*index)(nil)

func (i *index) MediaType() (types.MediaType, error) { return i.mediaType, nil }
func (i *index) Size() (int64, error)                { return i.size, nil }
func (i *index) Digest() (v1.Hash, error)            { return i.digest, nil }
func (i *index) RawManifest() ([]byte, error)        { return i.rawManifest, nil }

func (i *index) IndexManifest() (*v1.IndexManifest, error) {
	return v1.ParseIndexManifest(bytes.NewReader(i.rawManifest))
}

func (i *index) Image(h v1.Hash) (v1.Image, error) {
	if img, ok := i.images[h]; ok {
		return img, nil
	}
	return nil, fmt.Errorf("image %s not found", h)
}

func (i *index) ImageIndex(h v1.Hash) (v1.ImageIndex, error) {
	if ii, ok := i.indexes[h]; ok {
		return ii, nil
	}
	return nil, fmt.Errorf("index %s not found", h)
}
