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

package validate_test

import (
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/redigest"
	"github.com/google/go-containerregistry/pkg/v1/validate"
)

func TestSHA512Image(t *testing.T) {
	src, err := random.Image(1024, 3)
	if err != nil {
		t.Fatal(err)
	}
	img, err := redigest.Image(src, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	if err := validate.Image(img); err != nil {
		t.Errorf("validate.Image(sha512) = %v", err)
	}
	layers, _ := img.Layers()
	for i, l := range layers {
		if err := validate.Layer(l); err != nil {
			t.Errorf("validate.Layer(%d) = %v", i, err)
		}
	}
}

func TestSHA512Index(t *testing.T) {
	src, err := random.Index(256, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := redigest.Index(src, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	if err := validate.Index(idx); err != nil {
		t.Errorf("validate.Index(sha512) = %v", err)
	}
}

// wrongDigest reports the digest of other content, using the same algorithm.
type wrongDigest struct {
	v1.Image
	digest v1.Hash
}

func (w *wrongDigest) Digest() (v1.Hash, error) { return w.digest, nil }

type wrongLayerDigest struct {
	v1.Layer
	digest v1.Hash
}

func (w *wrongLayerDigest) Digest() (v1.Hash, error) { return w.digest, nil }

func TestSHA512Mismatch(t *testing.T) {
	src, _ := random.Image(256, 1)
	img, err := redigest.Image(src, "sha512")
	if err != nil {
		t.Fatal(err)
	}
	other, _, _ := v1.HashOf("sha512", strings.NewReader("other"))

	err = validate.Image(&wrongDigest{Image: img, digest: other})
	if err == nil || !strings.Contains(err.Error(), "mismatched manifest digest") {
		t.Errorf("validate.Image(wrong digest) = %v, want mismatched manifest digest", err)
	}

	layers, _ := img.Layers()
	err = validate.Layer(&wrongLayerDigest{Layer: layers[0], digest: other})
	if err == nil || !strings.Contains(err.Error(), "mismatched digest") {
		t.Errorf("validate.Layer(wrong digest) = %v, want mismatched digest", err)
	}
}
