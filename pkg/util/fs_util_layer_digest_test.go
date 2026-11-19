/*
Copyright 2026 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package util

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/google/go-containerregistry/pkg/compression"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// endErrorLayer is a layer whose reader gives a complete tar archive and then,
// when err is set, fails with err where the end of the layer would be. That is
// how go-containerregistry reports a pulled layer whose bytes do not match its
// digest: the archive reads without an error, and the error replaces io.EOF.
type endErrorLayer struct {
	v1.Layer // only MediaType and Uncompressed are exercised
	body     []byte
	err      error
}

func (l *endErrorLayer) MediaType() (types.MediaType, error) { return types.OCILayer, nil }

func (l *endErrorLayer) Uncompressed() (io.ReadCloser, error) {
	if l.err == nil {
		return io.NopCloser(bytes.NewReader(l.body)), nil
	}
	return io.NopCloser(io.MultiReader(bytes.NewReader(l.body), iotest.ErrReader(l.err))), nil
}

// Test_GetFSFromLayers_error_at_end_of_layer checks that a layer is read to
// its end, past the end of its tar archive, and that an error found there is
// returned with the index of the layer.
func Test_GetFSFromLayers_error_at_end_of_layer(t *testing.T) {
	resetMountInfoFile := provideEmptyMountinfoFile()
	defer resetMountInfoFile()

	errEnd := errors.New("the layer does not match its digest")
	layers := []v1.Layer{
		&endErrorLayer{body: layerTar(t, []layerEntry{{name: "first"}}, 0)},
		&endErrorLayer{body: layerTar(t, []layerEntry{{name: "second"}}, 0), err: errEnd},
		&endErrorLayer{body: layerTar(t, []layerEntry{{name: "third"}}, 0)},
	}

	var extracted []string
	extract := func(_ string, hdr *tar.Header, _ string, _ io.Reader) error {
		extracted = append(extracted, hdr.Name)
		return nil
	}

	_, err := GetFSFromLayers(t.TempDir(), layers, ExtractFunc(extract))
	if !errors.Is(err, errEnd) {
		t.Fatalf("expected the error from the end of the second layer, got: %v", err)
	}
	if !strings.Contains(err.Error(), "layer 1") {
		t.Errorf("expected the error to name layer 1, got: %v", err)
	}
	// The layer after the rejected one must not be extracted.
	if want := []string{"first", "second"}; !equalStrings(extracted, want) {
		t.Errorf("expected the entries %v to be extracted, got %v", want, extracted)
	}
}

// Test_GetFSFromImage_layer_bytes_must_match_digest pulls an image by digest
// from a registry that serves, under the digest of the image's only layer,
// bytes of the right length that are not that layer. The manifest and the
// config are genuine. Extracting such an image must fail.
//
// The image comes from go-containerregistry's remote.Image, which is what
// kaniko's RetrieveRemoteImage returns.
func Test_GetFSFromImage_layer_bytes_must_match_digest(t *testing.T) {
	resetMountInfoFile := provideEmptyMountinfoFile()
	defer resetMountInfoFile()

	genuineFiller := randomBytes(t, 300*1024)
	genuineTar := layerTar(t, []layerEntry{
		{name: "etc/", dir: true},
		{name: "etc/marker", data: []byte("genuine\n")},
		{name: "filler.bin", data: genuineFiller},
	}, 0)

	// Other content. It is smaller than the genuine one, so that its
	// compressed form can be padded to the length of the genuine layer.
	otherEntries := []layerEntry{
		{name: "etc/", dir: true},
		{name: "etc/marker", data: []byte("other\n")},
		{name: "filler.bin", data: randomBytes(t, 292*1024)},
	}

	type testCase struct {
		name    string
		body    []byte
		wantErr bool
	}
	type compressionCase struct {
		name      string
		mediaType types.MediaType
		genuine   []byte
		cases     []testCase
	}

	gz := gzipBytes(t, genuineTar, nil)
	zst := zstdBytes(t, genuineTar)
	compressions := []compressionCase{
		{
			name:      "gzip",
			mediaType: types.OCILayer,
			genuine:   gz,
			cases: []testCase{
				{name: "genuine", body: gz},
				// The archive ends with its two zero blocks, and the gzip
				// member ends the blob.
				{name: "exact", body: gzipToLen(t, layerTar(t, otherEntries, 0), len(gz)), wantErr: true},
				// Twenty more zero blocks follow the end of the archive, as
				// GNU tar writes them.
				{name: "padded", body: gzipToLen(t, layerTar(t, otherEntries, 20), len(gz)), wantErr: true},
				// The genuine layer with one bit flipped.
				{name: "corrupt", body: flipOneBit(t, gz), wantErr: true},
			},
		},
		{
			name:      "zstd",
			mediaType: types.OCILayerZStd,
			genuine:   zst,
			cases: []testCase{
				{name: "genuine", body: zst},
				{name: "exact", body: zstdToLen(t, layerTar(t, otherEntries, 0), len(zst)), wantErr: true},
			},
		},
	}

	for _, c := range compressions {
		bodies := map[string][]byte{}
		for _, tc := range c.cases {
			if len(tc.body) != len(c.genuine) {
				t.Fatalf("%s/%s: the body has %d bytes, the genuine layer has %d", c.name, tc.name, len(tc.body), len(c.genuine))
			}
			// A case expects an error exactly when its body is not the
			// genuine layer.
			if isGenuine := bytes.Equal(tc.body, c.genuine); isGenuine == tc.wantErr {
				t.Fatalf("%s/%s: the body equals the genuine layer: %v, an error is expected: %v", c.name, tc.name, isGenuine, tc.wantErr)
			}
			bodies[tc.name] = tc.body
		}
		host, manifestDigest := serveImage(t, c.mediaType, c.genuine, genuineTar, bodies)

		for _, tc := range c.cases {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				ref, err := name.ParseReference(fmt.Sprintf("%s/%s@%s", host, tc.name, manifestDigest))
				if err != nil {
					t.Fatal(err)
				}
				img, err := remote.Image(ref)
				if err != nil {
					t.Fatalf("pulling %s: %v", ref, err)
				}

				root := t.TempDir()
				_, err = GetFSFromImage(root, img, ExtractFile)
				if tc.wantErr {
					if err == nil {
						t.Fatal("the image was extracted without an error, although its layer does not match the layer's digest")
					}
					// Any other error, such as one from the test registry,
					// would not show that the layer was verified.
					if !strings.Contains(err.Error(), "verifying layer 0") {
						t.Fatalf("expected the verification of layer 0 to fail, got: %v", err)
					}
					t.Logf("extraction failed as expected: %v", err)
					return
				}
				if err != nil {
					t.Fatalf("extracting the genuine image: %v", err)
				}
				marker, err := os.ReadFile(filepath.Join(root, "etc", "marker"))
				if err != nil {
					t.Fatal(err)
				}
				if string(marker) != "genuine\n" {
					t.Errorf("expected the marker of the genuine layer, got %q", marker)
				}
				filler, err := os.ReadFile(filepath.Join(root, "filler.bin"))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(filler, genuineFiller) {
					t.Error("filler.bin is not the file of the genuine layer")
				}
			})
		}
	}
}

// Test_GetFSFromImage_bytes_after_the_gzip_stream pulls an image whose layer
// has bytes after the end of its gzip stream. The layer's digest is the digest
// of all its bytes, so the layer is the one the manifest names. A layer is
// read to its end, and that reads the bytes after the stream as the header of
// another gzip member, which they are not: extracting such an image fails.
func Test_GetFSFromImage_bytes_after_the_gzip_stream(t *testing.T) {
	resetMountInfoFile := provideEmptyMountinfoFile()
	defer resetMountInfoFile()

	layer := layerTar(t, []layerEntry{{name: "etc/", dir: true}, {name: "etc/marker", data: []byte("genuine\n")}}, 0)
	gz := gzipBytes(t, layer, nil)

	for kind, trailing := range map[string][]byte{
		"zeros":       make([]byte, 64),
		"a-few-bytes": []byte("tail"),
	} {
		t.Run(kind, func(t *testing.T) {
			blob := append(append([]byte{}, gz...), trailing...)
			host, manifestDigest := serveImage(t, types.OCILayer, blob, layer, map[string][]byte{"trailing": blob})
			ref, err := name.ParseReference(fmt.Sprintf("%s/trailing@%s", host, manifestDigest))
			if err != nil {
				t.Fatal(err)
			}
			img, err := remote.Image(ref)
			if err != nil {
				t.Fatalf("pulling %s: %v", ref, err)
			}

			_, err = GetFSFromImage(t.TempDir(), img, ExtractFile)
			if err == nil {
				t.Fatal("the image was extracted without an error, although bytes follow the gzip stream of its layer")
			}
			if !strings.Contains(err.Error(), "verifying layer 0") {
				t.Fatalf("expected the verification of layer 0 to fail, got: %v", err)
			}
			t.Logf("extraction failed as expected: %v", err)
		})
	}
}

// serveImage starts a registry that holds one image with a single layer. The
// manifest and the config are those of the image whose layer is genuine. What
// the registry serves under the layer's digest depends on the repository: it
// is bodies[<repository>]. serveImage returns the registry's host and the
// digest of the manifest.
func serveImage(t *testing.T, layerMediaType types.MediaType, genuine, genuineTar []byte, bodies map[string][]byte) (string, v1.Hash) {
	t.Helper()

	layerDigest := sha256Of(t, genuine)
	configFile, err := json.Marshal(v1.ConfigFile{
		Architecture: "amd64",
		OS:           "linux",
		RootFS:       v1.RootFS{Type: "layers", DiffIDs: []v1.Hash{sha256Of(t, genuineTar)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	configDigest := sha256Of(t, configFile)
	manifest, err := json.Marshal(v1.Manifest{
		SchemaVersion: 2,
		MediaType:     types.OCIManifestSchema1,
		Config:        v1.Descriptor{MediaType: types.OCIConfigJSON, Size: int64(len(configFile)), Digest: configDigest},
		Layers:        []v1.Descriptor{{MediaType: layerMediaType, Size: int64(len(genuine)), Digest: layerDigest}},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest := sha256Of(t, manifest)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		send := func(contentType string, body []byte) {
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write(body)
			}
		}
		p := r.URL.Path
		switch {
		case p == "/v2/":
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(p, "/manifests/"+manifestDigest.String()):
			w.Header().Set("Docker-Content-Digest", manifestDigest.String())
			send(string(types.OCIManifestSchema1), manifest)
		case strings.HasSuffix(p, "/blobs/"+configDigest.String()):
			send("application/octet-stream", configFile)
		case strings.HasSuffix(p, "/blobs/"+layerDigest.String()):
			repo := strings.TrimSuffix(strings.TrimPrefix(p, "/v2/"), "/blobs/"+layerDigest.String())
			body, ok := bodies[repo]
			if !ok {
				http.NotFound(w, r)
				return
			}
			send("application/octet-stream", body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	return strings.TrimPrefix(srv.URL, "http://"), manifestDigest
}

// layerEntry is an entry of a layer: a directory when dir is set, a symbolic
// link to link when link is set, and a regular file with data otherwise. A
// zero mode stands for 0755 for a directory and 0644 for a file.
type layerEntry struct {
	name string
	dir  bool
	link string
	mode int64
	data []byte
}

// layerTar writes entries as a tar archive, which archive/tar ends with two
// zero blocks, and appends extraZeroBlocks more zero blocks of 512 bytes.
// The entries belong to the user who runs the test, so that extracting them
// does not need root.
func layerTar(t *testing.T, entries []layerEntry, extraZeroBlocks int) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Uid: os.Getuid(), Gid: os.Getgid(), Mode: e.mode}
		switch {
		case e.dir:
			hdr.Typeflag = tar.TypeDir
			if hdr.Mode == 0 {
				hdr.Mode = 0o755
			}
		case e.link != "":
			hdr.Typeflag = tar.TypeSymlink
			hdr.Linkname = e.link
			hdr.Mode = 0o777
		default:
			hdr.Typeflag = tar.TypeReg
			if hdr.Mode == 0 {
				hdr.Mode = 0o644
			}
			hdr.Size = int64(len(e.data))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Typeflag == tar.TypeReg {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	buf.Write(make([]byte, 512*extraZeroBlocks))
	return buf.Bytes()
}

// gzipBytes compresses raw into one gzip member whose header carries extra.
func gzipBytes(t *testing.T, raw, extra []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Extra = extra
	if _, err := zw.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// gzipToLen compresses raw into one gzip member of exactly want bytes, by
// sizing the extra field of the header. Nothing follows the member.
func gzipToLen(t *testing.T, raw []byte, want int) []byte {
	t.Helper()
	// An extra field costs two bytes for its length, besides its content.
	need := want - len(gzipBytes(t, raw, nil)) - 2
	if need < 1 || need > 0xffff {
		t.Fatalf("cannot pad the gzip member to %d bytes with an extra field of %d bytes", want, need)
	}
	out := gzipBytes(t, raw, make([]byte, need))
	if len(out) != want {
		t.Fatalf("the gzip member has %d bytes, want %d", len(out), want)
	}
	return out
}

// zstdBytes compresses raw the way go-containerregistry compresses a zstd
// layer.
func zstdBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	l, err := tarball.LayerFromOpener(
		func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(raw)), nil },
		tarball.WithCompression(compression.ZStd),
		tarball.WithMediaType(types.OCILayerZStd),
	)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := l.Compressed()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	out, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// zstdToLen compresses raw and brings the result to exactly want bytes by
// appending a skippable frame, which a zstd decoder reads over.
func zstdToLen(t *testing.T, raw []byte, want int) []byte {
	t.Helper()
	out := zstdBytes(t, raw)
	// A skippable frame is a magic number, the length of its content in four
	// bytes, and the content.
	need := want - len(out) - 8
	if need < 0 {
		t.Fatalf("cannot pad the zstd stream of %d bytes to %d bytes", len(out), want)
	}
	out = binary.LittleEndian.AppendUint32(out, 0x184D2A50)
	out = binary.LittleEndian.AppendUint32(out, uint32(need))
	return append(out, make([]byte, need)...)
}

// flipOneBit returns a copy of the gzip member blob with one bit flipped, at
// a place where the member still decompresses to its end, so that only a
// checksum can tell the copy from the original.
func flipOneBit(t *testing.T, blob []byte) []byte {
	t.Helper()
	for off := len(blob) / 2; off < len(blob)/2+4096; off++ {
		c := bytes.Clone(blob)
		c[off] ^= 0x01
		zr, err := gzip.NewReader(bytes.NewReader(c))
		if err != nil {
			continue
		}
		if _, err := io.Copy(io.Discard, zr); errors.Is(err, gzip.ErrChecksum) {
			return c
		}
	}
	t.Fatal("found no bit whose flip leaves the gzip member decodable")
	return nil
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func sha256Of(t *testing.T, b []byte) v1.Hash {
	t.Helper()
	h, _, err := v1.SHA256(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
