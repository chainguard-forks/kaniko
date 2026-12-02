/*
Copyright 2018 Google LLC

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
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/chainguard-dev/kaniko/pkg/config"
	"github.com/chainguard-dev/kaniko/pkg/constants"
	"github.com/chainguard-dev/kaniko/pkg/mocks/go-containerregistry/mockv1"
	"github.com/chainguard-dev/kaniko/testutil"
	"github.com/golang/mock/gomock"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/sirupsen/logrus"
)

// warnHook records the messages of warnings sent to the standard logger.
type warnHook struct{ messages []string }

func (h *warnHook) Levels() []logrus.Level { return []logrus.Level{logrus.WarnLevel} }

func (h *warnHook) Fire(e *logrus.Entry) error {
	h.messages = append(h.messages, e.Message)
	return nil
}

// captureWarnings records warnings logged until the end of the test.
func captureWarnings(t *testing.T) *warnHook {
	t.Helper()
	h := &warnHook{}
	original := logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{logrus.WarnLevel: {h}})
	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(original) })
	return h
}

func Test_DetectFilesystemSkiplist(t *testing.T) {
	testDir := t.TempDir()
	fileContents := `
	228 122 0:90 / / rw,relatime - aufs none rw,si=f8e2406af90782bc,dio,dirperm1
	229 228 0:98 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
	230 228 0:99 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
	231 230 0:100 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666
	232 228 0:101 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro`

	path := filepath.Join(testDir, "mountinfo")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("Error creating tempdir: %s", err)
	}
	if err := os.WriteFile(path, []byte(fileContents), 0o644); err != nil {
		t.Fatalf("Error writing file contents to %s: %s", path, err)
	}

	err := DetectFilesystemIgnoreList(path)
	expectedSkiplist := []IgnoreListEntry{
		{Path: "/kaniko"},
		{Path: "/proc", Literal: true},
		{Path: "/dev", Literal: true},
		{Path: "/dev/pts", Literal: true},
		{Path: "/sys", Literal: true},
		{Path: "/etc/mtab"},
		{Path: "/tmp/apt-key-gpghome", PrefixMatchOnly: true},
	}
	actualSkiplist := ignorelist
	sort.Slice(actualSkiplist, func(i, j int) bool {
		return actualSkiplist[i].Path < actualSkiplist[j].Path
	})
	sort.Slice(expectedSkiplist, func(i, j int) bool {
		return expectedSkiplist[i].Path < expectedSkiplist[j].Path
	})
	testutil.CheckErrorAndDeepEqual(t, false, err, expectedSkiplist, actualSkiplist)
}

func Test_unescapeMountPath(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "no escape", in: "/plain", want: "/plain"},
		{name: "space", in: `/my\040project`, want: "/my project"},
		{name: "tab, newline and backslash", in: `/a\011b\012c\134d`, want: "/a\tb\nc\\d"},
		{name: "two escapes in a row", in: `/twice\040\040`, want: "/twice  "},
		{name: "a decoded backslash starts no escape", in: `/kept\134040`, want: `/kept\040`},
		{name: "not octal, and a backslash at the end", in: `/not\09an\escape\`, want: `/not\09an\escape\`},
		{name: "more than a byte", in: `/too\777large`, want: `/too\777large`},
		{name: "two digits at the end", in: `/short\04`, want: `/short\04`},
		{name: "escaped bytes of one character", in: `/utf8\303\251`, want: "/utf8\u00e9"},
		{name: "a character of two bytes kept", in: "/caf\u00e9/with\\040space", want: "/caf\u00e9/with space"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := unescapeMountPath(tt.in); got != tt.want {
				t.Errorf("unescapeMountPath(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func Test_AddToIgnoreList(t *testing.T) {
	t.Cleanup(func() {
		ignorelist = append([]IgnoreListEntry{}, defaultIgnoreList...)
	})

	AddToIgnoreList(IgnoreListEntry{
		Path:            "/tmp",
		PrefixMatchOnly: false,
	})

	if !CheckIgnoreList("/tmp") {
		t.Errorf("CheckIgnoreList() = %v, want %v", false, true)
	}
}

// Test_AddVolumePathToIgnoreList checks that the path of a volume is ignored
// as it is, and not as a pattern: the files below it are ignored, and those
// below another path that the path would match as a pattern are not.
func Test_AddVolumePathToIgnoreList(t *testing.T) {
	t.Cleanup(func() {
		ignorelist = append([]IgnoreListEntry{}, defaultIgnoreList...)
		volumes = []string{}
	})

	AddVolumePathToIgnoreList("/data[1]")

	for path, want := range map[string]bool{
		"/data[1]/file":     true,
		"/data[1]/sub/file": true,
		"/data[1]":          false,
		"/data1/file":       false,
		"/data[1]x/file":    false,
	} {
		if got := CheckIgnoreList(path); got != want {
			t.Errorf("CheckIgnoreList(%q) = %v, want %v", path, got, want)
		}
	}
}

var tests = []struct {
	files         map[string]string
	directory     string
	expectedFiles []string
}{
	{
		files: map[string]string{
			"/workspace/foo/a": "baz1",
			"/workspace/foo/b": "baz2",
			"/kaniko/file":     "file",
		},
		directory: "/workspace/foo/",
		expectedFiles: []string{
			"workspace/foo/a",
			"workspace/foo/b",
			"workspace/foo",
		},
	},
	{
		files: map[string]string{
			"/workspace/foo/a": "baz1",
		},
		directory: "/workspace/foo/a",
		expectedFiles: []string{
			"workspace/foo/a",
		},
	},
	{
		files: map[string]string{
			"/workspace/foo/a": "baz1",
			"/workspace/foo/b": "baz2",
			"/workspace/baz":   "hey",
			"/kaniko/file":     "file",
		},
		directory: "/workspace",
		expectedFiles: []string{
			"workspace/foo/a",
			"workspace/foo/b",
			"workspace/baz",
			"workspace",
			"workspace/foo",
		},
	},
	{
		files: map[string]string{
			"/workspace/foo/a": "baz1",
			"/workspace/foo/b": "baz2",
		},
		directory: "",
		expectedFiles: []string{
			"workspace/foo/a",
			"workspace/foo/b",
			"workspace",
			"workspace/foo",
			".",
		},
	},
}

func Test_RelativeFiles(t *testing.T) {
	for _, test := range tests {
		testDir := t.TempDir()
		if err := testutil.SetupFiles(testDir, test.files); err != nil {
			t.Fatalf("err setting up files: %v", err)
		}
		actualFiles, err := RelativeFiles(test.directory, testDir)
		sort.Strings(actualFiles)
		sort.Strings(test.expectedFiles)
		testutil.CheckErrorAndDeepEqual(t, false, err, test.expectedFiles, actualFiles)
	}
}

// Test_RelativeFiles_root_is_a_mount_point checks that the files of a root
// that is a mount point, as a build context usually is, are listed whatever
// characters the path of the root holds. The mount point puts every one of
// them on the ignore list.
func Test_RelativeFiles_root_is_a_mount_point(t *testing.T) {
	testCases := []struct {
		description string
		// root is the path of the root below a temporary directory.
		root string
	}{
		{description: "plain", root: "ctx"},
		{description: "space", root: "my ctx"},
		{description: "bracket", root: "ctx[1]"},
		{description: "backslash", root: `ctx\x`},
		{description: "tab and newline", root: "ctx\ta\nb"},
		{description: "star", root: "ctx*1"},
		{description: "question mark", root: "ctx?1"},
		{description: "bracket in a parent", root: "vol[1]/ctx"},
		{description: "backslash in a parent", root: `vol\x/ctx`},
	}
	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), tc.root)
			for _, file := range []string{"Dockerfile", "a.txt", "sub/b.txt"} {
				path := filepath.Join(root, file)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(file), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			ignoreMountPoints(t, root)
			if err := InitIgnoreList(); err != nil {
				t.Fatal(err)
			}
			// Without this the test would say nothing about the root.
			if !CheckIgnoreList(filepath.Join(root, "a.txt")) {
				t.Fatalf("the files of %q are not on the ignore list", root)
			}

			for fp, expected := range map[string][]string{
				"":      {".", "Dockerfile", "a.txt", "sub", "sub/b.txt"},
				"sub":   {"sub", "sub/b.txt"},
				"a.txt": {"a.txt"},
			} {
				actual, err := RelativeFiles(fp, root)
				sort.Strings(actual)
				testutil.CheckErrorAndDeepEqual(t, false, err, expected, actual)
			}
		})
	}
}

func Test_ParentDirectories(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		rootDir  string
		expected []string
	}{
		{
			name:    "regular path",
			path:    "/path/to/dir",
			rootDir: "/",
			expected: []string{
				"/",
				"/path",
				"/path/to",
			},
		},
		{
			name:    "current directory",
			path:    ".",
			rootDir: "/",
			expected: []string{
				"/",
			},
		},
		{
			name:    "non / root directory",
			path:    "/tmp/kaniko/test/another/dir",
			rootDir: "/tmp/kaniko/",
			expected: []string{
				"/tmp/kaniko",
				"/tmp/kaniko/test",
				"/tmp/kaniko/test/another",
			},
		},
		{
			name:    "non / root director same path",
			path:    "/tmp/123",
			rootDir: "/tmp/123",
			expected: []string{
				"/tmp/123",
			},
		},
		{
			name:    "non / root directory path",
			path:    "/tmp/120162240/kaniko",
			rootDir: "/tmp/120162240",
			expected: []string{
				"/tmp/120162240",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := config.RootDir
			defer func() { config.RootDir = original }()
			config.RootDir = tt.rootDir
			actual := ParentDirectories(tt.path)

			testutil.CheckErrorAndDeepEqual(t, false, nil, tt.expected, actual)
		})
	}
}

func Test_ParentDirectoriesWithoutLeadingSlash(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected []string
	}{
		{
			name: "regular path",
			path: "/path/to/dir",
			expected: []string{
				"/",
				"path",
				"path/to",
			},
		},
		{
			name: "current directory",
			path: ".",
			expected: []string{
				"/",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			actual := ParentDirectoriesWithoutLeadingSlash(tt.path)
			testutil.CheckErrorAndDeepEqual(t, false, nil, tt.expected, actual)
		})
	}
}

func Test_CheckIgnoreList(t *testing.T) {
	type args struct {
		path       string
		ignorelist []IgnoreListEntry
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{
			name: "file ignored",
			args: args{
				path:       "/foo",
				ignorelist: []IgnoreListEntry{{Path: "/foo"}},
			},
			want: true,
		},
		{
			name: "directory ignored",
			args: args{
				path:       "/foo/bar",
				ignorelist: []IgnoreListEntry{{Path: "/foo"}},
			},
			want: true,
		},
		{
			name: "grandparent ignored",
			args: args{
				path:       "/foo/bar/baz",
				ignorelist: []IgnoreListEntry{{Path: "/foo"}},
			},
			want: true,
		},
		{
			name: "sibling ignored",
			args: args{
				path:       "/foo/bar/baz",
				ignorelist: []IgnoreListEntry{{Path: "/foo/bat"}},
			},
			want: false,
		},
		{
			name: "prefix match only ",
			args: args{
				path:       "/tmp/apt-key-gpghome.xft/gpg.key",
				ignorelist: []IgnoreListEntry{{Path: "/tmp/apt-key-gpghome.*", PrefixMatchOnly: true}},
			},
			want: true,
		},
		{
			name: "prefix match only does not ignore the path of the entry itself",
			args: args{
				path:       "/tmp/apt-key-gpghome.xft",
				ignorelist: []IgnoreListEntry{{Path: "/tmp/apt-key-gpghome.*", PrefixMatchOnly: true}},
			},
			want: false,
		},
		{
			name: "prefix match only, a path as it is: what is below it is ignored",
			args: args{
				path:       "/tmp/keys[1]/gpg.key",
				ignorelist: []IgnoreListEntry{{Path: "/tmp/keys[1]", PrefixMatchOnly: true, Literal: true}},
			},
			want: true,
		},
		{
			name: "prefix match only, a path as it is: the path itself is not ignored",
			args: args{
				path:       "/tmp/keys[1]",
				ignorelist: []IgnoreListEntry{{Path: "/tmp/keys[1]", PrefixMatchOnly: true, Literal: true}},
			},
			want: false,
		},
		{
			// --ignore-path takes any text. A malformed pattern matches nothing.
			name: "malformed pattern",
			args: args{
				path:       "/bad[/file",
				ignorelist: []IgnoreListEntry{{Path: "/bad["}},
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := ignorelist
			defer func() {
				ignorelist = original
			}()
			ignorelist = tt.args.ignorelist
			got := CheckIgnoreList(tt.args.path)
			if got != tt.want {
				t.Errorf("CheckIgnoreList() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestHasFilepathPrefix(t *testing.T) {
	type args struct {
		path            string
		prefix          string
		prefixMatchOnly bool
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{
			name: "parent",
			args: args{
				path:            "/foo/bar",
				prefix:          "/foo",
				prefixMatchOnly: false,
			},
			want: true,
		},
		{
			name: "nested parent",
			args: args{
				path:            "/foo/bar/baz",
				prefix:          "/foo/bar",
				prefixMatchOnly: false,
			},
			want: true,
		},
		{
			name: "sibling",
			args: args{
				path:            "/foo/bar",
				prefix:          "/bar",
				prefixMatchOnly: false,
			},
			want: false,
		},
		{
			name: "nested sibling",
			args: args{
				path:            "/foo/bar/baz",
				prefix:          "/foo/bar",
				prefixMatchOnly: false,
			},
			want: true,
		},
		{
			name: "name prefix",
			args: args{
				path:            "/foo2/bar",
				prefix:          "/foo",
				prefixMatchOnly: false,
			},
			want: false,
		},
		{
			name: "prefix match only (volume)",
			args: args{
				path:            "/foo",
				prefix:          "/foo",
				prefixMatchOnly: true,
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := HasFilepathPrefix(tt.args.path, tt.args.prefix, tt.args.prefixMatchOnly); got != tt.want {
				t.Errorf("HasFilepathPrefix() = %v, want %v", got, tt.want)
			}
		})
	}
}

func BenchmarkHasFilepathPrefix(b *testing.B) {
	tests := []struct {
		path            string
		prefix          string
		prefixMatchOnly bool
	}{
		{
			path:            "/foo/bar",
			prefix:          "/foo",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz",
			prefix:          "/foo",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz/foo",
			prefix:          "/foo",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz/foo/foobar",
			prefix:          "/foo",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar",
			prefix:          "/foo/bar",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz",
			prefix:          "/foo/bar",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz/foo",
			prefix:          "/foo/bar",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz/foo/foobar",
			prefix:          "/foo/bar",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar",
			prefix:          "/foo/bar/baz",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz",
			prefix:          "/foo/bar/baz",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz/foo",
			prefix:          "/foo/bar/baz",
			prefixMatchOnly: true,
		},
		{
			path:            "/foo/bar/baz/foo/foobar",
			prefix:          "/foo/bar/baz",
			prefixMatchOnly: true,
		},
	}
	for _, ts := range tests {
		name := fmt.Sprint("PathDepth=", strings.Count(ts.path, "/"), ",PrefixDepth=", strings.Count(ts.prefix, "/"))
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				HasFilepathPrefix(ts.path, ts.prefix, ts.prefixMatchOnly)
			}
		})
	}
}

type checker func(root string, t *testing.T)

func fileExists(p string) checker {
	return func(root string, t *testing.T) {
		_, err := os.Stat(filepath.Join(root, p))
		if err != nil {
			t.Fatalf("File %s does not exist", filepath.Join(root, p))
		}
	}
}

func fileMatches(p string, c []byte) checker {
	return func(root string, t *testing.T) {
		actual, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatalf("error reading file: %s", p)
		}
		if !reflect.DeepEqual(actual, c) {
			t.Errorf("file contents do not match. %v!=%v", actual, c)
		}
	}
}

func timesMatch(p string, fTime time.Time) checker {
	return func(root string, t *testing.T) {
		fi, err := os.Stat(filepath.Join(root, p))
		if err != nil {
			t.Fatalf("error statting file %s", p)
		}

		if fi.ModTime().UTC() != fTime.UTC() {
			t.Errorf("Expected modtime to equal %v but was %v", fTime, fi.ModTime())
		}
	}
}

func permissionsMatch(p string, perms os.FileMode) checker {
	return func(root string, t *testing.T) {
		fi, err := os.Stat(filepath.Join(root, p))
		if err != nil {
			t.Fatalf("error statting file %s", p)
		}
		if fi.Mode() != perms {
			t.Errorf("Permissions do not match. %s != %s", fi.Mode(), perms)
		}
	}
}

func linkPointsTo(src, dst string) checker {
	return func(root string, t *testing.T) {
		link := filepath.Join(root, src)
		got, err := os.Readlink(link)
		if err != nil {
			t.Fatalf("error reading link %s: %s", link, err)
		}
		if got != dst {
			t.Errorf("link destination does not match: %s != %s", got, dst)
		}
	}
}

func filesAreHardlinks(first, second string) checker {
	return func(root string, t *testing.T) {
		fi1, err := os.Stat(filepath.Join(root, first))
		if err != nil {
			t.Fatalf("error getting file %s", first)
		}
		fi2, err := os.Stat(filepath.Join(root, second))
		if err != nil {
			t.Fatalf("error getting file %s", second)
		}
		stat1 := getSyscallStatT(fi1)
		stat2 := getSyscallStatT(fi2)
		if stat1.Ino != stat2.Ino {
			t.Errorf("%s and %s aren't hardlinks as they dont' have the same inode", first, second)
		}
	}
}

func fileHeader(name string, contents string, mode int64, fTime time.Time) *tar.Header {
	return &tar.Header{
		Name:       name,
		Size:       int64(len(contents)),
		Mode:       mode,
		Typeflag:   tar.TypeReg,
		Uid:        os.Getuid(),
		Gid:        os.Getgid(),
		AccessTime: fTime,
		ModTime:    fTime,
	}
}

func linkHeader(name, linkname string) *tar.Header {
	return &tar.Header{
		Name:     name,
		Size:     0,
		Typeflag: tar.TypeSymlink,
		Linkname: linkname,
	}
}

func hardlinkHeader(name, linkname string) *tar.Header {
	return &tar.Header{
		Name:     name,
		Size:     0,
		Typeflag: tar.TypeLink,
		Linkname: linkname,
	}
}

func dirHeader(name string, mode int64) *tar.Header {
	return &tar.Header{
		Name:     name,
		Size:     0,
		Typeflag: tar.TypeDir,
		Mode:     mode,
		Uid:      os.Getuid(),
		Gid:      os.Getgid(),
	}
}

func createUncompressedTar(fileContents map[string]string, tarFileName, testDir string) error {
	if err := testutil.SetupFiles(testDir, fileContents); err != nil {
		return err
	}
	tarFile, err := os.Create(filepath.Join(testDir, tarFileName))
	if err != nil {
		return err
	}
	t := NewTar(tarFile)
	defer t.Close()
	for file := range fileContents {
		filePath := filepath.Join(testDir, file)
		if err := t.AddFileToTar(filePath); err != nil {
			return err
		}
	}
	return nil
}

func Test_UnTar(t *testing.T) {
	tcs := []struct {
		name             string
		setupTarContents map[string]string
		tarFileName      string
		destination      string
		expectedFileList []string
		errorExpected    bool
	}{
		{
			name: "multfile tar",
			setupTarContents: map[string]string{
				"foo/file1": "hello World",
				"bar/file1": "hello World",
				"bar/file2": "hello World",
				"file1":     "hello World",
			},
			tarFileName:      "test.tar",
			destination:      "/",
			expectedFileList: []string{"foo/file1", "bar/file1", "bar/file2", "file1"},
			errorExpected:    false,
		},
		{
			name:             "empty tar",
			setupTarContents: map[string]string{},
			tarFileName:      "test.tar",
			destination:      "/",
			expectedFileList: nil,
			errorExpected:    false,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			testDir := t.TempDir()
			if err := createUncompressedTar(tc.setupTarContents, tc.tarFileName, testDir); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(filepath.Join(testDir, tc.tarFileName))
			if err != nil {
				t.Fatal(err)
			}
			fileList, err := UnTar(file, tc.destination)
			if err != nil {
				t.Fatal(err)
			}
			// update expectedFileList to take into factor temp directory
			for i, file := range tc.expectedFileList {
				tc.expectedFileList[i] = filepath.Join(testDir, file)
			}
			// sort both slices to ensure objects are in the same order for deep equals
			sort.Strings(tc.expectedFileList)
			sort.Strings(fileList)
			testutil.CheckErrorAndDeepEqual(t, tc.errorExpected, err, tc.expectedFileList, fileList)
		})
	}
}

func TestExtractFile(t *testing.T) {
	type tc struct {
		name     string
		hdrs     []*tar.Header
		tmpdir   string
		contents []byte
		checkers []checker
	}

	defaultTestTime, err := time.Parse(time.RFC3339, "1912-06-23T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}

	tcs := []tc{
		{
			name:     "normal file",
			contents: []byte("helloworld"),
			hdrs:     []*tar.Header{fileHeader("./bar", "helloworld", 0o644, defaultTestTime)},
			checkers: []checker{
				fileExists("/bar"),
				fileMatches("/bar", []byte("helloworld")),
				permissionsMatch("/bar", 0o644),
				timesMatch("/bar", defaultTestTime),
			},
		},
		{
			name:     "normal file, directory does not exist",
			contents: []byte("helloworld"),
			hdrs:     []*tar.Header{fileHeader("./foo/bar", "helloworld", 0o644, defaultTestTime)},
			checkers: []checker{
				fileExists("/foo/bar"),
				fileMatches("/foo/bar", []byte("helloworld")),
				permissionsMatch("/foo/bar", 0o644),
				permissionsMatch("/foo", 0o755|os.ModeDir),
			},
		},
		{
			name:     "normal file, directory is created after",
			contents: []byte("helloworld"),
			hdrs: []*tar.Header{
				fileHeader("./foo/bar", "helloworld", 0o644, defaultTestTime),
				dirHeader("./foo", 0o722),
			},
			checkers: []checker{
				fileExists("/foo/bar"),
				fileMatches("/foo/bar", []byte("helloworld")),
				permissionsMatch("/foo/bar", 0o644),
				permissionsMatch("/foo", 0o722|os.ModeDir),
			},
		},
		{
			name: "symlink",
			hdrs: []*tar.Header{linkHeader("./bar", "bar/bat")},
			checkers: []checker{
				linkPointsTo("/bar", "bar/bat"),
			},
		},
		{
			name: "symlink relative path",
			hdrs: []*tar.Header{linkHeader("./bar", "./foo/bar/baz")},
			checkers: []checker{
				linkPointsTo("/bar", "./foo/bar/baz"),
			},
		},
		{
			name: "symlink parent does not exist",
			hdrs: []*tar.Header{linkHeader("./foo/bar/baz", "../../bat")},
			checkers: []checker{
				linkPointsTo("/foo/bar/baz", "../../bat"),
			},
		},
		{
			name: "symlink parent does not exist 2",
			hdrs: []*tar.Header{linkHeader("./foo/bar/baz", "../../bat")},
			checkers: []checker{
				linkPointsTo("/foo/bar/baz", "../../bat"),
				permissionsMatch("/foo", 0o755|os.ModeDir),
				permissionsMatch("/foo/bar", 0o755|os.ModeDir),
			},
		},
		{
			name:   "hardlink",
			tmpdir: "/tmp/hardlink",
			hdrs: []*tar.Header{
				fileHeader("/bin/gzip", "gzip-binary", 0o751, defaultTestTime),
				hardlinkHeader("/bin/uncompress", "/bin/gzip"),
			},
			checkers: []checker{
				fileExists("/bin/gzip"),
				filesAreHardlinks("/bin/uncompress", "/bin/gzip"),
			},
		},
		{
			name:     "file with setuid bit",
			contents: []byte("helloworld"),
			hdrs:     []*tar.Header{fileHeader("./bar", "helloworld", 0o4644, defaultTestTime)},
			checkers: []checker{
				fileExists("/bar"),
				fileMatches("/bar", []byte("helloworld")),
				permissionsMatch("/bar", 0o644|os.ModeSetuid),
			},
		},
		{
			name:     "dir with sticky bit",
			contents: []byte("helloworld"),
			hdrs: []*tar.Header{
				dirHeader("./foo", 0o1755),
				fileHeader("./foo/bar", "helloworld", 0o644, defaultTestTime),
			},
			checkers: []checker{
				fileExists("/foo/bar"),
				fileMatches("/foo/bar", []byte("helloworld")),
				permissionsMatch("/foo/bar", 0o644),
				permissionsMatch("/foo", 0o755|os.ModeDir|os.ModeSticky),
			},
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			tc := tc
			t.Parallel()
			r := ""

			if tc.tmpdir != "" {
				r = tc.tmpdir
			} else {
				r = t.TempDir()
			}
			defer os.RemoveAll(r)

			for _, hdr := range tc.hdrs {
				if err := ExtractFile(r, hdr, filepath.Clean(hdr.Name), bytes.NewReader(tc.contents)); err != nil {
					t.Fatal(err)
				}
			}
			for _, checker := range tc.checkers {
				checker(r, t)
			}
		})
	}
}

func TestExtractFile_PathTraversal(t *testing.T) {
	defaultTestTime, err := time.Parse(time.RFC3339, "1912-06-23T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("regular file with dotdot", func(t *testing.T) {
		dest := t.TempDir()
		hdr := fileHeader("../outside.txt", "data", 0o644, defaultTestTime)
		err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader([]byte("data")))
		if err == nil {
			t.Fatal("expected error for parent directory reference, got nil")
		}
		if _, statErr := os.Stat(filepath.Join(dest, "..", "outside.txt")); statErr == nil {
			t.Fatal("file was written outside dest")
		}
	})

	t.Run("directory with dotdot", func(t *testing.T) {
		dest := t.TempDir()
		hdr := dirHeader("../outsidedir", 0o755)
		err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader(nil))
		if err == nil {
			t.Fatal("expected error for parent directory reference, got nil")
		}
	})

	t.Run("nested dotdot", func(t *testing.T) {
		dest := t.TempDir()
		hdr := fileHeader("foo/../../outside.txt", "data", 0o644, defaultTestTime)
		err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader([]byte("data")))
		if err == nil {
			t.Fatal("expected error for parent directory reference, got nil")
		}
	})

	t.Run("hardlink target outside dest", func(t *testing.T) {
		dest := t.TempDir()
		legitimateHdr := fileHeader("./legit.txt", "hello", 0o644, defaultTestTime)
		if err := ExtractFile(dest, legitimateHdr, filepath.Clean(legitimateHdr.Name), bytes.NewReader([]byte("hello"))); err != nil {
			t.Fatal(err)
		}
		hdr := hardlinkHeader("./link", "../somefile")
		err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader(nil))
		if err == nil {
			t.Fatal("expected error for hardlink target outside dest, got nil")
		}
		if !strings.Contains(err.Error(), "references parent directory") {
			t.Fatalf("expected 'references parent directory' in error, got: %v", err)
		}
	})

	t.Run("hardlink with absolute target is confined", func(t *testing.T) {
		dest := t.TempDir()
		// Create a file inside dest so there is something to link to after
		// securejoin confines the absolute path.
		legitimateHdr := fileHeader("etc/passwd", "confined", 0o644, defaultTestTime)
		if err := ExtractFile(dest, legitimateHdr, filepath.Clean(legitimateHdr.Name), bytes.NewReader([]byte("confined"))); err != nil {
			t.Fatal(err)
		}
		// Hardlink with absolute target — securejoin should confine it to dest.
		hdr := hardlinkHeader("./link", "/etc/passwd")
		err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader(nil))
		if err != nil {
			t.Fatalf("hardlink with absolute target should be confined, not rejected: %v", err)
		}
		// The link must resolve inside dest, not to the real /etc/passwd.
		got, err := os.ReadFile(filepath.Join(dest, "link"))
		if err != nil {
			t.Fatalf("reading link: %v", err)
		}
		if string(got) != "confined" {
			t.Fatalf("link content = %q, want %q (should point inside dest)", got, "confined")
		}
	})

	t.Run("file through symlink is confined", func(t *testing.T) {
		dest := t.TempDir()
		outsideDir := t.TempDir()

		// Create a symlink inside dest that points outside.
		symlinkHdr := linkHeader("./extlink", outsideDir)
		err := ExtractFile(dest, symlinkHdr, filepath.Clean(symlinkHdr.Name), bytes.NewReader(nil))
		if err != nil {
			t.Fatalf("symlink creation should succeed (absolute target is allowed): %v", err)
		}

		// Verify the symlink was actually created on disk.
		target, err := os.Readlink(filepath.Join(dest, "extlink"))
		if err != nil {
			t.Fatalf("symlink was not created: %v", err)
		}
		if target != outsideDir {
			t.Fatalf("symlink target = %q, want %q", target, outsideDir)
		}

		// Try to write a file through the symlink.
		writeHdr := fileHeader("./extlink/written.txt", "data", 0o644, defaultTestTime)
		if err := ExtractFile(dest, writeHdr, filepath.Clean(writeHdr.Name), bytes.NewReader([]byte("data"))); err != nil {
			t.Fatalf("write through symlink should succeed (confined), got: %v", err)
		}

		// The file must not appear outside dest.
		if _, statErr := os.Stat(filepath.Join(outsideDir, "written.txt")); statErr == nil {
			t.Fatal("file was written outside dest through symlink")
		}
		// SecureJoin resolves the absolute target relative to dest, so the
		// file lands at dest/<outsideDir>/written.txt.
		confined := filepath.Join(dest, outsideDir, "written.txt")
		if got, err := os.ReadFile(confined); err != nil || string(got) != "data" {
			t.Fatalf("want %q at %s, got %q (err=%v)", "data", confined, got, err)
		}
	})

	t.Run("symlink with relative escaping target is created but write-through is confined", func(t *testing.T) {
		// A symlink whose target lexically escapes dest must still be created
		// verbatim (this is how real base images ship, e.g. amazoncorretto's
		// cacerts -> ../../../../../../../../../../etc/pki/java/cacerts). The
		// traversal protection is enforced when a later entry writes *through*
		// the symlink, not by rejecting the link target.
		dest := t.TempDir()
		hdr := linkHeader("./link", "../outside")
		if err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader(nil)); err != nil {
			t.Fatalf("symlink with relative escaping target should be created, not rejected: %v", err)
		}
		target, err := os.Readlink(filepath.Join(dest, "link"))
		if err != nil {
			t.Fatalf("symlink was not created: %v", err)
		}
		if target != "../outside" {
			t.Fatalf("symlink target = %q, want %q (stored verbatim)", target, "../outside")
		}

		// Writing through the symlink must stay inside dest. SecureJoin on the
		// parent resolves "link" and clamps it within dest, so the file lands at
		// dest/outside/written.txt, never at the sibling ../outside.
		writeHdr := fileHeader("./link/written.txt", "data", 0o644, defaultTestTime)
		if err := ExtractFile(dest, writeHdr, filepath.Clean(writeHdr.Name), bytes.NewReader([]byte("data"))); err != nil {
			t.Fatalf("write through symlink should succeed (confined), got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(filepath.Dir(dest), "outside", "written.txt")); statErr == nil {
			t.Fatal("file was written outside dest through symlink")
		}
		if _, statErr := os.Stat(filepath.Join(dest, "outside", "written.txt")); statErr != nil {
			t.Fatalf("write was not confined to dest/outside as expected: %v", statErr)
		}
	})

	t.Run("regular file overwriting a pre-existing escaping symlink is contained", func(t *testing.T) {
		// A tar can ship an (absolute or relative) escaping symlink and then a
		// regular file at the SAME name. The write must NOT follow the symlink
		// to its target: FilepathExists uses Lstat and the entry is removed
		// before os.Create, so a fresh regular file is written inside dest.
		outsideDir := t.TempDir() // sibling of dest, must stay untouched
		escaped := filepath.Join(outsideDir, "pwned")
		dest := t.TempDir()

		// 1) create the escaping symlink: ./evil -> <outsideDir>/pwned
		linkHdr := linkHeader("./evil", escaped)
		if err := ExtractFile(dest, linkHdr, filepath.Clean(linkHdr.Name), bytes.NewReader(nil)); err != nil {
			t.Fatalf("symlink creation should succeed: %v", err)
		}
		// 2) write a regular file at the same name with attacker content
		fileHdr := fileHeader("./evil", "attacker", 0o644, defaultTestTime)
		if err := ExtractFile(dest, fileHdr, filepath.Clean(fileHdr.Name), bytes.NewReader([]byte("attacker"))); err != nil {
			t.Fatalf("overwriting symlink with file should succeed: %v", err)
		}
		// dest/evil must now be a regular file (the symlink was Lstat-removed
		// before os.Create), not a symlink, and must hold the written content.
		fi, err := os.Lstat(filepath.Join(dest, "evil"))
		if err != nil {
			t.Fatalf("lstat dest/evil: %v", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			t.Fatal("dest/evil is still a symlink; should be a regular file")
		}
		got, err := os.ReadFile(filepath.Join(dest, "evil"))
		if err != nil {
			t.Fatalf("reading dest/evil: %v", err)
		}
		if string(got) != "attacker" {
			t.Fatalf("dest/evil content = %q, want %q (write not confined in-dest)", got, "attacker")
		}
		// And nothing was created at the symlink target outside dest.
		if _, statErr := os.Stat(escaped); statErr == nil {
			t.Fatalf("write followed the symlink and escaped to %s", escaped)
		}
	})

	t.Run("TypeDir must not chmod a directory outside dest via a pre-existing symlink", func(t *testing.T) {
		// PSEC-1492 High: an escaping symlink (now stored verbatim) followed by
		// a same-name directory entry must not let MkdirAllWithPermissions
		// follow the symlink and chmod/chown the external target. The symlink is
		// removed before the directory is created. Fails before the TypeDir fix.
		outsideDir := t.TempDir()
		victim := filepath.Join(outsideDir, "victim")
		if err := os.Mkdir(victim, 0o700); err != nil {
			t.Fatal(err)
		}
		dest := t.TempDir()

		// 1) escaping symlink ./evil -> <outsideDir>/victim
		linkHdr := linkHeader("./evil", victim)
		if err := ExtractFile(dest, linkHdr, filepath.Clean(linkHdr.Name), bytes.NewReader(nil)); err != nil {
			t.Fatalf("symlink creation should succeed: %v", err)
		}
		// 2) same-name directory entry with an attacker-controlled mode
		dHdr := dirHeader("./evil", 0o777)
		if err := ExtractFile(dest, dHdr, filepath.Clean(dHdr.Name), bytes.NewReader(nil)); err != nil {
			t.Fatalf("dir creation should succeed: %v", err)
		}

		// The external victim's mode must be unchanged (not chmod'd to 0777).
		vi, err := os.Lstat(victim)
		if err != nil {
			t.Fatalf("lstat victim: %v", err)
		}
		if vi.Mode().Perm() != 0o700 {
			t.Fatalf("external dir mode changed to %o; chmod escaped through the symlink", vi.Mode().Perm())
		}
		// dest/evil must now be a real directory, not the symlink.
		di, err := os.Lstat(filepath.Join(dest, "evil"))
		if err != nil {
			t.Fatalf("lstat dest/evil: %v", err)
		}
		if di.Mode()&os.ModeSymlink != 0 {
			t.Fatal("dest/evil is still a symlink; should be a real directory")
		}
		if !di.IsDir() {
			t.Fatal("dest/evil is not a directory")
		}
	})

	t.Run("entry whose parent is a symlink loop is skipped", func(t *testing.T) {
		// SecureJoin returns ELOOP for a parent path containing a symlink loop.
		// The entry must be skipped (returns nil, writes nothing) rather than
		// written through an unresolved lexical path (PSEC-1492 ELOOP fallback).
		dest := t.TempDir()
		// Build a loop inside dest: a -> b, b -> a.
		if err := ExtractFile(dest, linkHeader("./a", "b"), "a", bytes.NewReader(nil)); err != nil {
			t.Fatalf("creating symlink a: %v", err)
		}
		if err := ExtractFile(dest, linkHeader("./b", "a"), "b", bytes.NewReader(nil)); err != nil {
			t.Fatalf("creating symlink b: %v", err)
		}
		// An entry under the looping path must be skipped without error.
		hdr := fileHeader("./a/foo.txt", "data", 0o644, defaultTestTime)
		if err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader([]byte("data"))); err != nil {
			t.Fatalf("entry under symlink loop should be skipped (nil), got: %v", err)
		}
		// Nothing should have been written under the looping parent.
		if _, err := os.Lstat(filepath.Join(dest, "a", "foo.txt")); err == nil {
			t.Fatal("file was written under a symlink-loop parent")
		}
	})

	t.Run("symlink with excess-dotdot target (amazoncorretto cacerts) is allowed", func(t *testing.T) {
		// Regression test for the #326/#330 symlink target check: a symlink
		// deep in the tree whose target has more ".." than its depth resolves
		// to the root at follow time and must not be rejected.
		dest := t.TempDir()
		name := "usr/lib/jvm/java-21-amazon-corretto/lib/security/cacerts"
		target := "../../../../../../../../../../etc/pki/java/cacerts"
		hdr := linkHeader(name, target)
		if err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader(nil)); err != nil {
			t.Fatalf("excess-dotdot symlink should be allowed: %v", err)
		}
		got, err := os.Readlink(filepath.Join(dest, name))
		if err != nil {
			t.Fatalf("symlink was not created: %v", err)
		}
		if got != target {
			t.Fatalf("symlink target = %q, want %q (stored verbatim)", got, target)
		}
	})

	t.Run("absolute symlink target resolves within dest", func(t *testing.T) {
		dest := t.TempDir()
		hdr := linkHeader("./link", "/subdir/target")
		err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader(nil))
		if err != nil {
			t.Fatalf("absolute symlink within dest should be allowed: %v", err)
		}
	})

	t.Run("relative symlink within dest is allowed", func(t *testing.T) {
		dest := t.TempDir()
		os.MkdirAll(filepath.Join(dest, "foo"), 0o755)
		hdr := linkHeader("./foo/link", "../bar")
		err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader(nil))
		if err != nil {
			t.Fatalf("symlink within dest should be allowed: %v", err)
		}
	})

	t.Run("legitimate file succeeds", func(t *testing.T) {
		dest := t.TempDir()
		hdr := fileHeader("./subdir/file.txt", "content", 0o644, defaultTestTime)
		err := ExtractFile(dest, hdr, filepath.Clean(hdr.Name), bytes.NewReader([]byte("content")))
		if err != nil {
			t.Fatalf("legitimate extraction should succeed: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(dest, "subdir", "file.txt"))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "content" {
			t.Fatalf("file contents = %q, want %q", got, "content")
		}
	})
}

// TestExtractFile_IgnoreListThroughSymlink checks that an entry is skipped
// when its resolved location, not just its name, is in the ignore list. A
// symlink extracted earlier can route a regular file's path, or a hardlink's
// target, into an ignored directory such as /kaniko.
func TestExtractFile_IgnoreListThroughSymlink(t *testing.T) {
	tests := []struct {
		name string
		// destIgnored puts dest itself in the ignore list, as when
		// COPY --from=<image> extracts the image into /kaniko/<name>.
		// Otherwise dest/kaniko is ignored and dest plays the role of "/".
		destIgnored bool
		// prefixOnly registers dest/kaniko the way VOLUME paths are
		// registered, matching only paths below it.
		prefixOnly bool
		// relativeDest passes dest to ExtractFile relative to the working
		// directory.
		relativeDest bool
		// cwdRoot runs from "/" with dest not ignored, as when ADD extracts a
		// local tarball into a directory below the root.
		cwdRoot bool
		// ignoredDir names the ignored directory below dest; the default is
		// "kaniko". A row that runs from "/" needs another name, because
		// "kaniko/..." resolves against "/" to the real, ignored /kaniko.
		ignoredDir string
		// symlink, if set, is extracted first as "escape -> symlink".
		symlink string
		hdr     *tar.Header
		body    string
		// path is where the entry would appear, relative to dest.
		path string
		// existing puts a file at path first, as a lower layer would. A
		// skipped or rejected entry must leave it alone.
		existing    bool
		wantSkipped bool
		wantErr     bool
		// wantWarn is set where the check on the resolved target skips a
		// hardlink, which logs a warning.
		wantWarn bool
	}{
		{
			name:        "regular file into ignored dir",
			hdr:         fileHeader("kaniko/probe", "probe", 0o644, time.Unix(0, 0)),
			body:        "probe",
			path:        "kaniko/probe",
			wantSkipped: true,
		},
		{
			name:        "regular file through absolute symlink into ignored dir",
			symlink:     "/kaniko",
			hdr:         fileHeader("escape/probe", "probe", 0o644, time.Unix(0, 0)),
			body:        "probe",
			path:        "kaniko/probe",
			wantSkipped: true,
		},
		{
			name:        "hardlink to ignored file",
			hdr:         hardlinkHeader("probe", "kaniko/secret"),
			path:        "probe",
			wantSkipped: true,
		},
		{
			name:        "hardlink through absolute symlink to ignored file",
			wantWarn:    true,
			symlink:     "/kaniko",
			hdr:         hardlinkHeader("probe", "escape/secret"),
			path:        "probe",
			wantSkipped: true,
		},
		{
			name:        "hardlink through relative symlink to ignored file",
			wantWarn:    true,
			symlink:     "kaniko",
			hdr:         hardlinkHeader("probe", "escape/secret"),
			path:        "probe",
			wantSkipped: true,
		},
		{
			name:        "hardlink whose target is an absolute symlink to ignored file",
			wantWarn:    true,
			symlink:     "/kaniko/secret",
			hdr:         hardlinkHeader("probe", "escape"),
			path:        "probe",
			wantSkipped: true,
		},
		{
			name:        "hardlink whose target is a relative symlink to ignored file",
			wantWarn:    true,
			symlink:     "kaniko/secret",
			hdr:         hardlinkHeader("probe", "escape"),
			path:        "probe",
			wantSkipped: true,
		},
		{
			name:        "hardlink through symlink to file under prefix-only entry",
			wantWarn:    true,
			prefixOnly:  true,
			symlink:     "/kaniko",
			hdr:         hardlinkHeader("probe", "escape/secret"),
			path:        "probe",
			wantSkipped: true,
		},
		{
			name:        "direct hardlink into volume below non-root dest",
			wantWarn:    true,
			cwdRoot:     true,
			prefixOnly:  true,
			ignoredDir:  "data",
			hdr:         hardlinkHeader("probe", "data/secret"),
			path:        "probe",
			wantSkipped: true,
		},
		{
			name:         "hardlink through symlink to ignored file with relative dest",
			wantWarn:     true,
			relativeDest: true,
			symlink:      "/kaniko",
			hdr:          hardlinkHeader("probe", "escape/secret"),
			path:         "probe",
			wantSkipped:  true,
		},
		{
			name:        "skipped direct hardlink keeps existing file at its path",
			hdr:         hardlinkHeader("probe", "kaniko/secret"),
			path:        "probe",
			existing:    true,
			wantSkipped: true,
		},
		{
			name:        "skipped hardlink through symlink keeps existing file at its path",
			wantWarn:    true,
			symlink:     "/kaniko",
			hdr:         hardlinkHeader("probe", "escape/secret"),
			path:        "probe",
			existing:    true,
			wantSkipped: true,
		},
		{
			name:     "rejected dotdot hardlink keeps existing file at its path",
			hdr:      hardlinkHeader("probe", "../outside"),
			path:     "probe",
			existing: true,
			wantErr:  true,
		},
		{
			name: "hardlink to file outside ignored dir is created",
			hdr:  hardlinkHeader("probe", "target"),
			path: "probe",
		},
		{
			// The target is resolved before the symlink at the link's path
			// is removed to make way for the link.
			name:    "hardlink through a symlink at its own path links the resolved target",
			symlink: "/",
			hdr:     hardlinkHeader("escape", "escape/target"),
			path:    "escape",
		},
		{
			name:     "hardlink replaces existing file at its path",
			hdr:      hardlinkHeader("probe", "target"),
			path:     "probe",
			existing: true,
		},
		{
			name:        "regular file in ignored dest is created",
			destIgnored: true,
			hdr:         fileHeader("probe", "probe", 0o644, time.Unix(0, 0)),
			body:        "probe",
			path:        "probe",
		},
		{
			name:        "hardlink in ignored dest is created",
			destIgnored: true,
			hdr:         hardlinkHeader("probe", "target"),
			path:        "probe",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			// Start from the defaults: other tests leave entries behind, and on
			// a host where the temp dir is a mount, one of those can cover dest.
			original := ignorelist
			t.Cleanup(func() { ignorelist = original })
			ignorelist = append([]IgnoreListEntry{}, defaultIgnoreList...)
			// The executor chdirs to "/" before extracting. The hardlink branch
			// passes Linkname to filepath.Abs, so the working directory decides
			// what it checks: dest when dest plays "/", and "/" otherwise.
			ignored := filepath.Join(dest, "kaniko")
			if tc.ignoredDir != "" {
				ignored = filepath.Join(dest, tc.ignoredDir)
			}
			switch {
			case tc.destIgnored:
				t.Chdir("/")
				AddToIgnoreList(IgnoreListEntry{Path: dest})
			case tc.relativeDest:
				t.Chdir(filepath.Dir(dest))
				AddToIgnoreList(IgnoreListEntry{Path: ignored})
			case tc.cwdRoot:
				t.Chdir("/")
				AddToIgnoreList(IgnoreListEntry{Path: ignored, PrefixMatchOnly: tc.prefixOnly})
			default:
				t.Chdir(dest)
				AddToIgnoreList(IgnoreListEntry{Path: ignored, PrefixMatchOnly: tc.prefixOnly})
			}
			extractDest := dest
			if tc.relativeDest {
				extractDest = filepath.Base(dest)
			}

			// The ignored dir exists in the build container, not the image.
			if err := os.MkdirAll(ignored, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(ignored, "secret"), []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dest, "target"), []byte("target"), 0o644); err != nil {
				t.Fatal(err)
			}
			const lower = "lower layer"
			if tc.existing {
				if err := os.WriteFile(filepath.Join(dest, tc.path), []byte(lower), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.symlink != "" {
				sym := linkHeader("escape", tc.symlink)
				if err := ExtractFile(extractDest, sym, sym.Name, bytes.NewReader(nil)); err != nil {
					t.Fatalf("extracting escape -> %q: %v", tc.symlink, err)
				}
			}

			warnings := captureWarnings(t)
			err := ExtractFile(extractDest, tc.hdr, filepath.Clean(tc.hdr.Name), bytes.NewReader([]byte(tc.body)))
			if (err != nil) != tc.wantErr {
				t.Fatalf("entry %q (linkname %q, after escape -> %q): want error=%v, got %v",
					tc.hdr.Name, tc.hdr.Linkname, tc.symlink, tc.wantErr, err)
			}
			var skipWarnings []string
			for _, m := range warnings.messages {
				if strings.HasPrefix(m, "Skipping hardlink") {
					skipWarnings = append(skipWarnings, m)
				}
			}
			wantWarnings := 0
			if tc.wantWarn {
				wantWarnings = 1
			}
			if len(skipWarnings) != wantWarnings {
				t.Fatalf("entry %q (linkname %q, after escape -> %q): want %d skip warning(s), got %q",
					tc.hdr.Name, tc.hdr.Linkname, tc.symlink, wantWarnings, skipWarnings)
			}
			if tc.wantWarn && !strings.Contains(skipWarnings[0], tc.hdr.Linkname) {
				t.Fatalf("entry %q: want the skip warning to name target %q, got %q", tc.hdr.Name, tc.hdr.Linkname, skipWarnings[0])
			}
			got, readErr := os.ReadFile(filepath.Join(dest, tc.path))
			if tc.wantSkipped || tc.wantErr {
				if tc.existing && string(got) != lower {
					t.Fatalf("entry %q (linkname %q, after escape -> %q): want existing %s left as %q, got %q (read err=%v)",
						tc.hdr.Name, tc.hdr.Linkname, tc.symlink, tc.path, lower, got, readErr)
				}
				if !tc.existing && readErr == nil {
					t.Fatalf("entry %q (linkname %q, after escape -> %q, destIgnored=%v, prefixOnly=%v, relativeDest=%v): want skipped, but %s was created with %q",
						tc.hdr.Name, tc.hdr.Linkname, tc.symlink, tc.destIgnored, tc.prefixOnly, tc.relativeDest, tc.path, got)
				}
				return
			}
			want := tc.body
			if tc.hdr.Typeflag == tar.TypeLink {
				want = "target"
			}
			if readErr != nil || string(got) != want {
				t.Fatalf("entry %q (linkname %q, destIgnored=%v): want %s created with %q, got %q (read err=%v)",
					tc.hdr.Name, tc.hdr.Linkname, tc.destIgnored, tc.path, want, got, readErr)
			}
		})
	}
}

func TestExtractFile_SymlinkOverwrite(t *testing.T) {
	// Regression test: when a tar layer overwrites an existing symlink
	// (e.g. usr/bin/sh -> dash), SecureJoin must not follow the existing
	// symlink and write to the target. Otherwise dash becomes a
	// self-referential symlink (dash -> dash) and /bin/sh is broken.

	defaultTestTime, err := time.Parse(time.RFC3339, "1912-06-23T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("overwrite symlink in same directory", func(t *testing.T) {
		dest := t.TempDir()

		// Step 1: extract usr/bin/dash as a regular file.
		dashHdr := fileHeader("usr/bin/dash", "dash-binary", 0o755, defaultTestTime)
		if err := ExtractFile(dest, dashHdr, filepath.Clean(dashHdr.Name), bytes.NewReader([]byte("dash-binary"))); err != nil {
			t.Fatal(err)
		}

		// Step 2: extract usr/bin/sh -> dash (symlink).
		shHdr := linkHeader("usr/bin/sh", "dash")
		if err := ExtractFile(dest, shHdr, filepath.Clean(shHdr.Name), bytes.NewReader(nil)); err != nil {
			t.Fatal(err)
		}

		// Step 3: overwrite usr/bin/sh -> dash again (simulates a later layer).
		shHdr2 := linkHeader("usr/bin/sh", "dash")
		if err := ExtractFile(dest, shHdr2, filepath.Clean(shHdr2.Name), bytes.NewReader(nil)); err != nil {
			t.Fatal(err)
		}

		// Verify: sh must still point to dash.
		target, err := os.Readlink(filepath.Join(dest, "usr/bin/sh"))
		if err != nil {
			t.Fatalf("reading symlink usr/bin/sh: %v", err)
		}
		if target != "dash" {
			t.Fatalf("usr/bin/sh -> %q, want %q", target, "dash")
		}

		// Verify: dash must still be a regular file (not corrupted into a symlink).
		fi, err := os.Lstat(filepath.Join(dest, "usr/bin/dash"))
		if err != nil {
			t.Fatalf("stat usr/bin/dash: %v", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			loopTarget, _ := os.Readlink(filepath.Join(dest, "usr/bin/dash"))
			t.Fatalf("usr/bin/dash is a symlink (-> %s), expected regular file", loopTarget)
		}
		got, err := os.ReadFile(filepath.Join(dest, "usr/bin/dash"))
		if err != nil {
			t.Fatalf("reading usr/bin/dash: %v", err)
		}
		if string(got) != "dash-binary" {
			t.Fatalf("usr/bin/dash contents = %q, want %q", got, "dash-binary")
		}
	})

	t.Run("overwrite symlink with directory indirection", func(t *testing.T) {
		// Reproduces the bin/sh scenario where bin is a symlink to usr/bin.
		dest := t.TempDir()

		// Step 1: extract usr/bin/dash as a regular file.
		dashHdr := fileHeader("usr/bin/dash", "dash-binary", 0o755, defaultTestTime)
		if err := ExtractFile(dest, dashHdr, filepath.Clean(dashHdr.Name), bytes.NewReader([]byte("dash-binary"))); err != nil {
			t.Fatal(err)
		}

		// Step 2: create bin -> usr/bin symlink.
		binHdr := linkHeader("bin", "usr/bin")
		if err := ExtractFile(dest, binHdr, filepath.Clean(binHdr.Name), bytes.NewReader(nil)); err != nil {
			t.Fatal(err)
		}

		// Step 3: extract bin/sh -> dash (through the bin symlink).
		shHdr := linkHeader("bin/sh", "dash")
		if err := ExtractFile(dest, shHdr, filepath.Clean(shHdr.Name), bytes.NewReader(nil)); err != nil {
			t.Fatal(err)
		}

		// Step 4: overwrite bin/sh -> dash again (simulates a later layer).
		shHdr2 := linkHeader("bin/sh", "dash")
		if err := ExtractFile(dest, shHdr2, filepath.Clean(shHdr2.Name), bytes.NewReader(nil)); err != nil {
			t.Fatal(err)
		}

		// bin/sh resolves through the bin -> usr/bin symlink, so the
		// actual file is at usr/bin/sh. It must point to dash.
		target, err := os.Readlink(filepath.Join(dest, "usr/bin/sh"))
		if err != nil {
			t.Fatalf("reading symlink usr/bin/sh: %v", err)
		}
		if target != "dash" {
			t.Fatalf("usr/bin/sh -> %q, want %q", target, "dash")
		}

		// dash must still be a regular file.
		fi, err := os.Lstat(filepath.Join(dest, "usr/bin/dash"))
		if err != nil {
			t.Fatalf("stat usr/bin/dash: %v", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			loopTarget, _ := os.Readlink(filepath.Join(dest, "usr/bin/dash"))
			t.Fatalf("usr/bin/dash is a symlink (-> %s), expected regular file", loopTarget)
		}
	})
}

func TestUnTar_PathTraversal(t *testing.T) {
	makeTar := func(t *testing.T, hdrs ...tar.Header) *bytes.Buffer {
		t.Helper()
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, hdr := range hdrs {
			h := hdr
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if h.Size > 0 {
				if _, err := tw.Write(make([]byte, h.Size)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return &buf
	}

	t.Run("entry with dotdot is rejected", func(t *testing.T) {
		buf := makeTar(t, tar.Header{
			Name: "../outside.txt", Size: 5, Mode: 0o644, Typeflag: tar.TypeReg,
		})
		dest := t.TempDir()
		if _, err := UnTar(buf, dest); err == nil {
			t.Fatal("expected error for parent directory reference, got nil")
		}
		// Verify no file was written outside dest.
		if _, err := os.Stat(filepath.Join(dest, "..", "outside.txt")); err == nil {
			t.Fatal("file was written outside dest")
		}
	})

	t.Run("symlink with dotdot target is created verbatim", func(t *testing.T) {
		// A symlink whose target uses ".." must be stored verbatim, matching
		// upstream kaniko and real container runtimes. Creating the link never
		// follows the target; traversal is prevented when writing *through* a
		// symlink (covered by "file through symlink is confined" below).
		buf := makeTar(t, tar.Header{
			Name: "ext-link", Typeflag: tar.TypeSymlink, Linkname: "../../etc/passwd",
		})
		dest := t.TempDir()
		if _, err := UnTar(buf, dest); err != nil {
			t.Fatalf("symlink with dotdot target should be created, not rejected: %v", err)
		}
		target, err := os.Readlink(filepath.Join(dest, "ext-link"))
		if err != nil {
			t.Fatalf("symlink was not created: %v", err)
		}
		if target != "../../etc/passwd" {
			t.Fatalf("symlink target = %q, want %q (stored verbatim)", target, "../../etc/passwd")
		}
	})

	t.Run("hardlink with dotdot target is rejected", func(t *testing.T) {
		buf := makeTar(t,
			tar.Header{
				Name: "legit.txt", Size: 5, Mode: 0o644, Typeflag: tar.TypeReg,
				Uid: os.Getuid(), Gid: os.Getgid(),
			},
			tar.Header{
				Name: "link", Typeflag: tar.TypeLink, Linkname: "../etc/passwd",
			},
		)
		dest := t.TempDir()
		if _, err := UnTar(buf, dest); err == nil {
			t.Fatal("expected error for hardlink with dotdot target, got nil")
		}
	})

	t.Run("file through symlink is confined", func(t *testing.T) {
		outsideDir := t.TempDir()
		dest := t.TempDir()

		// Tar contains a symlink pointing to an absolute path outside dest,
		// followed by a file written under that symlink name.
		buf := makeTar(t,
			tar.Header{
				Name: "extlink", Typeflag: tar.TypeSymlink, Linkname: outsideDir,
			},
			tar.Header{
				Name: "extlink/written.txt", Size: 5, Mode: 0o644, Typeflag: tar.TypeReg,
				Uid: os.Getuid(), Gid: os.Getgid(),
			},
		)
		if _, err := UnTar(buf, dest); err != nil {
			t.Fatalf("extraction should succeed (confined), got: %v", err)
		}
		// The file must not escape, and must land at the confined in-dest path.
		if _, err := os.Stat(filepath.Join(outsideDir, "written.txt")); err == nil {
			t.Fatal("file was written outside dest through symlink")
		}
		confined := filepath.Join(dest, outsideDir, "written.txt")
		if _, err := os.Stat(confined); err != nil {
			t.Fatalf("write was not confined to dest as expected (%s): %v", confined, err)
		}
	})

	t.Run("write through deep relative escaping symlink is confined", func(t *testing.T) {
		// The strongest version of the attack the removed lexical target check
		// nominally guarded against: a deep relative symlink that escapes the
		// root, followed by a write through it. The symlink is now created
		// verbatim, but SecureJoin on the parent of the second entry clamps the
		// ".." at the destination root, so the write stays inside dest.
		outsideDir := t.TempDir() // sibling of dest, must remain untouched
		marker := filepath.Join(outsideDir, "pwned.txt")
		dest := t.TempDir()
		buf := makeTar(t,
			tar.Header{
				Name: "evil", Typeflag: tar.TypeSymlink, Linkname: "../../../../../../../../../.." + outsideDir,
			},
			tar.Header{
				Name: "evil/pwned.txt", Size: 5, Mode: 0o644, Typeflag: tar.TypeReg,
				Uid: os.Getuid(), Gid: os.Getgid(),
			},
		)
		if _, err := UnTar(buf, dest); err != nil {
			t.Fatalf("extraction should succeed (confined), got: %v", err)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("file escaped to %s through deep relative symlink", marker)
		}
		// SecureJoin clamps the ".." at the dest root, so the write must land at
		// the confined in-dest location rather than escaping.
		confined := filepath.Join(dest, outsideDir, "pwned.txt")
		if _, err := os.Stat(confined); err != nil {
			t.Fatalf("write was not confined to dest as expected (%s): %v", confined, err)
		}
	})

	t.Run("legitimate entries succeed", func(t *testing.T) {
		buf := makeTar(t, tar.Header{
			Name: "subdir/file.txt", Size: 5, Mode: 0o644, Typeflag: tar.TypeReg,
			Uid: os.Getuid(), Gid: os.Getgid(),
		})
		dest := t.TempDir()
		files, err := UnTar(buf, dest)
		if err != nil {
			t.Fatalf("legitimate extraction should succeed: %v", err)
		}
		if len(files) != 1 {
			t.Fatalf("expected 1 file, got %d", len(files))
		}
	})
}

func TestCopySymlink(t *testing.T) {
	type tc struct {
		name       string
		linkTarget string
		dest       string
		beforeLink func(r string) error
	}

	tcs := []tc{{
		name:       "absolute symlink",
		linkTarget: "/abs/dest",
	}, {
		name:       "relative symlink",
		linkTarget: "rel",
	}, {
		name:       "symlink copy overwrites existing file",
		linkTarget: "/abs/dest",
		dest:       "overwrite_me",
		beforeLink: func(r string) error {
			return os.WriteFile(filepath.Join(r, "overwrite_me"), nil, 0o644)
		},
	}}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			tc := tc
			t.Parallel()
			r := t.TempDir()
			os.MkdirAll(filepath.Join(r, filepath.Dir(tc.linkTarget)), 0o777)
			tc.linkTarget = filepath.Join(r, tc.linkTarget)
			os.WriteFile(tc.linkTarget, nil, 0o644)

			if tc.beforeLink != nil {
				if err := tc.beforeLink(r); err != nil {
					t.Fatal(err)
				}
			}
			link := filepath.Join(r, "link")
			dest := filepath.Join(r, "copy")
			if tc.dest != "" {
				dest = filepath.Join(r, tc.dest)
			}
			if err := os.Symlink(tc.linkTarget, link); err != nil {
				t.Fatal(err)
			}
			if _, err := CopySymlink(link, dest, FileContext{}); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(dest); err != nil {
				t.Fatalf("error reading link %s: %s", link, err)
			}
		})
	}
}

func Test_childDirInSkiplist(t *testing.T) {
	type args struct {
		path       string
		ignorelist []IgnoreListEntry
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		{
			name: "not in ignorelist",
			args: args{
				path: "/foo",
			},
			want: false,
		},
		{
			name: "child in ignorelist",
			args: args{
				path: "/foo",
				ignorelist: []IgnoreListEntry{
					{
						Path: "/foo/bar",
					},
				},
			},
			want: true,
		},
		{
			// The entry is the pattern, and the path is matched against it.
			name: "child in ignorelist by a pattern",
			args: args{
				path: "/var/lib",
				ignorelist: []IgnoreListEntry{
					{
						Path: "/var/*/cache",
					},
				},
			},
			want: true,
		},
		{
			// The path is a name, and is not read as a pattern.
			name: "a name that is a pattern is not above what it would match",
			args: args{
				path: "/*",
				ignorelist: []IgnoreListEntry{
					{
						Path: "/proc/sys",
					},
				},
			},
			want: false,
		},
		{
			name: "an entry that matches as a prefix only is below its parent, not below itself",
			args: args{
				path: "/tmp/keys",
				ignorelist: []IgnoreListEntry{
					{
						Path:            "/tmp/keys",
						PrefixMatchOnly: true,
					},
				},
			},
			want: false,
		},
		{
			// --ignore-path takes any text. A malformed pattern matches
			// nothing, so nothing leads to it.
			name: "an entry with a malformed pattern is below nothing",
			args: args{
				path: "/bad[",
				ignorelist: []IgnoreListEntry{
					{
						Path: "/bad[/sub",
					},
				},
			},
			want: false,
		},
		{
			name: "the same entry as a path as it is, is below its parent",
			args: args{
				path: "/bad[",
				ignorelist: []IgnoreListEntry{
					{
						Path:    "/bad[/sub",
						Literal: true,
					},
				},
			},
			want: true,
		},
	}
	oldIgnoreList := ignorelist
	defer func() {
		ignorelist = oldIgnoreList
	}()

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ignorelist = tt.args.ignorelist
			if got := childDirInIgnoreList(tt.args.path); got != tt.want {
				t.Errorf("childDirInIgnoreList() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_correctDockerignoreFileIsUsed(t *testing.T) {
	type args struct {
		dockerfilepath string
		buildcontext   string
		excluded       []string
		included       []string
	}
	tests := []struct {
		name string
		args args
	}{
		{
			name: "relative dockerfile used",
			args: args{
				dockerfilepath: "../../integration/dockerfiles/Dockerfile_dockerignore_relative",
				buildcontext:   "../../integration/",
				excluded:       []string{"ignore_relative/bar"},
				included:       []string{"ignore_relative/foo", "ignore/bar"},
			},
		},
		{
			name: "context dockerfile is used",
			args: args{
				dockerfilepath: "../../integration/dockerfiles/Dockerfile_test_dockerignore",
				buildcontext:   "../../integration/",
				excluded:       []string{"ignore/bar"},
				included:       []string{"ignore/foo", "ignore_relative/bar"},
			},
		},
	}
	// A context whose path holds characters that filepath.Match reads as part
	// of a pattern, with the absolute paths that COPY and ADD pass.
	for _, c := range []struct{ name, root string }{
		{name: "plain", root: "ctx"},
		{name: "bracket", root: "ctx[1]"},
		{name: "backslash", root: `ctx\x`},
		{name: "bracket in a parent", root: "vol[1]/ctx"},
	} {
		root := filepath.Join(t.TempDir(), c.root)
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, ".dockerignore"), []byte("ignored\nsub/ignored\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		tests = append(tests, struct {
			name string
			args args
		}{
			name: "context root " + c.name,
			args: args{
				dockerfilepath: filepath.Join(root, "Dockerfile"),
				buildcontext:   root,
				excluded:       []string{filepath.Join(root, "ignored"), filepath.Join(root, "sub/ignored")},
				included:       []string{filepath.Join(root, "kept"), filepath.Join(root, "sub/kept")},
			},
		})
	}
	for _, tt := range tests {
		fileContext, err := NewFileContextFromDockerfile(tt.args.dockerfilepath, tt.args.buildcontext)
		if err != nil {
			t.Fatal(err)
		}
		for _, excl := range tt.args.excluded {
			t.Run(tt.name+" to exclude "+excl, func(t *testing.T) {
				if !fileContext.ExcludesFile(excl) {
					t.Errorf("'%v' not excluded", excl)
				}
			})
		}
		for _, incl := range tt.args.included {
			t.Run(tt.name+" to include "+incl, func(t *testing.T) {
				if fileContext.ExcludesFile(incl) {
					t.Errorf("'%v' not included", incl)
				}
			})
		}
	}
}

func Test_CopyFile_skips_self(t *testing.T) {
	t.Parallel()
	tempDir := t.TempDir()

	tempFile := filepath.Join(tempDir, "foo")
	expected := "bar"

	if err := os.WriteFile(
		tempFile,
		[]byte(expected),
		0o755,
	); err != nil {
		t.Fatal(err)
	}

	ignored, err := CopyFile(tempFile, tempFile, FileContext{}, DoNotChangeUID, DoNotChangeGID, fs.FileMode(0o600), true)
	if err != nil {
		t.Fatal(err)
	}

	if ignored {
		t.Fatal("expected file to NOT be ignored")
	}

	// Ensure file has expected contents
	actualData, err := os.ReadFile(tempFile)
	if err != nil {
		t.Fatal(err)
	}

	if actual := string(actualData); actual != expected {
		t.Fatalf("expected file contents to be %q, but got %q", expected, actual)
	}
}

func fakeExtract(_ string, _ *tar.Header, _ string, _ io.Reader) error {
	return nil
}

func Test_GetFSFromLayers_with_whiteouts_include_whiteout_enabled(t *testing.T) {
	resetMountInfoFile := provideEmptyMountinfoFile()
	defer resetMountInfoFile()

	ctrl := gomock.NewController(t)

	root := t.TempDir()
	// Write a whiteout path
	d1 := []byte("Hello World\n")
	if err := os.WriteFile(filepath.Join(root, "foobar"), d1, 0o644); err != nil {
		t.Fatal(err)
	}

	opts := []FSOpt{
		// I'd rather use the real func (util.ExtractFile)
		// but you have to be root to chown
		ExtractFunc(fakeExtract),
		IncludeWhiteout(),
	}

	expectErr := false

	f := func(expectedFiles []string, tw *tar.Writer) {
		for _, f := range expectedFiles {
			f := strings.TrimPrefix(strings.TrimPrefix(f, root), "/")

			hdr := &tar.Header{
				Name: f,
				Mode: 0o644,
				Size: int64(len("Hello World\n")),
			}

			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}

			if _, err := tw.Write([]byte("Hello World\n")); err != nil {
				t.Fatal(err)
			}
		}

		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
	}

	expectedFiles := []string{
		filepath.Join(root, "foobar"),
	}

	buf := new(bytes.Buffer)
	tw := tar.NewWriter(buf)

	f(expectedFiles, tw)

	mockLayer := mockv1.NewMockLayer(ctrl)
	mockLayer.EXPECT().MediaType().Return(types.OCILayer, nil)

	rc := io.NopCloser(buf)
	mockLayer.EXPECT().Uncompressed().Return(rc, nil)

	secondLayerFiles := []string{
		filepath.Join(root, ".wh.foobar"),
	}

	buf = new(bytes.Buffer)
	tw = tar.NewWriter(buf)

	f(secondLayerFiles, tw)

	mockLayer2 := mockv1.NewMockLayer(ctrl)
	mockLayer2.EXPECT().MediaType().Return(types.OCILayer, nil)

	rc = io.NopCloser(buf)
	mockLayer2.EXPECT().Uncompressed().Return(rc, nil)

	layers := []v1.Layer{
		mockLayer,
		mockLayer2,
	}

	expectedFiles = append(expectedFiles, secondLayerFiles...)

	actualFiles, err := GetFSFromLayers(root, layers, opts...)

	assertGetFSFromLayers(
		t,
		actualFiles,
		expectedFiles,
		err,
		expectErr,
	)
	// Make sure whiteout files are removed form the root.
	_, err = os.Lstat(filepath.Join(root, "foobar"))
	if err == nil || !os.IsNotExist(err) {
		t.Errorf("expected whiteout foobar file to be deleted. However found it.")
	}
}

func provideEmptyMountinfoFile() func() {
	// Provide empty mountinfo file to prevent /tmp from ending up in ignore list on
	// distributions with /tmp mountpoint. Otherwise, tests expecting operations in /tmp
	// can fail.
	config.MountInfoPath = "/dev/null"
	return func() {
		config.MountInfoPath = constants.MountInfoPath
	}
}

func Test_GetFSFromLayers_with_whiteouts_include_whiteout_disabled(t *testing.T) {
	resetMountInfoFile := provideEmptyMountinfoFile()
	defer resetMountInfoFile()

	ctrl := gomock.NewController(t)

	root := t.TempDir()
	// Write a whiteout path
	d1 := []byte("Hello World\n")
	if err := os.WriteFile(filepath.Join(root, "foobar"), d1, 0o644); err != nil {
		t.Fatal(err)
	}

	opts := []FSOpt{
		// I'd rather use the real func (util.ExtractFile)
		// but you have to be root to chown
		ExtractFunc(fakeExtract),
	}

	expectErr := false

	f := func(expectedFiles []string, tw *tar.Writer) {
		for _, f := range expectedFiles {
			f := strings.TrimPrefix(strings.TrimPrefix(f, root), "/")

			hdr := &tar.Header{
				Name: f,
				Mode: 0o644,
				Size: int64(len("Hello world\n")),
			}

			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}

			if _, err := tw.Write([]byte("Hello world\n")); err != nil {
				t.Fatal(err)
			}
		}

		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
	}

	expectedFiles := []string{
		filepath.Join(root, "foobar"),
	}

	buf := new(bytes.Buffer)
	tw := tar.NewWriter(buf)

	f(expectedFiles, tw)

	mockLayer := mockv1.NewMockLayer(ctrl)
	mockLayer.EXPECT().MediaType().Return(types.OCILayer, nil)
	layerFiles := []string{
		filepath.Join(root, "foobar"),
	}
	buf = new(bytes.Buffer)
	tw = tar.NewWriter(buf)

	f(layerFiles, tw)

	rc := io.NopCloser(buf)
	mockLayer.EXPECT().Uncompressed().Return(rc, nil)

	secondLayerFiles := []string{
		filepath.Join(root, ".wh.foobar"),
	}

	buf = new(bytes.Buffer)
	tw = tar.NewWriter(buf)

	f(secondLayerFiles, tw)

	mockLayer2 := mockv1.NewMockLayer(ctrl)
	mockLayer2.EXPECT().MediaType().Return(types.OCILayer, nil)

	rc = io.NopCloser(buf)
	mockLayer2.EXPECT().Uncompressed().Return(rc, nil)

	layers := []v1.Layer{
		mockLayer,
		mockLayer2,
	}

	actualFiles, err := GetFSFromLayers(root, layers, opts...)

	assertGetFSFromLayers(
		t,
		actualFiles,
		expectedFiles,
		err,
		expectErr,
	)
	// Make sure whiteout files are removed form the root.
	_, err = os.Lstat(filepath.Join(root, "foobar"))
	if err == nil || !os.IsNotExist(err) {
		t.Errorf("expected whiteout foobar file to be deleted. However found it.")
	}
}

// Test_GetFSFromLayers_through_symlink pins where a base-image entry written
// through a symlink lands. Each entry's parent is resolved with SecureJoin, so
// a symlink target is interpreted relative to root whether it is absolute or
// relative: "escape -> /etc" followed by "escape/marker" lands at
// root/etc/marker, where a plain "etc/marker" entry would. containerd and
// BuildKit put it in the same place.
func Test_GetFSFromLayers_through_symlink(t *testing.T) {
	resetMountInfoFile := provideEmptyMountinfoFile()
	defer resetMountInfoFile()

	type entry struct {
		hdr  *tar.Header
		body string
	}
	dir := func(name string) entry { return entry{hdr: dirHeader(name, 0o755)} }
	file := func(name, body string) entry {
		return entry{hdr: fileHeader(name, body, 0o644, time.Unix(0, 0)), body: body}
	}
	symlink := func(name, target string) entry { return entry{hdr: linkHeader(name, target)} }

	const marker = "planted-via-symlink\n"
	const passwd = "root:x:0:0:root:/root:/bin/sh\n"
	tests := []struct {
		name string
		// outsideFiles are created in a directory beside root before
		// extraction, and must be its only contents, unchanged, afterwards.
		outsideFiles map[string]string
		// layers are given the outside directory's path.
		layers func(outside string) [][]entry
		// wantFiles and wantGone are paths relative to root. In wantFiles,
		// $OUTSIDE stands for the outside directory's path.
		wantFiles map[string]string
		wantGone  []string
		wantErr   bool
	}{
		{
			name: "reporter PoC lands at root/etc/marker",
			layers: func(string) [][]entry {
				return [][]entry{{dir("usr/"), dir("usr/bin/"), symlink("escape", "/etc"), file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"etc/marker": marker},
		},
		{
			name: "symlink and write in separate layers",
			layers: func(string) [][]entry {
				return [][]entry{{symlink("escape", "/etc")}, {file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"etc/marker": marker},
		},
		{
			name: "root target",
			layers: func(string) [][]entry {
				return [][]entry{{symlink("escape", "/"), file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"marker": marker},
		},
		{
			name: "doubled leading slash",
			layers: func(string) [][]entry {
				return [][]entry{{symlink("escape", "//etc"), file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"etc/marker": marker},
		},
		{
			name: "dotdot above root",
			layers: func(string) [][]entry {
				return [][]entry{{symlink("escape", "/../etc"), file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"etc/marker": marker},
		},
		{
			name: "relative target escaping root",
			layers: func(string) [][]entry {
				return [][]entry{{symlink("escape", "../../../../etc"), file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"etc/marker": marker},
		},
		{
			// root has no proc, so the components are created as directories.
			name: "proc self root target",
			layers: func(string) [][]entry {
				return [][]entry{{symlink("escape", "/proc/self/root/etc"), file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"proc/self/root/etc/marker": marker},
		},
		{
			name: "absolute target that exists outside root",
			layers: func(outside string) [][]entry {
				return [][]entry{{symlink("escape", outside), file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"$OUTSIDE/marker": marker},
		},
		{
			name: "file target fails the write and leaves the file alone",
			layers: func(string) [][]entry {
				return [][]entry{{dir("etc/"), file("etc/passwd", passwd), symlink("escape", "/etc/passwd"), file("escape/marker", marker)}}
			},
			wantFiles: map[string]string{"etc/passwd": passwd},
			wantErr:   true,
		},
		{
			name: "whiteout through absolute symlink deletes inside root",
			layers: func(string) [][]entry {
				return [][]entry{{dir("etc/"), file("etc/keep", "keep\n")}, {symlink("escape", "/etc"), file("escape/.wh.keep", "")}}
			},
			wantGone: []string{"etc/keep"},
		},
		{
			name:         "whiteout through absolute symlink outside root deletes nothing outside",
			outsideFiles: map[string]string{"keep": "keep\n"},
			layers: func(outside string) [][]entry {
				return [][]entry{{symlink("escape", outside), file("escape/.wh.keep", "")}}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			root := t.TempDir()
			outside := t.TempDir()
			for name, body := range tc.outsideFiles {
				if err := os.WriteFile(filepath.Join(outside, name), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var layers []v1.Layer
			for _, entries := range tc.layers(outside) {
				buf := new(bytes.Buffer)
				tw := tar.NewWriter(buf)
				for _, e := range entries {
					if err := tw.WriteHeader(e.hdr); err != nil {
						t.Fatal(err)
					}
					if _, err := tw.Write([]byte(e.body)); err != nil {
						t.Fatal(err)
					}
				}
				if err := tw.Close(); err != nil {
					t.Fatal(err)
				}
				l := mockv1.NewMockLayer(ctrl)
				l.EXPECT().MediaType().Return(types.OCILayer, nil)
				l.EXPECT().Uncompressed().Return(io.NopCloser(buf), nil)
				layers = append(layers, l)
			}

			// files lists everything under root, for failure messages.
			files := func() []string {
				var found []string
				_ = filepath.Walk(root, func(p string, _ os.FileInfo, _ error) error {
					rel, _ := filepath.Rel(root, p)
					found = append(found, rel)
					return nil
				})
				return found
			}

			_, err := GetFSFromLayers(root, layers, ExtractFunc(ExtractFile))
			if (err != nil) != tc.wantErr {
				t.Fatalf("want err=%v, got %v; files under root: %v", tc.wantErr, err, files())
			}
			for rel, body := range tc.wantFiles {
				rel = strings.ReplaceAll(rel, "$OUTSIDE", outside)
				got, err := os.ReadFile(filepath.Join(root, rel))
				if err != nil || string(got) != body {
					t.Errorf("want %q at <root>/%s, got %q (err=%v); files under root: %v", body, rel, got, err, files())
				}
			}
			for _, rel := range tc.wantGone {
				if _, err := os.Lstat(filepath.Join(root, rel)); err == nil {
					t.Errorf("want <root>/%s deleted, but it exists", rel)
				}
			}
			got, err := os.ReadDir(outside)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.outsideFiles) {
				t.Errorf("outside root: want only %v, got %v", tc.outsideFiles, got)
			}
			for name, body := range tc.outsideFiles {
				if b, err := os.ReadFile(filepath.Join(outside, name)); err != nil || string(b) != body {
					t.Errorf("outside root: want %q at %s unchanged, got %q (err=%v)", body, name, b, err)
				}
			}
		})
	}
}

// Test_GetFSFromLayers_hardlink_into_mount checks that a hardlink in a layer
// can't link to a file under a mount point, which GetFSFromLayers adds to the
// ignore list from mountinfo, however the hardlink's target reaches it.
func Test_GetFSFromLayers_hardlink_into_mount(t *testing.T) {
	tests := []struct {
		name        string
		entries     []*tar.Header
		wantSkipped bool
	}{
		{
			name:        "through absolute symlink",
			entries:     []*tar.Header{linkHeader("escape", "/mnt"), hardlinkHeader("probe", "escape/secret")},
			wantSkipped: true,
		},
		{
			name:        "through relative symlink",
			entries:     []*tar.Header{linkHeader("escape", "mnt"), hardlinkHeader("probe", "escape/secret")},
			wantSkipped: true,
		},
		{
			name:        "target is a symlink to the file",
			entries:     []*tar.Header{linkHeader("escape", "/mnt/secret"), hardlinkHeader("probe", "escape")},
			wantSkipped: true,
		},
		{
			// The working directory is the package directory, not root, so
			// the check on Linkname as written doesn't see the mount.
			name:        "direct, with working directory not root",
			entries:     []*tar.Header{hardlinkHeader("probe", "mnt/secret")},
			wantSkipped: true,
		},
		{
			name:    "to file outside the mount",
			entries: []*tar.Header{hardlinkHeader("probe", "target")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			root := t.TempDir()
			original := ignorelist
			t.Cleanup(func() { ignorelist = original })

			mountinfo := filepath.Join(t.TempDir(), "mountinfo")
			line := fmt.Sprintf("36 35 98:0 /x %s rw,noatime master:1 - ext3 /dev/root rw\n", filepath.Join(root, "mnt"))
			if err := os.WriteFile(mountinfo, []byte(line), 0o644); err != nil {
				t.Fatal(err)
			}
			config.MountInfoPath = mountinfo
			t.Cleanup(func() { config.MountInfoPath = constants.MountInfoPath })

			if err := os.MkdirAll(filepath.Join(root, "mnt"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "mnt", "secret"), []byte("secret"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "target"), []byte("target"), 0o644); err != nil {
				t.Fatal(err)
			}

			buf := new(bytes.Buffer)
			tw := tar.NewWriter(buf)
			for _, h := range tc.entries {
				if err := tw.WriteHeader(h); err != nil {
					t.Fatal(err)
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			l := mockv1.NewMockLayer(ctrl)
			l.EXPECT().MediaType().Return(types.OCILayer, nil)
			l.EXPECT().Uncompressed().Return(io.NopCloser(buf), nil)

			if _, err := GetFSFromLayers(root, []v1.Layer{l}, ExtractFunc(ExtractFile)); err != nil {
				t.Fatalf("GetFSFromLayers: %v (ignore list %v)", err, ignorelist)
			}
			got, err := os.ReadFile(filepath.Join(root, "probe"))
			created := err == nil
			if created == tc.wantSkipped {
				t.Fatalf("want skipped=%v, got created=%v with %q (ignore list %v)", tc.wantSkipped, created, got, ignorelist)
			}
			if created && string(got) != "target" {
				t.Fatalf("want probe linked to target, got %q", got)
			}
		})
	}
}

func Test_GetFSFromLayers_ignorelist(t *testing.T) {
	resetMountInfoFile := provideEmptyMountinfoFile()
	defer resetMountInfoFile()

	ctrl := gomock.NewController(t)

	root := t.TempDir()
	// Write a whiteout path
	fileContents := []byte("Hello World\n")
	if err := os.Mkdir(filepath.Join(root, "testdir"), 0o775); err != nil {
		t.Fatal(err)
	}

	opts := []FSOpt{
		// I'd rather use the real func (util.ExtractFile)
		// but you have to be root to chown
		ExtractFunc(fakeExtract),
		IncludeWhiteout(),
	}

	f := func(expectedFiles []string, tw *tar.Writer) {
		for _, f := range expectedFiles {
			f := strings.TrimPrefix(strings.TrimPrefix(f, root), "/")

			hdr := &tar.Header{
				Name: f,
				Mode: 0o644,
				Size: int64(len(string(fileContents))),
			}

			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}

			if _, err := tw.Write(fileContents); err != nil {
				t.Fatal(err)
			}
		}

		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
	}

	// first, testdir is not in ignorelist, so it should be deleted
	expectedFiles := []string{
		filepath.Join(root, ".wh.testdir"),
		filepath.Join(root, "testdir", "file"),
		filepath.Join(root, "other-file"),
	}

	buf := new(bytes.Buffer)
	tw := tar.NewWriter(buf)

	f(expectedFiles, tw)

	mockLayer := mockv1.NewMockLayer(ctrl)
	mockLayer.EXPECT().MediaType().Return(types.OCILayer, nil)
	layerFiles := []string{
		filepath.Join(root, ".wh.testdir"),
		filepath.Join(root, "testdir", "file"),
		filepath.Join(root, "other-file"),
	}
	buf = new(bytes.Buffer)
	tw = tar.NewWriter(buf)

	f(layerFiles, tw)

	rc := io.NopCloser(buf)
	mockLayer.EXPECT().Uncompressed().Return(rc, nil)

	layers := []v1.Layer{
		mockLayer,
	}

	actualFiles, err := GetFSFromLayers(root, layers, opts...)
	assertGetFSFromLayers(
		t,
		actualFiles,
		expectedFiles,
		err,
		false,
	)

	// Make sure whiteout files are removed form the root.
	_, err = os.Lstat(filepath.Join(root, "testdir"))
	if err == nil || !os.IsNotExist(err) {
		t.Errorf("expected testdir to be deleted. However found it.")
	}

	// second, testdir is in ignorelist, so it should not be deleted
	original := append([]IgnoreListEntry{}, defaultIgnoreList...)
	defer func() {
		defaultIgnoreList = original
	}()
	defaultIgnoreList = append(defaultIgnoreList, IgnoreListEntry{
		Path: filepath.Join(root, "testdir"),
	})
	if err := os.Mkdir(filepath.Join(root, "testdir"), 0o775); err != nil {
		t.Fatal(err)
	}

	expectedFiles = []string{
		filepath.Join(root, "other-file"),
	}

	buf = new(bytes.Buffer)
	tw = tar.NewWriter(buf)

	f(expectedFiles, tw)

	mockLayer = mockv1.NewMockLayer(ctrl)
	mockLayer.EXPECT().MediaType().Return(types.OCILayer, nil)
	layerFiles = []string{
		filepath.Join(root, ".wh.testdir"),
		filepath.Join(root, "other-file"),
	}
	buf = new(bytes.Buffer)
	tw = tar.NewWriter(buf)

	f(layerFiles, tw)

	rc = io.NopCloser(buf)
	mockLayer.EXPECT().Uncompressed().Return(rc, nil)

	layers = []v1.Layer{
		mockLayer,
	}

	actualFiles, err = GetFSFromLayers(root, layers, opts...)
	assertGetFSFromLayers(
		t,
		actualFiles,
		expectedFiles,
		err,
		false,
	)

	// Make sure testdir still exists.
	_, err = os.Lstat(filepath.Join(root, "testdir"))
	if err != nil {
		t.Errorf("expected testdir to exist, but could not Lstat it: %v", err)
	}
}

func Test_GetFSFromLayers(t *testing.T) {
	ctrl := gomock.NewController(t)

	root := t.TempDir()

	opts := []FSOpt{
		// I'd rather use the real func (util.ExtractFile)
		// but you have to be root to chown
		ExtractFunc(fakeExtract),
	}

	expectErr := false
	expectedFiles := []string{
		filepath.Join(root, "foobar"),
	}

	buf := new(bytes.Buffer)
	tw := tar.NewWriter(buf)

	for _, f := range expectedFiles {
		f := strings.TrimPrefix(strings.TrimPrefix(f, root), "/")

		hdr := &tar.Header{
			Name: f,
			Mode: 0o644,
			Size: int64(len("Hello world\n")),
		}

		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}

		if _, err := tw.Write([]byte("Hello world\n")); err != nil {
			t.Fatal(err)
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	mockLayer := mockv1.NewMockLayer(ctrl)
	mockLayer.EXPECT().MediaType().Return(types.OCILayer, nil)

	rc := io.NopCloser(buf)
	mockLayer.EXPECT().Uncompressed().Return(rc, nil)

	layers := []v1.Layer{
		mockLayer,
	}

	actualFiles, err := GetFSFromLayers(root, layers, opts...)

	assertGetFSFromLayers(
		t,
		actualFiles,
		expectedFiles,
		err,
		expectErr,
	)
}

func assertGetFSFromLayers(
	t *testing.T,
	actualFiles []string,
	expectedFiles []string,
	err error,
	expectErr bool, //nolint:unparam
) {
	t.Helper()
	if !expectErr && err != nil {
		t.Error(err)
		t.FailNow()
	} else if expectErr && err == nil {
		t.Error("expected err to not be nil")
		t.FailNow()
	}

	if len(actualFiles) != len(expectedFiles) {
		t.Errorf("expected %s to equal %s", actualFiles, expectedFiles)
		t.FailNow()
	}

	for i := range expectedFiles {
		if actualFiles[i] != expectedFiles[i] {
			t.Errorf("expected %s to equal %s", actualFiles[i], expectedFiles[i])
		}
	}
}

func TestInitIgnoreList(t *testing.T) {
	mountInfo := `36 35 98:0 /kaniko /test/kaniko rw,noatime master:1 - ext3 /dev/root rw,errors=continue
36 35 98:0 /proc /test/proc rw,noatime master:1 - ext3 /dev/root rw,errors=continue
`
	mFile, err := os.CreateTemp("", "mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	defer mFile.Close()
	if _, err := mFile.WriteString(mountInfo); err != nil {
		t.Fatal(err)
	}
	config.MountInfoPath = mFile.Name()
	defer func() {
		config.MountInfoPath = constants.MountInfoPath
	}()

	expected := []IgnoreListEntry{
		{
			Path:            "/kaniko",
			PrefixMatchOnly: false,
		},
		{
			Path:            "/test/kaniko",
			PrefixMatchOnly: false,
			Literal:         true,
		},
		{
			Path:            "/test/proc",
			PrefixMatchOnly: false,
			Literal:         true,
		},
		{
			Path:            "/etc/mtab",
			PrefixMatchOnly: false,
		},
		{
			Path:            "/tmp/apt-key-gpghome",
			PrefixMatchOnly: true,
		},
	}

	original := append([]IgnoreListEntry{}, ignorelist...)
	defer func() { ignorelist = original }()

	err = InitIgnoreList()
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(expected, func(i, j int) bool {
		return expected[i].Path < expected[j].Path
	})
	sort.Slice(ignorelist, func(i, j int) bool {
		return ignorelist[i].Path < ignorelist[j].Path
	})
	testutil.CheckDeepEqual(t, expected, ignorelist)
}

func Test_setFileTimes(t *testing.T) {
	testDir := t.TempDir()

	p := filepath.Join(testDir, "foo.txt")

	if err := os.WriteFile(p, []byte("meow"), 0o777); err != nil {
		t.Fatal(err)
	}

	type testcase struct {
		desc  string
		path  string
		aTime time.Time
		mTime time.Time
	}

	testCases := []testcase{
		{
			desc: "zero for mod and access",
			path: p,
		},
		{
			desc:  "zero for mod",
			path:  p,
			aTime: time.Now(),
		},
		{
			desc:  "zero for access",
			path:  p,
			mTime: time.Now(),
		},
		{
			desc:  "both non-zero",
			path:  p,
			mTime: time.Now(),
			aTime: time.Now(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			err := setFileTimes(tc.path, tc.aTime, tc.mTime)
			if err != nil {
				t.Errorf("expected err to be nil not %s", err)
			}
		})
	}
}
