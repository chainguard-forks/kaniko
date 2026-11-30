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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chainguard-dev/kaniko/pkg/config"
	"github.com/chainguard-dev/kaniko/pkg/constants"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Test_RootCleaner extracts a layer that fails at its end into a root, cleans
// the root, and checks that nothing of the layer is left: not its files, and
// not what it did to the directories that a cleaning has to keep because they
// lead to an ignored path. Then it extracts a good layer over the result.
//
// The test cannot change the owner of a directory, which needs root, so the
// owner is not checked.
func Test_RootCleaner(t *testing.T) {
	root := t.TempDir()
	// The ignored paths. tmp/keys, opt/cache and absent/below do not exist.
	ignoreMountPoints(t,
		filepath.Join(root, "kaniko"),
		filepath.Join(root, "var", "run"),
		filepath.Join(root, "tmp", "keys"),
		filepath.Join(root, "opt", "cache"),
		filepath.Join(root, "absent", "below"),
	)

	mkdir(t, root, 0o755)
	mkdir(t, filepath.Join(root, "kaniko"), 0o755)
	writeFile(t, filepath.Join(root, "kaniko", "keep"), 0o644)
	mkdir(t, filepath.Join(root, "var"), 0o755)
	mkdir(t, filepath.Join(root, "var", "run"), 0o755)
	writeFile(t, filepath.Join(root, "var", "run", "secret"), 0o600)
	mkdir(t, filepath.Join(root, "tmp"), 0o777|os.ModeSticky)
	mkdir(t, filepath.Join(root, "opt"), 0o750)
	// What the cleaning deletes although the layer did not bring it: it is
	// neither ignored nor on the way to an ignored path.
	mkdir(t, filepath.Join(root, "usr"), 0o755)
	writeFile(t, filepath.Join(root, "usr", "own"), 0o644)
	writeFile(t, filepath.Join(root, "own"), 0o644)

	// What is left of the root after a cleaning.
	want := []string{
		". drwxr-xr-x",
		"kaniko drwxr-xr-x",
		"kaniko/keep -rw-r--r--",
		"opt drwxr-x---",
		"tmp dtrwxrwxrwx",
		"var drwxr-xr-x",
		"var/run drwxr-xr-x",
		"var/run/secret -rw-------",
	}

	clean, err := RootCleaner(root)
	if err != nil {
		t.Fatal(err)
	}

	errEnd := errors.New("the layer does not match its digest")
	rejected := &endErrorLayer{err: errEnd, body: layerTar(t, []layerEntry{
		// The root and a directory above an ignored path get another mode.
		{name: "./", dir: true, mode: 0o777},
		{name: "var/", dir: true, mode: 0o777},
		// Two directories above an ignored path are replaced.
		{name: "tmp", link: "usr/bin"},
		{name: "opt", data: []byte("a file")},
		// A directory above an ignored path that was not there.
		{name: "absent/", dir: true},
		{name: "absent/planted", data: []byte("planted")},
		// A name that, read as a pattern, matches an ignored path.
		{name: "*", data: []byte("planted")},
		// Ordinary entries.
		{name: "usr/bin/", dir: true},
		{name: "usr/bin/tool", data: []byte("planted")},
		{name: "planted", data: []byte("planted")},
		// An entry below an ignored path, which an extraction skips.
		{name: "var/run/intruder", data: []byte("planted")},
	}, 0)}
	if _, err := GetFSFromLayers(root, []v1.Layer{rejected}, ExtractFunc(ExtractFile)); !errors.Is(err, errEnd) {
		t.Fatalf("expected the extraction to fail at the end of the layer, got: %v", err)
	}
	// The layer did what the cleaning is there to undo.
	for path, wantMode := range map[string]string{
		".":              "drwxrwxrwx",
		"var":            "drwxrwxrwx",
		"tmp":            "Lrwxrwxrwx",
		"opt":            "-rw-r--r--",
		"absent/planted": "-rw-r--r--",
		"*":              "-rw-r--r--",
		"usr/bin/tool":   "-rw-r--r--",
		"planted":        "-rw-r--r--",
	} {
		fi, err := os.Lstat(filepath.Join(root, path))
		if err != nil {
			t.Fatalf("after the failed extraction: %v", err)
		}
		if got := fi.Mode().String(); got != wantMode {
			t.Fatalf("after the failed extraction %s is %s, expected %s", path, got, wantMode)
		}
	}
	if _, err := os.Lstat(filepath.Join(root, "var", "run", "intruder")); !os.IsNotExist(err) {
		t.Fatalf("the extraction wrote below an ignored path: %v", err)
	}

	if err := clean(); err != nil {
		t.Fatal(err)
	}
	if got := treeOf(t, root); !equalStrings(got, want) {
		t.Fatalf("after the cleaning the root is\n  %s\nexpected\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}

	// A good layer that has an entry below tmp, and none for tmp itself, is
	// extracted into the directory tmp.
	good := &endErrorLayer{body: layerTar(t, []layerEntry{{name: "tmp/note", data: []byte("a note")}}, 0)}
	if _, err := GetFSFromLayers(root, []v1.Layer{good}, ExtractFunc(ExtractFile)); err != nil {
		t.Fatal(err)
	}
	wantGood := []string{
		". drwxr-xr-x",
		"kaniko drwxr-xr-x",
		"kaniko/keep -rw-r--r--",
		"opt drwxr-x---",
		"tmp dtrwxrwxrwx",
		"tmp/note -rw-r--r--",
		"var drwxr-xr-x",
		"var/run drwxr-xr-x",
		"var/run/secret -rw-------",
	}
	if got := treeOf(t, root); !equalStrings(got, wantGood) {
		t.Fatalf("after the good layer the root is\n  %s\nexpected\n  %s", strings.Join(got, "\n  "), strings.Join(wantGood, "\n  "))
	}

	// The function cleans as often as it is called.
	if err := clean(); err != nil {
		t.Fatal(err)
	}
	if got := treeOf(t, root); !equalStrings(got, want) {
		t.Fatalf("after the second cleaning the root is\n  %s\nexpected\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// Test_RootCleaner_missing_directory checks that a directory which leads to an
// ignored path is made again when it is gone.
func Test_RootCleaner_missing_directory(t *testing.T) {
	root := t.TempDir()
	ignoreMountPoints(t, filepath.Join(root, "var", "lib", "data"))
	mkdir(t, root, 0o755)
	mkdir(t, filepath.Join(root, "var"), 0o755)
	mkdir(t, filepath.Join(root, "var", "lib"), 0o700)

	clean, err := RootCleaner(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(root, "var")); err != nil {
		t.Fatal(err)
	}
	if err := clean(); err != nil {
		t.Fatal(err)
	}
	want := []string{". drwxr-xr-x", "var drwxr-xr-x", "var/lib drwx------"}
	if got := treeOf(t, root); !equalStrings(got, want) {
		t.Fatalf("after the cleaning the root is\n  %s\nexpected\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

// Test_RootCleaner_root_replaced checks that the cleaning fails, and deletes
// nothing, when the root itself is not a directory any more.
func Test_RootCleaner_root_replaced(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	ignoreMountPoints(t, filepath.Join(root, "kaniko"))
	mkdir(t, root, 0o755)

	clean, err := RootCleaner(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	elsewhere := filepath.Join(parent, "elsewhere")
	mkdir(t, elsewhere, 0o755)
	writeFile(t, filepath.Join(elsewhere, "file"), 0o644)
	if err := os.Symlink(elsewhere, root); err != nil {
		t.Fatal(err)
	}

	if err := clean(); err == nil {
		t.Fatal("expected the cleaning to fail when the root is a symbolic link")
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, "file")); err != nil {
		t.Fatalf("the cleaning followed the symbolic link: %v", err)
	}
}

// Test_RootCleaner_mount_points checks that a cleaning leaves a mount point
// and what is in it alone whatever characters its path holds, and that it
// deletes what is next to the mount point, also where the mount point's name,
// read as a pattern, would match it.
func Test_RootCleaner_mount_points(t *testing.T) {
	testCases := []struct {
		description string
		// mountPoint and siblings are relative to the root.
		mountPoint string
		siblings   []string
	}{
		{description: "plain", mountPoint: "data", siblings: []string{"data2"}},
		{description: "nested", mountPoint: "mnt/vol/data", siblings: []string{"mnt/vol/other", "mnt/other"}},
		{description: "space", mountPoint: "workspace/my project", siblings: []string{"workspace/my", "workspace/project"}},
		{description: "space in a parent", mountPoint: "my workspace/project", siblings: []string{"my"}},
		{description: "tab", mountPoint: "mnt/a\tb", siblings: []string{"mnt/a"}},
		{description: "newline", mountPoint: "mnt/a\nb", siblings: []string{"mnt/a"}},
		{description: "backslash", mountPoint: `mnt/a\b`, siblings: []string{"mnt/ab"}},
		{description: "text of an escape", mountPoint: `mnt/a\040b`, siblings: []string{"mnt/a b"}},
		{description: "bracket", mountPoint: "data[1]", siblings: []string{"data1"}},
		{description: "bracket in a parent", mountPoint: "vol[1]/data", siblings: []string{"vol1"}},
		{description: "star", mountPoint: "mnt/a*b", siblings: []string{"mnt/aXXb"}},
		{description: "star in a parent", mountPoint: "a*b/data", siblings: []string{"aXXb"}},
		{description: "question mark", mountPoint: "mnt/a?b", siblings: []string{"mnt/aXb"}},
		{description: "question mark in a parent", mountPoint: "a?b/data", siblings: []string{"aXb"}},
	}
	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			root := t.TempDir()
			mountPoint := filepath.Join(root, tc.mountPoint)
			ignoreMountPoints(t, mountPoint)

			mkdir(t, mountPoint, 0o755)
			writeFile(t, filepath.Join(mountPoint, "kept"), 0o644)
			for _, sibling := range tc.siblings {
				mkdir(t, filepath.Join(root, sibling), 0o755)
				writeFile(t, filepath.Join(root, sibling, "own"), 0o644)
			}

			clean, err := RootCleaner(root)
			if err != nil {
				t.Fatal(err)
			}
			// What a failed extraction leaves next to the mount point.
			writeFile(t, filepath.Join(filepath.Dir(mountPoint), "planted"), 0o644)
			if err := clean(); err != nil {
				t.Fatal(err)
			}

			if _, err := os.Lstat(filepath.Join(mountPoint, "kept")); err != nil {
				t.Errorf("the cleaning deleted what is in the mount point: %v", err)
			}
			gone := append([]string{filepath.Join(filepath.Dir(tc.mountPoint), "planted")}, tc.siblings...)
			for _, path := range gone {
				if _, err := os.Lstat(filepath.Join(root, path)); !os.IsNotExist(err) {
					t.Errorf("expected the cleaning to delete %q, which is not in the mount point: %v", path, err)
				}
			}
		})
	}
}

// ignoreMountPoints makes paths the mount points that kaniko finds, which is
// how a path gets on the ignore list when an image is extracted. The paths
// are written as the kernel writes them.
func ignoreMountPoints(t *testing.T, paths ...string) {
	t.Helper()
	original := ignorelist
	t.Cleanup(func() { ignorelist = original })

	escape := strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`)
	var lines strings.Builder
	for _, path := range paths {
		fmt.Fprintf(&lines, "36 35 98:0 /x %s rw,noatime master:1 - ext3 /dev/root rw\n", escape.Replace(path))
	}
	mountinfo := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(mountinfo, []byte(lines.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	config.MountInfoPath = mountinfo
	t.Cleanup(func() { config.MountInfoPath = constants.MountInfoPath })
}

// mkdir makes path a directory with exactly mode, whatever the umask is.
func mkdir(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// writeFile makes path a file with exactly mode, whatever the umask is.
func writeFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// treeOf lists root and what is below it, each entry with its type and mode.
// It follows no symbolic link.
func treeOf(t *testing.T, root string) []string {
	t.Helper()
	var tree []string
	err := filepath.Walk(root, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		tree = append(tree, fmt.Sprintf("%s %s", rel, fi.Mode()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}
