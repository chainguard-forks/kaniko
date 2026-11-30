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
	"testing"
)

// Test_ignoreList_mount_point_names checks that a mount point is ignored
// under its own name, whatever characters the name holds: the mount point and
// what is below it are ignored, the directories above it lead to it, and
// nothing else is ignored or leads to it because the name, read as a pattern,
// would match it.
func Test_ignoreList_mount_point_names(t *testing.T) {
	testCases := []struct {
		description string
		mountPoint  string
		// ignored and notIgnored are paths for CheckIgnoreList.
		ignored    []string
		notIgnored []string
		// above and notAbove are paths for childDirInIgnoreList.
		above    []string
		notAbove []string
	}{
		{
			description: "plain",
			mountPoint:  "/data",
			ignored:     []string{"/data", "/data/file"},
			notIgnored:  []string{"/data2", "/dat", "/other"},
			notAbove:    []string{"/other"},
		},
		{
			description: "nested",
			mountPoint:  "/mnt/vol/data",
			ignored:     []string{"/mnt/vol/data", "/mnt/vol/data/sub/file"},
			notIgnored:  []string{"/mnt", "/mnt/vol", "/mnt/vol/other"},
			above:       []string{"/mnt", "/mnt/vol"},
			notAbove:    []string{"/mnt/other", "/mnt/vol/other", "/mnt/vol/data/sub"},
		},
		{
			description: "space",
			mountPoint:  "/workspace/my project",
			ignored:     []string{"/workspace/my project", "/workspace/my project/file"},
			notIgnored:  []string{"/workspace/my", `/workspace/my\040project`},
			above:       []string{"/workspace"},
		},
		{
			description: "space in a parent",
			mountPoint:  "/my workspace/project",
			ignored:     []string{"/my workspace/project/file"},
			notIgnored:  []string{"/my workspace", "/my"},
			above:       []string{"/my workspace"},
			notAbove:    []string{"/my", `/my\040workspace`},
		},
		{
			description: "tab, newline and backslash",
			mountPoint:  "/mnt/a\tb\nc\\d",
			ignored:     []string{"/mnt/a\tb\nc\\d", "/mnt/a\tb\nc\\d/file"},
			notIgnored:  []string{"/mnt/a\tb\ncd", "/mnt/a"},
			above:       []string{"/mnt"},
		},
		{
			description: "text of an escape",
			mountPoint:  `/mnt/a\040b`,
			ignored:     []string{`/mnt/a\040b`, `/mnt/a\040b/file`},
			notIgnored:  []string{"/mnt/a b", "/mnt/a040b"},
			above:       []string{"/mnt"},
		},
		{
			description: "bracket",
			mountPoint:  "/data[1]",
			ignored:     []string{"/data[1]", "/data[1]/file"},
			notIgnored:  []string{"/data1", "/data1/file"},
		},
		{
			description: "bracket in a parent",
			mountPoint:  "/vol[1]/data",
			ignored:     []string{"/vol[1]/data", "/vol[1]/data/file"},
			notIgnored:  []string{"/vol1/data", "/vol[1]"},
			above:       []string{"/vol[1]"},
			notAbove:    []string{"/vol1"},
		},
		{
			description: "star",
			mountPoint:  "/mnt/a*b",
			ignored:     []string{"/mnt/a*b", "/mnt/a*b/file"},
			notIgnored:  []string{"/mnt/aXXb", "/mnt/ab", "/mnt/aXXb/file"},
			above:       []string{"/mnt"},
		},
		{
			description: "star in a parent",
			mountPoint:  "/a*b/data",
			ignored:     []string{"/a*b/data/file"},
			notIgnored:  []string{"/aXXb/data", "/a*b"},
			above:       []string{"/a*b"},
			notAbove:    []string{"/aXXb", "/ab"},
		},
		{
			description: "question mark",
			mountPoint:  "/mnt/a?b",
			ignored:     []string{"/mnt/a?b", "/mnt/a?b/file"},
			notIgnored:  []string{"/mnt/aXb", "/mnt/aXb/file"},
			above:       []string{"/mnt"},
		},
		{
			description: "question mark in a parent",
			mountPoint:  "/a?b/data",
			ignored:     []string{"/a?b/data/file"},
			notIgnored:  []string{"/aXb/data"},
			above:       []string{"/a?b"},
			notAbove:    []string{"/aXb"},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			ignoreMountPoints(t, tc.mountPoint)
			if err := InitIgnoreList(); err != nil {
				t.Fatal(err)
			}

			// The snapshotter looks for the mount point itself this way.
			if !IsInIgnoreList(tc.mountPoint) {
				t.Errorf("IsInIgnoreList(%q) = false, want true", tc.mountPoint)
			}
			for path, want := range expectations(tc.ignored, tc.notIgnored) {
				if got := CheckIgnoreList(path); got != want {
					t.Errorf("CheckIgnoreList(%q) = %v, want %v", path, got, want)
				}
			}
			for path, want := range expectations(tc.above, tc.notAbove) {
				if got := childDirInIgnoreList(path); got != want {
					t.Errorf("childDirInIgnoreList(%q) = %v, want %v", path, got, want)
				}
			}
		})
	}
}

// expectations maps every path of yes to true and every path of no to false.
func expectations(yes, no []string) map[string]bool {
	m := map[string]bool{}
	for _, path := range yes {
		m[path] = true
	}
	for _, path := range no {
		m[path] = false
	}
	return m
}
