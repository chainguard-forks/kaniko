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

package executor

import (
	"errors"
	"reflect"
	"testing"

	"github.com/chainguard-dev/kaniko/pkg/commands"
	"github.com/chainguard-dev/kaniko/pkg/config"
	"github.com/chainguard-dev/kaniko/pkg/dockerfile"
	"github.com/chainguard-dev/kaniko/pkg/util"
	"github.com/chainguard-dev/kaniko/pkg/util/proc"
	"github.com/google/go-cmp/cmp"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// unpackingCommand is a command that needs the image's filesystem, and that
// notes that it was executed.
type unpackingCommand struct {
	MockDockerCommand
	executed *bool
}

func (c unpackingCommand) RequiresUnpackedFS() bool { return true }

func (c unpackingCommand) ExecuteCommand(_ *v1.Config, _ *dockerfile.BuildArgs) error {
	*c.executed = true
	return nil
}

// Test_stageBuilder_build_fs_extraction checks what a stage does when the
// extraction of its image fails. An image is verified while it is extracted,
// so a failed extraction can leave files that were not verified: no command
// may run on them, and a retry must not extract over them. Outside a container
// the root is the filesystem of the machine: it must not be cleaned, so there
// must be no retry.
func Test_stageBuilder_build_fs_extraction(t *testing.T) {
	errExtract := errors.New("extracting the image failed")
	errClean := errors.New("cleaning the root failed")
	errLook := errors.New("looking at the root failed")

	testCases := []struct {
		description string
		retries     int
		// outsideContainer says that kaniko does not find itself in a
		// container.
		outsideContainer bool
		// extractErrs is the result of each extraction, in order.
		extractErrs []error
		lookErr     error
		cleanErr    error
		// wantCalls is the order in which the root is looked at ("look"),
		// the image is extracted ("extract") and the root is cleaned
		// ("clean").
		wantCalls []string
		wantErr   error
	}{
		{
			description: "the root is not cleaned when the first extraction succeeds",
			retries:     1,
			extractErrs: []error{nil},
			wantCalls:   []string{"look", "extract"},
		},
		{
			description: "without a retry a failed extraction ends the build and the root is left alone",
			retries:     0,
			extractErrs: []error{errExtract},
			wantCalls:   []string{"extract"},
			wantErr:     errExtract,
		},
		{
			description: "the root is cleaned before the image is extracted again",
			retries:     1,
			extractErrs: []error{errExtract, nil},
			wantCalls:   []string{"look", "extract", "clean", "extract"},
		},
		{
			description: "the build ends when the root cannot be cleaned, with a retry still left",
			retries:     2,
			extractErrs: []error{errExtract},
			cleanErr:    errClean,
			wantCalls:   []string{"look", "extract", "clean"},
			wantErr:     errClean,
		},
		{
			description: "the build ends when every attempt fails",
			retries:     1,
			extractErrs: []error{errExtract, errExtract},
			wantCalls:   []string{"look", "extract", "clean", "extract"},
			wantErr:     errExtract,
		},
		{
			description: "the image is not extracted when the root cannot be looked at",
			retries:     1,
			lookErr:     errLook,
			wantCalls:   []string{"look"},
			wantErr:     errLook,
		},
		{
			description:      "outside a container the root is not looked at",
			retries:          2,
			outsideContainer: true,
			extractErrs:      []error{nil},
			wantCalls:        []string{"extract"},
		},
		{
			description:      "outside a container a failed extraction ends the build, and the root is never cleaned",
			retries:          2,
			outsideContainer: true,
			extractErrs:      []error{errExtract},
			wantCalls:        []string{"extract"},
			wantErr:          errExtract,
		},
		{
			description:      "outside a container and without a retry a failed extraction ends the build",
			retries:          0,
			outsideContainer: true,
			extractErrs:      []error{errExtract},
			wantCalls:        []string{"extract"},
			wantErr:          errExtract,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			originalGetFSFromImage, originalRootCleaner, originalInContainer := getFSFromImage, rootCleaner, inContainer
			defer func() {
				getFSFromImage, rootCleaner, inContainer = originalGetFSFromImage, originalRootCleaner, originalInContainer
			}()
			// The machine that runs the tests may or may not be a container.
			inContainer = func() bool { return !tc.outsideContainer }

			var calls []string
			extractions := 0
			getFSFromImage = func(string, v1.Image, util.ExtractFunction) ([]string, error) {
				calls = append(calls, "extract")
				if extractions >= len(tc.extractErrs) {
					return nil, errors.New("the image was extracted more often than the test expects")
				}
				err := tc.extractErrs[extractions]
				extractions++
				return nil, err
			}
			rootCleaner = func(root string) (func() error, error) {
				calls = append(calls, "look")
				if root != config.RootDir {
					t.Errorf("expected the root %s to be looked at, got %s", config.RootDir, root)
				}
				if tc.lookErr != nil {
					return nil, tc.lookErr
				}
				return func() error {
					calls = append(calls, "clean")
					return tc.cleanErr
				}, nil
			}

			executed := false
			sb := &stageBuilder{
				args:        dockerfile.NewBuildArgs([]string{}), // required or code will panic
				opts:        &config.KanikoOptions{ImageFSExtractRetry: tc.retries},
				cf:          &v1.ConfigFile{Config: v1.Config{Env: make([]string, 0)}},
				snapshotter: &fakeSnapShotter{},
				layerCache:  &fakeLayerCache{},
				cmds:        []commands.DockerCommand{unpackingCommand{executed: &executed}},
			}

			// With a nil wantErr this asks for a nil err.
			err := sb.build()
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("expected the error %v, got %v", tc.wantErr, err)
			}
			if diff := cmp.Diff(tc.wantCalls, calls); diff != "" {
				t.Errorf("unexpected order of looking, extracting and cleaning (-want +got):\n%s", diff)
			}
			// The stage's command runs only on an image that was extracted
			// without an error.
			if want := tc.wantErr == nil; executed != want {
				t.Errorf("expected the stage's command to be executed: %v, got %v", want, executed)
			}
		})
	}
}

// Test_inContainer_is_proc_InContainer checks that the stage builder asks
// whether it is in a container with proc.InContainer, which is also what the
// executor calls before it requires --force. The test above replaces
// inContainer, so it cannot tell. The call of the executor has no test.
func Test_inContainer_is_proc_InContainer(t *testing.T) {
	if reflect.ValueOf(inContainer).Pointer() != reflect.ValueOf(proc.InContainer).Pointer() {
		t.Error("inContainer is not proc.InContainer")
	}
}
