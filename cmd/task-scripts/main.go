/*
Copyright 2026.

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

// Package main writes the step scripts that Tasks run from the operator image,
// tasks.TaskScripts, to tasks.TaskScriptsDir under an image root that the image
// build copies in. They come from the same embedded sources as the Tasks.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
)

func main() {
	root := flag.String("root", "", "Image root to write the scripts under")
	flag.Parse()
	if *root == "" {
		fmt.Fprintln(os.Stderr, "--root is required")
		os.Exit(2)
	}

	dir := filepath.Join(*root, tasks.TaskScriptsDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error creating %s: %v\n", dir, err)
		os.Exit(1)
	}
	// World-readable: steps run them as any user, through an interpreter.
	for name, script := range tasks.TaskScripts() {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(script), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "error writing %s: %v\n", path, err)
			os.Exit(1)
		}
	}
}
