package tasks

import (
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"

	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Tekton writes a Task's step scripts to disk from an init container,
// place-scripts, that runs "sh -c" with all of them in its one argument.
// Linux caps a single argument at MAX_ARG_STRLEN, 32 pages counting the
// terminating NUL: 131072 bytes with 4 KiB pages. Over that, every run of the
// Task fails before its first step with "Argument list too long".
func TestStepScriptsFitInPlaceScriptsArgument(t *testing.T) {
	const maxArgStrlen = 32 * 4096
	config := &BuildConfig{}
	generated := slices.Concat([]*tektonv1.Task{
		GenerateBuildAutomotiveImageTask("test-ns", config, ""),
		GeneratePushArtifactRegistryTask("test-ns", config),
		GeneratePushArtifactS3Task("test-ns", config),
		GeneratePrepareBuilderTask("test-ns", config),
		GenerateFlashTask("test-ns", config),
		GenerateGitSourceTask("test-ns", config),
		GenerateGitSourceDiscoveryTask("test-ns", config),
	}, GenerateSealedTasks("test-ns", config))
	pipeline := GenerateTektonPipeline("automotive-build-pipeline", "test-ns", config)
	for _, pipelineTask := range slices.Concat(pipeline.Spec.Tasks, pipeline.Spec.Finally) {
		if pipelineTask.TaskSpec != nil {
			generated = append(generated, &tektonv1.Task{ObjectMeta: metav1.ObjectMeta{Name: pipelineTask.Name}, Spec: pipelineTask.TaskSpec.TaskSpec})
		}
	}
	for _, task := range generated {
		size := len(placeScriptsArgument(task.Spec.Steps)) + 1 // the terminating NUL
		t.Logf("%s: place-scripts argument %d of %d bytes", task.Name, size, maxArgStrlen)
		if size > maxArgStrlen {
			t.Errorf("Task %s: place-scripts argument is %d bytes, over Linux's limit of %d", task.Name, size, maxArgStrlen)
		}
	}
}

// placeScriptsArgument builds the argument as placeScriptInContainer in
// Tekton's pkg/pod/script.go does for Linux steps; xxxxx stands for the random
// suffix of each script's file name. Tekton substitutes $(params...) in the
// scripts first, so a script that uses them grows or shrinks by their values.
func placeScriptsArgument(steps []tektonv1.Step) string {
	var argument strings.Builder
	for i, step := range steps {
		if step.Script == "" {
			continue
		}
		script := step.Script
		if !strings.HasPrefix(strings.TrimSpace(script), "#!") {
			script = "#!/bin/sh\nset -e\n" + script
		}
		fmt.Fprintf(&argument, `scriptfile="/tekton/scripts/script-%d-xxxxx"
touch ${scriptfile} && chmod +x ${scriptfile}
cat > ${scriptfile} << '_EOF_'
%s
_EOF_
/tekton/bin/entrypoint decode-script "${scriptfile}"
`, i, base64.StdEncoding.EncodeToString([]byte(script)))
	}
	return argument.String()
}
