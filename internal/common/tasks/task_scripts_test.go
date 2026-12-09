package tasks

import (
	"context"
	"path"
	"regexp"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

// tektonVariable matches the variables Tekton substitutes in a step's fields,
// such as $(params.x), $(workspaces.x.path) or $(results.x.path).
var tektonVariable = regexp.MustCompile(`\$\((params|workspaces|results|steps|step|context|tasks|artifacts)[.\[][^)]*\)`)

// Steps read TaskScripts from the operator image, where Tekton substitutes
// nothing: a variable left in one runs as a shell command substitution.
func TestTaskScriptsUseNoTektonVariables(t *testing.T) {
	scripts := TaskScripts()
	if len(scripts) == 0 {
		t.Fatal("no task scripts")
	}
	for name, script := range scripts {
		for _, variable := range tektonVariable.FindAllString(script, -1) {
			t.Errorf("%s uses the Tekton variable %s; pass it through the step's env", name, variable)
		}
	}
}

func TestBuildTaskRunsScriptsFromOperatorImage(t *testing.T) {
	const image = "registry.example/ado/operator@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	task := GenerateBuildAutomotiveImageTask("test-ns", &BuildConfig{ScriptsImage: image}, "")
	if err := task.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}

	var volume string
	for _, v := range task.Spec.Volumes {
		if v.Image != nil && v.Image.Reference == image {
			volume = v.Name
		}
	}
	if volume == "" {
		t.Fatalf("build task has no image volume of %s", image)
	}
	scripts := TaskScripts()
	for _, step := range task.Spec.Steps {
		var mount *corev1.VolumeMount
		for i := range step.VolumeMounts {
			if step.VolumeMounts[i].Name == volume {
				mount = &step.VolumeMounts[i]
			}
		}
		if mount == nil || !mount.ReadOnly {
			t.Errorf("step %s must mount volume %s read-only, got %+v", step.Name, volume, mount)
			continue
		}
		dir := path.Join(mount.MountPath, TaskScriptsDir) + "/"
		_, file, found := strings.Cut(step.Script, dir)
		file, _, _ = strings.Cut(file, "\n")
		if !found || scripts[file] == "" {
			t.Errorf("step %s runs no script of %s: %q", step.Name, dir, step.Script)
		}
	}
}

func TestBuildTaskStepsReceiveWorkspacePathsThroughEnvironment(t *testing.T) {
	task := GenerateBuildAutomotiveImageTask("test-ns", nil, "")
	want := map[string]string{
		"WORKSPACE_PATH":       "$(workspaces.shared-workspace.path)",
		"MANIFEST_CONFIG_PATH": "$(workspaces.manifest-config-workspace.path)",
	}
	for _, step := range task.Spec.Steps {
		got := make(map[string]string)
		for _, env := range step.Env {
			got[env.Name] = env.Value
		}
		for name, value := range want {
			if got[name] != value {
				t.Errorf("step %s: environment %s = %q, want %q", step.Name, name, got[name], value)
			}
		}
	}
}
