package tasks

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// The build step alone mounts the cache volume. The Task leaves the volume to
// the PipelineRun, which gives it to the build task alone: a workspace's
// build-cache PVC, or an emptyDir. Tekton rejects a pod template volume whose
// name the Task already declares.
func TestBuildStepMountsTheCacheVolume(t *testing.T) {
	task := GenerateBuildAutomotiveImageTask("test-ns", &BuildConfig{}, "")
	for _, volume := range task.Spec.Volumes {
		if volume.Name == VolumeNameBuildCache {
			t.Fatalf("the Task declares the cache volume, so the PipelineRun cannot supply it: %+v", volume)
		}
	}
	var mountedBy []string
	for _, step := range task.Spec.Steps {
		for _, mount := range step.VolumeMounts {
			if mount.Name != VolumeNameBuildCache {
				continue
			}
			mountedBy = append(mountedBy, step.Name)
			if mount.MountPath != BuildCacheMountPath {
				t.Errorf("cache mounted at %q, want %q", mount.MountPath, BuildCacheMountPath)
			}
		}
		if step.Name != PipelineTaskBuildImage {
			continue
		}
		cachePath := ""
		for _, env := range step.Env {
			if env.Name == "CACHE_PATH" {
				cachePath = env.Value
			}
		}
		if cachePath != BuildCacheMountPath {
			t.Errorf("CACHE_PATH = %q, want %q", cachePath, BuildCacheMountPath)
		}
	}
	if !slices.Equal(mountedBy, []string{PipelineTaskBuildImage}) {
		t.Fatalf("cache mounted by steps %v, want only %s", mountedBy, PipelineTaskBuildImage)
	}
}

// osbuild's store lives on the cache volume, not the shared workspace, and the
// build keeps the cached trees as osbuild wrote them: system directories such
// as /var/log/journal are setgid in the images built from them. The volume was
// once the shared workspace, whose build-cache/ an fsGroup rewrote, so the
// build drops all it finds there but its own directory and the filesystem's.
func TestPersistentCacheLivesOnTheCacheVolume(t *testing.T) {
	cache, workspace := t.TempDir(), t.TempDir()
	journal := filepath.Join(cache, "aib-build", "osbuild_store", "tree", "var", "log", "journal")
	stale := filepath.Join(cache, "aib-build", "image_output--previous")
	oldCache := filepath.Join(cache, "build-cache", "osbuild_store", "tree")
	oldScratch := filepath.Join(cache, "scratch-build", "tmp")
	lostFound := filepath.Join(cache, "lost+found")
	for _, dir := range []string{journal, stale, oldCache, oldScratch, lostFound} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(journal, 0o755|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	upload := filepath.Join(workspace, "image.aib.yml")
	if err := os.WriteFile(upload, []byte("name: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	script := shellFunctions(t, buildImageScript, "prepare_build_directory() {", "\nselect_single_referrer_digest() {") +
		"\nprepare_build_directory\nprintf '%s' \"$BUILD_DIR\" > \"$CACHE_PATH.build-dir\"\n"
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "USE_PERSISTENT_CACHE=true", "CACHE_PATH="+cache, "WORKSPACE_PATH="+workspace)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("prepare_build_directory failed: %v\n%s", err, out)
	}

	buildDir, err := os.ReadFile(cache + ".build-dir")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(cache, "aib-build"); string(buildDir) != want {
		t.Fatalf("BUILD_DIR = %q, want %q", buildDir, want)
	}
	info, err := os.Stat(journal)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSetgid == 0 {
		t.Errorf("cached directory lost its setgid bit: %v", info.Mode())
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the previous build's output was kept: %v", err)
	}
	for _, old := range []string{filepath.Join(cache, "build-cache"), filepath.Join(cache, "scratch-build")} {
		if _, err := os.Stat(old); !os.IsNotExist(err) {
			t.Errorf("%s from the old layout was kept: %v", filepath.Base(old), err)
		}
	}
	if _, err := os.Stat(lostFound); err != nil {
		t.Errorf("the filesystem's lost+found was removed: %v", err)
	}
	if _, err := os.Stat(upload); err != nil {
		t.Errorf("an uploaded file on the shared workspace was removed: %v", err)
	}
}
