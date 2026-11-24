package controllerutils

import (
	"context"
	stderrors "errors"
	"testing"
	"time"

	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func tektonGVK(kind string) schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: "tekton.dev", Version: "v1", Kind: kind}
}

func mapperWith(kinds ...string) apimeta.RESTMapper {
	mapper := apimeta.NewDefaultRESTMapper(nil)
	for _, kind := range kinds {
		mapper.Add(tektonGVK(kind), apimeta.RESTScopeNamespace)
	}
	return mapper
}

func TestTektonInstalled(t *testing.T) {
	installed, err := TektonInstalled(mapperWith("Task", "Pipeline", "TaskRun", "PipelineRun"), "Task", "PipelineRun")
	if err != nil || !installed {
		t.Fatalf("TektonInstalled = %t, %v; want installed", installed, err)
	}
	installed, err = TektonInstalled(mapperWith("Task"), "Task", "PipelineRun")
	if err != nil || installed {
		t.Fatalf("TektonInstalled = %t, %v; want not installed, no error", installed, err)
	}
}

// A discovery failure must not read as "Tekton is not installed": the caller has
// to fail so the pod restarts and tries again, rather than run degraded.
func TestTektonInstalledReturnsDiscoveryErrors(t *testing.T) {
	_, err := TektonInstalled(failingMapper{}, "Task")
	if err == nil {
		t.Fatal("TektonInstalled hid a discovery error")
	}
}

// failingMapper reports a non-NoMatch discovery error.
type failingMapper struct{ apimeta.RESTMapper }

func (failingMapper) RESTMapping(schema.GroupKind, ...string) (*apimeta.RESTMapping, error) {
	return nil, stderrors.New("discovery is unavailable")
}

// The watcher stops the manager once Tekton appears, so the watches skipped at
// startup are registered by the restarted process.
func TestTektonWatcherRestartsWhenTektonAppears(t *testing.T) {
	mapper := apimeta.NewDefaultRESTMapper(nil)
	watcher := &tektonWatcher{mapper: mapper, interval: 5 * time.Millisecond}

	done := make(chan error, 1)
	go func() { done <- watcher.Start(context.Background()) }()

	// Tekton appears after the watcher started.
	for _, kind := range allTektonKinds {
		mapper.Add(tektonGVK(kind), apimeta.RESTScopeNamespace)
	}

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("watcher returned nil; want an error that restarts the manager")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not notice Tekton within the interval")
	}
}

// The watcher stops quietly when the manager shuts down.
func TestTektonWatcherStopsOnContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	watcher := &tektonWatcher{mapper: apimeta.NewDefaultRESTMapper(nil), interval: 5 * time.Millisecond}
	done := make(chan error, 1)
	go func() { done <- watcher.Start(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("watcher returned %v on shutdown, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watcher did not stop on context cancellation")
	}
}
