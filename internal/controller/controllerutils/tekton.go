package controllerutils

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/go-logr/logr"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrl "sigs.k8s.io/controller-runtime"
)

// tektonWatchInterval is how often the operator checks whether Tekton has
// appeared while it is running without Tekton's watches.
const tektonWatchInterval = 30 * time.Second

// allTektonKinds are the kinds the controllers watch or own; the restart
// watcher waits for all of them.
var allTektonKinds = []string{"Task", "Pipeline", "TaskRun", "PipelineRun"}

// TektonInstalled reports whether the cluster serves every kind in kinds.
//
// A controller must not watch a Tekton kind the cluster does not serve: the
// shared cache waits for every watch to sync before starting, so a watch on an
// absent CRD keeps the whole manager from starting — and then nothing could even
// report that it is waiting for Tekton. Controllers that lose their watches this
// way still make progress through their own requeues.
//
// Only a missing mapping counts as not installed. Any other discovery failure
// is returned, so setup fails and the pod restarts instead of running degraded
// for its whole life.
func TektonInstalled(mapper apimeta.RESTMapper, kinds ...string) (bool, error) {
	for _, kind := range kinds {
		if _, err := mapper.RESTMapping(schema.GroupKind{Group: "tekton.dev", Kind: kind}, "v1"); err != nil {
			if apimeta.IsNoMatchError(err) {
				return false, nil
			}
			return false, fmt.Errorf("discover Tekton %s: %w", kind, err)
		}
	}
	return true, nil
}

// tektonWatchOnce keeps one watcher per manager, however many controllers ask.
var tektonWatchOnce sync.Once

// WatchForTekton arranges for the operator to restart once the Tekton APIs
// appear. The watches skipped at startup cannot be added to a running manager,
// so a restart is how they get registered. It does nothing when Tekton is
// already installed, and registers at most one watcher per process.
func WatchForTekton(mgr ctrl.Manager) error {
	installed, err := TektonInstalled(mgr.GetRESTMapper(), allTektonKinds...)
	if err != nil {
		return err
	}
	if installed {
		return nil
	}
	var addErr error
	tektonWatchOnce.Do(func() {
		addErr = mgr.Add(&tektonWatcher{
			mapper:   mgr.GetRESTMapper(),
			interval: tektonWatchInterval,
			log:      mgr.GetLogger().WithName("tekton-watch"),
		})
	})
	return addErr
}

// tektonWatcher stops the manager once Tekton is installed. A runnable that
// returns an error makes the manager return it and the process exit; the pod
// restarts with Tekton present, and the controllers register their watches.
type tektonWatcher struct {
	mapper   apimeta.RESTMapper
	interval time.Duration
	log      logr.Logger
}

func (w *tektonWatcher) Start(ctx context.Context) error {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			installed, err := TektonInstalled(w.mapper, allTektonKinds...)
			if err != nil {
				// A discovery hiccup is not proof that Tekton is absent; look again.
				w.log.Error(err, "Failed to check for the Tekton APIs; will retry")
				continue
			}
			if installed {
				return fmt.Errorf("the Tekton APIs are now available; restarting so their watches are registered")
			}
		}
	}
}
