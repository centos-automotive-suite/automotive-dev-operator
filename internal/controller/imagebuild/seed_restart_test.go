package imagebuild

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/seed"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

// pullError is Tekton's message for a seed the registry no longer has, as seen
// on OpenShift. The image's name is long and in it five times, which makes the
// message longer than an event may be.
var pullError = strings.NewReplacer(
	"IMAGE", "image-registry.openshift-image-registry.svc:5000/automotive-dev-operator-system/aib-seed",
	"DIGEST", "sha256:"+strings.Repeat("b", 64),
).Replace(`the step "build-image" in TaskRun "seed-unusable-test-1-0a8e5-build-psp4r-build-image" failed to pull the image "". ` +
	`The pod errored with the message: "Back-off pulling image "IMAGE@DIGEST": ErrImagePull: unable to pull image or OCI artifact: ` +
	`pull image err: initializing source docker://IMAGE@DIGEST: reading manifest DIGEST in IMAGE: manifest unknown; ` +
	`artifact err: image reference: get manifest from ref: create image source: reading manifest DIGEST in IMAGE: manifest unknown."`)

// seededBuild is a build whose first PipelineRun was given a seed.
type seededBuild struct {
	*ImageBuildReconciler
	t        *testing.T
	recorder *record.FakeRecorder
	key      types.NamespacedName
	seed     automotivev1alpha1.BuildSeedStatus
}

func startSeededBuild(t *testing.T, funcs interceptor.Funcs) *seededBuild {
	t.Helper()
	build := seedTestBuild()
	build.Spec.AIB.Manifest = "name: test\n"
	build.Status.Phase = phaseBuilding
	tag, digest := seed.Tag(&build.Spec), "sha256:"+strings.Repeat("b", 64)
	r, recorder := seedRunReconciler(build, funcs, seedStream(build.Namespace, map[string]string{tag: digest}))
	b := &seededBuild{ImageBuildReconciler: r, t: t, recorder: recorder, key: client.ObjectKeyFromObject(build),
		seed: automotivev1alpha1.BuildSeedStatus{Tag: tag, Image: seed.Repository(build.Namespace) + "@" + digest, Result: automotivev1alpha1.SeedOffered}}
	b.reconcile()
	if got := b.get().Status.Seed; got == nil || *got != b.seed {
		t.Fatalf("seed of the first run = %+v, want %+v", got, b.seed)
	}
	return b
}

func (b *seededBuild) reconcileOnce() error {
	_, err := b.Reconcile(b.t.Context(), ctrl.Request{NamespacedName: b.key})
	return err
}

func (b *seededBuild) reconcile() {
	b.t.Helper()
	if err := b.reconcileOnce(); err != nil {
		b.t.Fatal(err)
	}
}

func (b *seededBuild) get() *automotivev1alpha1.ImageBuild {
	b.t.Helper()
	build := &automotivev1alpha1.ImageBuild{}
	if err := b.APIReader.Get(b.t.Context(), b.key, build); err != nil {
		b.t.Fatal(err)
	}
	return build
}

func (b *seededBuild) runs() []tektonv1.PipelineRun {
	b.t.Helper()
	runs := &tektonv1.PipelineRunList{}
	if err := b.APIReader.List(b.t.Context(), runs); err != nil {
		b.t.Fatal(err)
	}
	return runs.Items
}

// run is the build's only PipelineRun.
func (b *seededBuild) run() *tektonv1.PipelineRun {
	b.t.Helper()
	runs := b.runs()
	if len(runs) != 1 {
		b.t.Fatalf("PipelineRuns = %d, want 1", len(runs))
	}
	return &runs[0]
}

// end finishes the build's only run, whose tasks ended as given. The TaskRuns
// come named after their tasks.
func (b *seededBuild) end(children ...*tektonv1.TaskRun) {
	b.t.Helper()
	run, reason := b.run(), "Succeeded"
	for _, child := range children {
		if !isTaskRunSuccessful(child) {
			reason = "Failed"
		}
	}
	run.Status = resultPipeline(b.get(), reason, children...).Status
	for i, child := range children {
		child.Name, child.Namespace = run.Name+"-"+child.Name, run.Namespace
		run.Status.ChildReferences[i].Name = child.Name
		if err := b.Create(b.t.Context(), child); err != nil {
			b.t.Fatal(err)
		}
	}
	if err := b.Update(b.t.Context(), run); err != nil {
		b.t.Fatal(err)
	}
}

func failedTask(name string, reason tektonv1.TaskRunReason) *tektonv1.TaskRun {
	task := resultTask(name, string(reason), nil)
	task.Status.Conditions[0].Message = pullError
	return task
}

// seedEvents drains the build's events and returns those about its seed.
func (b *seededBuild) seedEvents() []string {
	events := []string{}
	for {
		select {
		case event := <-b.recorder.Events:
			if strings.Contains(event, eventReasonSeedSkipped) {
				events = append(events, event)
			}
		default:
			return events
		}
	}
}

// restarted checks that a run without the seed took the place of first, that
// the build says why, and that nobody saw it stop building.
func (b *seededBuild) restarted(first, publish string) {
	b.t.Helper()
	run, build := b.run(), b.get()
	if run.Name == first || build.Status.PipelineRunName != run.Name {
		b.t.Fatalf("PipelineRun = %s, recorded %s, want one in place of %s", run.Name, build.Status.PipelineRunName, first)
	}
	params := planParamValues(run)
	if params["seed-ref"] != "" || params["seed-publish-ref"] != publish || (params["seed-ttl"] != "") != (publish != "") {
		b.t.Errorf("seed-ref = %q, seed-publish-ref = %q, seed-ttl = %q, want no seed and %q to publish to",
			params["seed-ref"], params["seed-publish-ref"], params["seed-ttl"], publish)
	}
	for _, volume := range run.Spec.TaskRunSpecs[0].PodTemplate.Volumes {
		if volume.Name == tasks.VolumeNameSeed && (volume.Image != nil || volume.EmptyDir == nil) {
			b.t.Errorf("seed volume = %+v, want an emptyDir", volume)
		}
	}
	want := b.seed
	want.Result = automotivev1alpha1.SeedUnusable
	if got := build.Status.Seed; got == nil || *got != want {
		b.t.Errorf("seed = %+v, want %+v", got, want)
	}
	if build.Status.Phase != phaseBuilding || build.Status.CompletionTime != nil || build.Status.TerminalResult != nil {
		b.t.Errorf("status = %+v, want a build that never stopped", build.Status)
	}
	events := b.seedEvents()
	if len(events) != 1 {
		b.t.Fatalf("events = %q, want one about the seed", events)
	}
	note, warning := strings.CutPrefix(events[0], "Warning SharedBuildCacheSkipped ")
	if !warning || !strings.HasPrefix(note, "Starting the build again without the shared build cache: ") || !strings.Contains(note, "manifest unknown") {
		b.t.Errorf("event = %q, want a warning that the build starts again, and why", events[0])
	}
	if len(note) > 1024 {
		b.t.Errorf("the event's note has %d bytes, and the API server takes 1024", len(note))
	}
}

func (b *seededBuild) publishRef() string {
	return seed.Repository(b.key.Namespace) + ":" + b.seed.Tag
}

// The shared build cache only makes builds faster, so a build whose pod could
// not start with its seed starts again without it, once. It still publishes: a
// seed the registry lost is then replaced for every build. What the second run
// ends with is the build's outcome.
func TestBuildStartsAgainWithoutAnUnusableSeed(t *testing.T) {
	const published = "registry/aib-seed@sha256:1"
	for _, reason := range []tektonv1.TaskRunReason{tektonv1.TaskRunReasonImagePullFailed, tektonv1.TaskRunReasonPodCreationFailed} {
		for _, tc := range []struct {
			name        string
			second      *tektonv1.TaskRun
			phase       string
			message     string
			publication *automotivev1alpha1.SeedPublication
		}{
			{name: "then fails the same way", second: failedTask("build-image", reason), phase: phaseFailed, message: "Image build failed: " + pullError},
			{name: "then succeeds", phase: phaseCompleted, message: "Build completed successfully",
				second:      resultTask("build-image", "Succeeded", map[string]string{"build-timing": `{"seed":{"publication":{"result":"Published","image":"` + published + `"}}}`}),
				publication: &automotivev1alpha1.SeedPublication{Result: automotivev1alpha1.SeedPublished, Image: published}},
		} {
			t.Run(string(reason)+"/"+tc.name, func(t *testing.T) {
				b := startSeededBuild(t, interceptor.Funcs{})
				first := b.run().Name
				b.end(failedTask("build-image", reason))
				for range 4 {
					b.reconcile()
				}
				b.restarted(first, b.publishRef())

				b.end(tc.second)
				second := b.run().Name
				b.reconcile()
				build := b.get()
				if build.Status.Phase != tc.phase || build.Status.Message != tc.message {
					t.Errorf("phase = %s, message = %q, want %s, %q", build.Status.Phase, build.Status.Message, tc.phase, tc.message)
				}
				want := b.seed
				want.Result, want.Publication = automotivev1alpha1.SeedUnusable, tc.publication
				if !reflect.DeepEqual(build.Status.Seed, &want) {
					t.Errorf("seed = %+v, want %+v", build.Status.Seed, want)
				}
				if b.run().Name != second || len(b.seedEvents()) != 0 {
					t.Error("the build started a third time")
				}
			})
		}
	}
}

// A build whose run failed for any other reason fails with it: the pod started
// with the seed, or another task failed.
func TestOtherFailuresDoNotStartTheBuildAgain(t *testing.T) {
	built := func() *tektonv1.TaskRun { return resultTask("build-image", "Succeeded", nil) }
	for _, tc := range []struct {
		name  string
		tasks []*tektonv1.TaskRun
	}{
		{name: "build step failed", tasks: []*tektonv1.TaskRun{failedTask("build-image", tektonv1.TaskRunReasonStepFailed)}},
		{name: "build timed out", tasks: []*tektonv1.TaskRun{failedTask("build-image", tektonv1.TaskRunReasonTimedOut)}},
		{name: "missing Secret", tasks: []*tektonv1.TaskRun{failedTask("build-image", tektonv1.TaskRunReasonCreateContainerConfigError)}},
		{name: "push image not pulled", tasks: []*tektonv1.TaskRun{built(), failedTask(pipelineTaskPushDisk, tektonv1.TaskRunReasonImagePullFailed)}},
		{name: "push pod not created", tasks: []*tektonv1.TaskRun{built(), failedTask(pipelineTaskPushDisk, tektonv1.TaskRunReasonPodCreationFailed)}},
		{name: "push failed", tasks: []*tektonv1.TaskRun{built(), failedTask(pipelineTaskPushDisk, tektonv1.TaskRunReasonFailed)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := startSeededBuild(t, interceptor.Funcs{})
			first := b.run().Name
			b.end(tc.tasks...)
			b.reconcile()
			if build := b.get(); build.Status.Phase != phaseFailed || build.Status.Seed.Result != automotivev1alpha1.SeedOffered || b.run().Name != first {
				t.Fatalf("status = %+v, want it to fail with its first run", build.Status)
			}
			if events := b.seedEvents(); len(events) != 0 {
				t.Errorf("events = %q, want none about the seed", events)
			}
		})
	}
}

// Whatever step of starting again fails, the next reconcile carries on from
// there: the build gets one new run and one event, and never leaves Building.
func TestInterruptedRestartConverges(t *testing.T) {
	type fault func() error
	onRun := func(obj client.Object, fail fault) error {
		if _, ok := obj.(*tektonv1.PipelineRun); ok {
			return fail()
		}
		return nil
	}
	for name, funcs := range map[string]func(fail fault) interceptor.Funcs{
		"reading the build task": func(fail fault) interceptor.Funcs {
			return interceptor.Funcs{Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*tektonv1.TaskRun); ok {
					if err := fail(); err != nil {
						return err
					}
				}
				return c.Get(ctx, key, obj, opts...)
			}}
		},
		"recording that the seed is unusable": func(fail fault) interceptor.Funcs {
			return interceptor.Funcs{SubResourcePatch: func(ctx context.Context, c client.Client, name string, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
				if err := fail(); err != nil {
					return err
				}
				return c.SubResource(name).Patch(ctx, obj, patch, opts...)
			}}
		},
		"deleting the failed run": func(fail fault) interceptor.Funcs {
			return interceptor.Funcs{Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
				if err := onRun(obj, fail); err != nil {
					return err
				}
				return c.Delete(ctx, obj, opts...)
			}}
		},
		"creating the new run": func(fail fault) interceptor.Funcs {
			return interceptor.Funcs{Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
				if err := onRun(obj, fail); err != nil {
					return err
				}
				return c.Create(ctx, obj, opts...)
			}}
		},
		"recording the new run": func(fail fault) interceptor.Funcs {
			return interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, name string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if err := fail(); err != nil {
					return err
				}
				return c.SubResource(name).Update(ctx, obj, opts...)
			}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			armed := false
			b := startSeededBuild(t, funcs(func() error {
				if !armed {
					return nil
				}
				armed = false
				return errors.New("etcd is down")
			}))
			first := b.run().Name
			b.end(failedTask("build-image", tektonv1.TaskRunReasonImagePullFailed))
			armed = true
			failures := 0
			for range 6 {
				if err := b.reconcileOnce(); err != nil {
					failures++
				}
				if phase := b.get().Status.Phase; phase != phaseBuilding {
					t.Fatalf("phase = %s, want %s", phase, phaseBuilding)
				}
			}
			if failures != 1 {
				t.Fatalf("%d reconciles failed, want the one interrupted", failures)
			}
			b.restarted(first, b.publishRef())
		})
	}
}

// A finalizer, such as Tekton Chains', can keep the failed run for a while after
// it is deleted. The new run waits until it is gone, without another event.
func TestRestartWaitsForTheFailedRunToGo(t *testing.T) {
	b := startSeededBuild(t, interceptor.Funcs{})
	run := b.run()
	run.Finalizers = []string{"chains.tekton.dev/pipelinerun"}
	if err := b.Update(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	b.end(failedTask("build-image", tektonv1.TaskRunReasonImagePullFailed))
	for range 3 {
		b.reconcile()
	}
	lingering := b.run()
	if lingering.Name != run.Name || lingering.DeletionTimestamp == nil {
		t.Fatalf("PipelineRun = %s, deleted at %v, want %s being deleted", lingering.Name, lingering.DeletionTimestamp, run.Name)
	}
	lingering.Finalizers = nil
	if err := b.Update(t.Context(), lingering); err != nil {
		t.Fatal(err)
	}
	b.reconcile()
	b.restarted(run.Name, b.publishRef())
}

// Turned off between the runs, the cache is neither read nor published to. The
// build still says that its seed was unusable.
func TestCacheTurnedOffDuringARestart(t *testing.T) {
	b := startSeededBuild(t, interceptor.Funcs{})
	first := b.run().Name
	b.end(failedTask("build-image", tektonv1.TaskRunReasonImagePullFailed))
	b.reconcile()
	config := &automotivev1alpha1.OperatorConfig{}
	if err := b.Get(t.Context(), types.NamespacedName{Namespace: controllerutils.OperatorNamespace(), Name: "config"}, config); err != nil {
		t.Fatal(err)
	}
	config.Spec.OSBuilds.SharedBuildCache = &automotivev1alpha1.SharedBuildCacheConfig{Enabled: false}
	if err := b.Update(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	b.reconcile()
	b.restarted(first, "")
}

// A cancel can arrive at any step of starting again. The build ends Cancelled,
// and none of its runs is left running, not even one it did not record.
func TestCancelDuringARestart(t *testing.T) {
	for _, tc := range []struct {
		name string
		// reconciles is how many go by between the failure and the cancel.
		reconciles int
		loseRecord bool
		seed       automotivev1alpha1.SeedResult
	}{
		{name: "before it", seed: automotivev1alpha1.SeedOffered},
		{name: "with the failed run gone", reconciles: 1, seed: automotivev1alpha1.SeedUnusable},
		{name: "with the new run running", reconciles: 2, seed: automotivev1alpha1.SeedUnusable},
		{name: "with the new run not recorded", reconciles: 2, loseRecord: true, seed: automotivev1alpha1.SeedUnusable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lose := false
			b := startSeededBuild(t, interceptor.Funcs{
				SubResourceUpdate: func(ctx context.Context, c client.Client, name string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
					if lose {
						return apierrors.NewConflict(schema.GroupResource{Resource: "imagebuilds"}, obj.GetName(), nil)
					}
					return c.SubResource(name).Update(ctx, obj, opts...)
				},
			})
			b.end(failedTask("build-image", tektonv1.TaskRunReasonImagePullFailed))
			lose = tc.loseRecord
			for range tc.reconciles {
				if err := b.reconcileOnce(); err != nil && !apierrors.IsConflict(err) {
					t.Fatal(err)
				}
			}
			lose = false
			before := len(b.runs())
			build := b.get()
			build.Annotations[terminal.CancellationAnnotation] = "true"
			if err := b.Update(t.Context(), build); err != nil {
				t.Fatal(err)
			}
			b.reconcile()
			for _, run := range b.runs() {
				if isPipelineRunCompleted(&run) {
					continue
				}
				if !run.IsCancelled() {
					t.Fatalf("PipelineRun %s was not asked to stop", run.Name)
				}
				run.Status = resultPipeline(build, string(tektonv1.PipelineRunReasonCancelled)).Status
				if err := b.Update(t.Context(), &run); err != nil {
					t.Fatal(err)
				}
			}
			b.reconcile()
			build = b.get()
			if build.Status.Phase != phaseCancelled || build.Status.Seed.Result != tc.seed {
				t.Errorf("phase = %s, seed = %+v, want %s and %s", build.Status.Phase, build.Status.Seed, phaseCancelled, tc.seed)
			}
			if after := len(b.runs()); after != before {
				t.Errorf("PipelineRuns = %d, want the %d there were at the cancel", after, before)
			}
		})
	}
}

// The cache can lag behind what the last reconcile wrote. A build must then not
// start a run it already has, nor give the new run the seed that was unusable.
func TestStaleCacheStartsNoOtherRun(t *testing.T) {
	stale := func(b *seededBuild, funcs interceptor.Funcs) (restore func()) {
		live := b.Client
		b.Client = interceptor.NewClient(live.(client.WithWatch), funcs)
		return func() { b.Client = live }
	}
	withoutRuns := interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*tektonv1.PipelineRun); ok {
				return apierrors.NewNotFound(schema.GroupResource{Resource: "pipelineruns"}, key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		},
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*tektonv1.PipelineRunList); ok {
				return nil
			}
			return c.List(ctx, list, opts...)
		},
	}
	for _, recorded := range []bool{true, false} {
		t.Run(map[bool]string{true: "recorded run", false: "run not recorded"}[recorded], func(t *testing.T) {
			b := startSeededBuild(t, interceptor.Funcs{})
			first := b.run().Name
			if !recorded {
				build := b.get()
				build.Status.PipelineRunName = ""
				if err := b.Status().Update(t.Context(), build); err != nil {
					t.Fatal(err)
				}
			}
			defer stale(b, withoutRuns)()
			b.reconcile()
			if b.run().Name != first || b.get().Status.PipelineRunName != first {
				t.Fatalf("PipelineRun = %s, recorded %q, want %s", b.run().Name, b.get().Status.PipelineRunName, first)
			}
		})
	}
	t.Run("unusable seed", func(t *testing.T) {
		b := startSeededBuild(t, interceptor.Funcs{})
		first, before := b.run().Name, b.get()
		b.end(failedTask("build-image", tektonv1.TaskRunReasonImagePullFailed))
		b.reconcile()
		restore := stale(b, interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if build, ok := obj.(*automotivev1alpha1.ImageBuild); ok {
					before.DeepCopyInto(build)
					return nil
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
		if err := b.reconcileOnce(); !apierrors.IsConflict(err) {
			t.Fatalf("recording the new run on a stale build: %v, want a conflict", err)
		}
		restore()
		b.reconcile()
		b.restarted(first, b.publishRef())
	})
}

// The params of a run without a seed do not say why it has none, so recording
// one keeps that the build's seed was unusable.
func TestRecordedRunKeepsAnUnusableSeed(t *testing.T) {
	unusable := automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: "registry/aib-seed@sha256:1", Result: automotivev1alpha1.SeedUnusable}
	offered := automotivev1alpha1.BuildSeedStatus{Tag: "t", Image: "registry/aib-seed@sha256:2", Result: automotivev1alpha1.SeedOffered}
	unavailable := automotivev1alpha1.BuildSeedStatus{Tag: "t", Result: automotivev1alpha1.SeedUnavailable}
	for _, tc := range []struct {
		name                string
		before, given, want *automotivev1alpha1.BuildSeedStatus
	}{
		{name: "no seed mounted", before: &unusable, given: &unavailable, want: &unusable},
		{name: "cache turned off", before: &unusable, want: &unusable},
		{name: "another seed mounted", before: &unusable, given: &offered, want: &offered},
		{name: "first run without a seed", given: &unavailable, want: &unavailable},
		{name: "first run without the cache"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := seedTestBuild()
			build.Status.Seed = tc.before.DeepCopy()
			params, err := seedParams(build.Namespace, tc.given, nil)
			if err != nil {
				t.Fatal(err)
			}
			recordPipelineRun(build, &tektonv1.PipelineRun{Spec: tektonv1.PipelineRunSpec{Params: params}})
			if !reflect.DeepEqual(build.Status.Seed, tc.want) {
				t.Fatalf("seed = %+v, want %+v", build.Status.Seed, tc.want)
			}
		})
	}
}
