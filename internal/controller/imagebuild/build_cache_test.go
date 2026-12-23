package imagebuild

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// Only the build task mounts the cache. Push tasks hold registry and S3
// credentials, and a pod with an fsGroup, such as the upload pod, rewrites the
// group and modes of every file on a volume it mounts, cached trees included.
func TestPipelineRunGivesTheCacheToTheBuildTaskOnly(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cache      string
		persistent string
		volume     corev1.VolumeSource
	}{
		{name: "no cache", persistent: "false", volume: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		{name: "workspace cache", cache: "ws-cache", persistent: "true", volume: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "ws-cache"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := planTestBuild()
			build.Spec.BuildCachePVC = tc.cache
			config := &automotivev1alpha1.OperatorConfig{}
			run, err := newPipelineRun(pipelineRunInputs{
				build: build, operatorConfig: config, buildConfig: buildConfigFromOperatorConfig(config), exportFormat: "qcow2",
			})
			if err != nil {
				t.Fatal(err)
			}
			specs := run.Spec.TaskRunSpecs
			if len(specs) != 1 || specs[0].PipelineTaskName != tasks.PipelineTaskBuildImage || specs[0].PodTemplate == nil {
				t.Fatalf("taskRunSpecs = %+v, want one for %s", specs, tasks.PipelineTaskBuildImage)
			}
			volumes := specs[0].PodTemplate.Volumes
			cache := slices.IndexFunc(volumes, func(v corev1.Volume) bool { return v.Name == tasks.VolumeNameBuildCache })
			if cache < 0 || volumes[cache].VolumeSource.String() != tc.volume.String() {
				t.Fatalf("build task volumes = %+v, want %s backed by %s", volumes, tasks.VolumeNameBuildCache, tc.volume.String())
			}
			if template := run.Spec.TaskRunTemplate.PodTemplate; template != nil {
				for _, volume := range template.Volumes {
					if volume.Name == tasks.VolumeNameBuildCache {
						t.Fatalf("every task gets the cache volume: %+v", volume)
					}
				}
			}
			if got := planParamValues(run)["use-persistent-cache"]; got != tc.persistent {
				t.Errorf("use-persistent-cache = %q, want %q", got, tc.persistent)
			}
			for _, workspace := range run.Spec.Workspaces {
				if claim := workspace.PersistentVolumeClaim; claim != nil && tc.cache != "" && claim.ClaimName == tc.cache {
					t.Fatalf("the cache PVC is bound as workspace %q, so other tasks mount it", workspace.Name)
				}
			}
		})
	}
}

const zone = corev1.LabelTopologyZone

func boundVolume(name string, affinity *corev1.VolumeNodeAffinity) *corev1.PersistentVolume {
	return &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: corev1.PersistentVolumeSpec{NodeAffinity: affinity}}
}

func labelIn(key string, values ...string) corev1.NodeSelectorRequirement {
	return corev1.NodeSelectorRequirement{Key: key, Operator: corev1.NodeSelectorOpIn, Values: values}
}

func term(requirements ...corev1.NodeSelectorRequirement) corev1.NodeSelectorTerm {
	return corev1.NodeSelectorTerm{MatchExpressions: requirements}
}

func selector(terms ...corev1.NodeSelectorTerm) *corev1.NodeSelector {
	return &corev1.NodeSelector{NodeSelectorTerms: terms}
}

func requiredAffinity(terms ...corev1.NodeSelectorTerm) *corev1.Affinity {
	return &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{RequiredDuringSchedulingIgnoredDuringExecution: selector(terms...)}}
}

// zonedVolume is a volume any of zones can mount, written as one term.
func zonedVolume(name string, zones ...string) *corev1.PersistentVolume {
	return boundVolume(name, &corev1.VolumeNodeAffinity{Required: selector(term(labelIn(zone, zones...)))})
}

// regionalVolume is a volume any of zones can mount, written as CSI
// provisioners write a regional disk's affinity: one term per zone.
func regionalVolume(name string, zones ...string) *corev1.PersistentVolume {
	terms := make([]corev1.NodeSelectorTerm, 0, len(zones))
	for _, z := range zones {
		terms = append(terms, term(labelIn(zone, z)))
	}
	return boundVolume(name, &corev1.VolumeNodeAffinity{Required: selector(terms...)})
}

// awayFromA is affinity no node selector can express: an operator other than
// In, and a node field.
func awayFromA() corev1.NodeSelectorTerm {
	return corev1.NodeSelectorTerm{
		MatchExpressions: []corev1.NodeSelectorRequirement{
			{Key: zone, Operator: corev1.NodeSelectorOpNotIn, Values: []string{"a"}},
			{Key: "disk", Operator: corev1.NodeSelectorOpExists},
		},
		MatchFields: []corev1.NodeSelectorRequirement{{Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{"node-1"}}},
	}
}

func testClaim(namespace, name, volumeName string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: volumeName},
	}
}

// unboundClaim is the workspace cache's PVC before it binds, asking for class,
// or for none when class is "".
func unboundClaim(class string) *corev1.PersistentVolumeClaim {
	claim := testClaim("test-ns", "ws-cache", "")
	if class != "" {
		claim.Spec.StorageClassName = &class
	}
	return claim
}

func storageClass(name string, mode storagev1.VolumeBindingMode, topologies ...corev1.TopologySelectorTerm) *storagev1.StorageClass {
	return &storagev1.StorageClass{
		ObjectMeta:        metav1.ObjectMeta{Name: name},
		Provisioner:       "disk.csi.example.com",
		VolumeBindingMode: &mode,
		AllowedTopologies: topologies,
	}
}

func zones(values ...string) corev1.TopologySelectorTerm {
	return corev1.TopologySelectorTerm{MatchLabelExpressions: []corev1.TopologySelectorLabelRequirement{{Key: zone, Values: values}}}
}

func nodeSelectorConfig(selector map[string]string) *automotivev1alpha1.OperatorConfig {
	return &automotivev1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: controllerutils.OperatorNamespace()},
		Spec:       automotivev1alpha1.OperatorConfigSpec{OSBuilds: &automotivev1alpha1.OSBuildsConfig{NodeSelector: selector}},
	}
}

// A selector allows a node that any one of its terms allows, so the nodes two
// selectors both allow are those of every pairing of their terms. Every
// requirement is kept as written, whatever its operator.
func TestAndNodeSelectors(t *testing.T) {
	arch := labelIn(corev1.LabelArchStable, "amd64")
	for _, tc := range []struct {
		name       string
		a, b, want *corev1.NodeSelector
	}{
		{name: "neither restricts"},
		{name: "only the first restricts", a: selector(term(arch)), want: selector(term(arch))},
		{name: "only the second restricts", b: selector(term(arch)), want: selector(term(arch))},
		{name: "one term each", a: selector(term(arch)), b: selector(term(labelIn(zone, "a", "b"))),
			want: selector(term(arch, labelIn(zone, "a", "b")))},
		{name: "a regional disk keeps both zones", a: selector(term(arch)), b: selector(term(labelIn(zone, "a")), term(labelIn(zone, "b"))),
			want: selector(term(arch, labelIn(zone, "a")), term(arch, labelIn(zone, "b")))},
		{name: "two choices each",
			a: selector(term(labelIn(zone, "a")), term(labelIn(zone, "b"))),
			b: selector(term(labelIn("disk", "ssd")), term(labelIn("disk", "nvme"))),
			want: selector(
				term(labelIn(zone, "a"), labelIn("disk", "ssd")), term(labelIn(zone, "a"), labelIn("disk", "nvme")),
				term(labelIn(zone, "b"), labelIn("disk", "ssd")), term(labelIn(zone, "b"), labelIn("disk", "nvme")),
			)},
		{name: "other operators and node fields", a: selector(term(arch)), b: selector(awayFromA()),
			want: selector(corev1.NodeSelectorTerm{
				MatchExpressions: append([]corev1.NodeSelectorRequirement{arch}, awayFromA().MatchExpressions...),
				MatchFields:      awayFromA().MatchFields,
			})},
		{name: "node fields of both", a: selector(awayFromA()), b: selector(awayFromA()),
			want: selector(corev1.NodeSelectorTerm{
				MatchExpressions: append(awayFromA().MatchExpressions, awayFromA().MatchExpressions...),
				MatchFields:      append(awayFromA().MatchFields, awayFromA().MatchFields...),
			})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := tc.a.DeepCopy(), tc.b.DeepCopy()
			if got := andNodeSelectors(tc.a, tc.b); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("selector = %+v, want %+v", got, tc.want)
			}
			if !reflect.DeepEqual(tc.a, a) || !reflect.DeepEqual(tc.b, b) {
				t.Errorf("a selector was modified: %+v, %+v", tc.a, tc.b)
			}
		})
	}
}

// A build's pods follow the cache volume the API server reports: the build API
// creates a workspace's cache PVC just before the build, so the manager's cache
// may not hold it yet. A cache that has not bound follows its class: one that
// waits for the first consumer binds where the build runs, within the class's
// topology, and any other binds on its own, so the build waits for it. A
// volume or class that is gone fails the build, since no retry brings it back.
func TestBuildCacheNodeAffinity(t *testing.T) {
	withCache := uploadTestBuild()
	withCache.Spec.BuildCachePVC = "ws-cache"
	deleting := testClaim("test-ns", "ws-cache", "pv-cache")
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	deleting.Finalizers = []string{"kubernetes.io/pvc-protection"}
	bound := testClaim("test-ns", "ws-cache", "pv-cache")
	for _, tc := range []struct {
		name    string
		build   *automotivev1alpha1.ImageBuild
		objects []client.Object
		want    *corev1.NodeSelector
		wantErr error
	}{
		{name: "no cache", build: uploadTestBuild()},
		{name: "unbound cache, class binds where the build runs",
			objects: []client.Object{unboundClaim("lazy"), storageClass("lazy", storagev1.VolumeBindingWaitForFirstConsumer)}},
		{name: "unbound cache, class binds where the build runs within some zones",
			objects: []client.Object{unboundClaim("lazy"), storageClass("lazy", storagev1.VolumeBindingWaitForFirstConsumer, zones("a", "b"), zones("c"))},
			want:    selector(term(labelIn(zone, "a", "b")), term(labelIn(zone, "c")))},
		{name: "unbound cache, class binds at once",
			objects: []client.Object{unboundClaim("eager"), storageClass("eager", storagev1.VolumeBindingImmediate)},
			wantErr: errBuildCacheUnbound},
		{name: "unbound cache without a class", objects: []client.Object{unboundClaim("")}, wantErr: errBuildCacheUnbound},
		{name: "unbound cache, class deleted", objects: []client.Object{unboundClaim("gone")}, wantErr: errTerminalConfig},
		{name: "cache reachable from every node", objects: []client.Object{bound, boundVolume("pv-cache", nil)}},
		{name: "cache in one zone", objects: []client.Object{bound, zonedVolume("pv-cache", "b")}, want: selector(term(labelIn(zone, "b")))},
		{name: "regional cache", objects: []client.Object{bound, regionalVolume("pv-cache", "a", "b")},
			want: selector(term(labelIn(zone, "a")), term(labelIn(zone, "b")))},
		{name: "other operators and node fields",
			objects: []client.Object{bound, boundVolume("pv-cache", &corev1.VolumeNodeAffinity{Required: selector(awayFromA())})},
			want:    selector(awayFromA())},
		{name: "cache PVC deleted", wantErr: errTerminalConfig},
		{name: "cache PVC being deleted", objects: []client.Object{deleting}, wantErr: errTerminalConfig},
		{name: "cache volume deleted", objects: []client.Object{bound}, wantErr: errTerminalConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := tc.build
			if build == nil {
				build = withCache
			}
			// The manager's cached client holds none of the volumes.
			r := newTestReconciler(build)
			r.APIReader = fake.NewClientBuilder().WithScheme(r.Scheme).WithObjects(tc.objects...).Build()
			got, err := r.buildCacheNodeAffinity(context.Background(), build)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("affinity = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Tekton's affinity assistant, which every task pod follows, copies the
// affinity of the run's pod template alone, so that is where the cache's goes,
// next to the architecture's. A task's own template would replace it. The
// configured node selector is passed on as it is.
func TestPipelineRunCarriesTheCacheAffinity(t *testing.T) {
	builder := map[string]string{"node-role.kubernetes.io/builder": ""}
	arch := labelIn(corev1.LabelArchStable, "amd64")
	for _, tc := range []struct {
		name  string
		cache *corev1.NodeSelector
		want  *corev1.Affinity
	}{
		{name: "no cache", want: requiredAffinity(term(arch))},
		{name: "regional cache", cache: selector(term(labelIn(zone, "a")), term(labelIn(zone, "b"))),
			want: requiredAffinity(term(arch, labelIn(zone, "a")), term(arch, labelIn(zone, "b")))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := nodeSelectorConfig(builder)
			run, err := newPipelineRun(pipelineRunInputs{
				build: planTestBuild(), operatorConfig: config, buildConfig: buildConfigFromOperatorConfig(config),
				exportFormat: "qcow2", cacheAffinity: tc.cache,
			})
			if err != nil {
				t.Fatal(err)
			}
			template := run.Spec.TaskRunTemplate.PodTemplate
			if !reflect.DeepEqual(template.Affinity, tc.want) {
				t.Errorf("affinity = %+v, want %+v", template.Affinity, tc.want)
			}
			if !maps.Equal(template.NodeSelector, builder) {
				t.Errorf("node selector = %v, want %v", template.NodeSelector, builder)
			}
			for _, spec := range run.Spec.TaskRunSpecs {
				if spec.PodTemplate.Affinity != nil {
					t.Errorf("task %s replaces the run's affinity: %+v", spec.PipelineTaskName, spec.PodTemplate.Affinity)
				}
			}
		})
	}
}

// A build with a cache runs, with its whole PipelineRun, where it can mount the
// cache. Its uploads' volume adds nothing: the affinity assistant mounts that
// PVC, so the scheduler already places the run by it.
func TestCreateBuildPipelineRunRunsNextToTheCache(t *testing.T) {
	build := flashPipelineTestBuild()
	build.Spec.BuildCachePVC = "ws-cache"
	build.Spec.AIB.InputFilesServer = true
	build.Status.PVCName = "uploads"
	r := flashPipelineTestReconciler(t, build, nil)
	for _, obj := range []client.Object{
		testClaim(build.Namespace, "ws-cache", "pv-cache"), regionalVolume("pv-cache", "a", "b"),
		testClaim(build.Namespace, "uploads", "pv-uploads"), zonedVolume("pv-uploads", "b"),
	} {
		if err := r.Create(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.createBuildPipelineRun(t.Context(), build); err != nil {
		t.Fatal(err)
	}
	runs := &tektonv1.PipelineRunList{}
	if err := r.List(t.Context(), runs); err != nil || len(runs.Items) != 1 {
		t.Fatalf("PipelineRuns = %d, %v", len(runs.Items), err)
	}
	arch := labelIn(corev1.LabelArchStable, "amd64")
	want := requiredAffinity(term(arch, labelIn(zone, "a")), term(arch, labelIn(zone, "b")))
	if template := runs.Items[0].Spec.TaskRunTemplate.PodTemplate; template == nil || !reflect.DeepEqual(template.Affinity, want) {
		t.Fatalf("pod template = %+v, want affinity %+v", template, want)
	}
}

// A build whose cache is gone fails instead of retrying forever, before it
// creates a PipelineRun.
func TestStartNewBuildFailsWhenTheCacheIsGone(t *testing.T) {
	build := flashPipelineTestBuild()
	build.Spec.BuildCachePVC = "ws-cache"
	r := flashPipelineTestReconciler(t, build, nil)
	if _, err := r.startNewBuild(t.Context(), build); err != nil {
		t.Fatalf("a terminal config error was retried: %v", err)
	}
	stored := &automotivev1alpha1.ImageBuild{}
	if err := r.Get(t.Context(), client.ObjectKeyFromObject(build), stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status.Phase != automotivev1alpha1.ImageBuildPhaseFailed {
		t.Fatalf("phase = %q, want Failed", stored.Status.Phase)
	}
	runs := &tektonv1.PipelineRunList{}
	if err := r.List(t.Context(), runs); err != nil || len(runs.Items) != 0 {
		t.Fatalf("PipelineRuns = %d, %v; want none", len(runs.Items), err)
	}
}

// Uploads go to a per-build PVC, not the workspace's cache, and the upload pod
// runs where the cache's volume is, so the build pod can mount both. The
// scheduler weighs the configured node selector against the cache's affinity,
// which the pod carries whole.
func TestCreateUploadPodKeepsUploadsOffTheCache(t *testing.T) {
	builder := map[string]string{"node-role.kubernetes.io/builder": "", zone: "b"}
	for _, tc := range []struct {
		name string
		arch string
		want *corev1.Affinity
	}{
		{name: "any architecture", want: requiredAffinity(term(labelIn(zone, "a")), awayFromA())},
		{name: "one architecture", arch: "aarch64", want: requiredAffinity(
			term(labelIn(corev1.LabelArchStable, "arm64"), labelIn(zone, "a")),
			corev1.NodeSelectorTerm{
				MatchExpressions: append([]corev1.NodeSelectorRequirement{labelIn(corev1.LabelArchStable, "arm64")}, awayFromA().MatchExpressions...),
				MatchFields:      awayFromA().MatchFields,
			},
		)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := uploadTestBuild()
			build.Spec.BuildCachePVC = "ws-cache"
			build.Spec.Architecture = tc.arch
			cache := boundVolume("pv-cache", &corev1.VolumeNodeAffinity{Required: selector(term(labelIn(zone, "a")), awayFromA())})
			r := newTestReconciler(build, nodeSelectorConfig(builder), testClaim("test-ns", "ws-cache", "pv-cache"), cache)
			if err := r.createUploadPod(context.Background(), build); err != nil {
				t.Fatal(err)
			}
			if build.Status.PVCName == "" || build.Status.PVCName == "ws-cache" {
				t.Fatalf("uploads go to PVC %q, want a per-build PVC", build.Status.PVCName)
			}
			pod := &corev1.Pod{}
			getObject(t, r, safeDerivedName("b", "-upload-pod"), pod)
			for _, volume := range pod.Spec.Volumes {
				if claim := volume.PersistentVolumeClaim; claim != nil && claim.ClaimName == "ws-cache" {
					t.Fatalf("the upload pod mounts the workspace cache: %+v", volume)
				}
			}
			if !maps.Equal(pod.Spec.NodeSelector, builder) {
				t.Errorf("node selector = %v, want %v", pod.Spec.NodeSelector, builder)
			}
			if !reflect.DeepEqual(pod.Spec.Affinity, tc.want) {
				t.Errorf("affinity = %+v, want %+v", pod.Spec.Affinity, tc.want)
			}
		})
	}
}

// A build whose cache is gone fails instead of retrying forever, and before it
// creates the upload PVC, Secret or Service.
func TestHandleInitialStateFailsWhenTheCacheIsGone(t *testing.T) {
	build := uploadTestBuild()
	build.Spec.AIB = &automotivev1alpha1.AIBSpec{InputFilesServer: true}
	build.Spec.BuildCachePVC = "ws-cache"
	r := newTestReconciler(build)
	if _, err := r.handleInitialState(context.Background(), build); err != nil {
		t.Fatalf("a terminal config error was retried: %v", err)
	}
	stored := &automotivev1alpha1.ImageBuild{}
	getObject(t, r, "b", stored)
	if stored.Status.Phase != automotivev1alpha1.ImageBuildPhaseFailed {
		t.Fatalf("phase = %q, want Failed", stored.Status.Phase)
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := r.List(context.Background(), claims); err != nil || len(claims.Items) > 0 {
		t.Errorf("PVCs = %d, %v; want none", len(claims.Items), err)
	}
	services := &corev1.ServiceList{}
	if err := r.List(context.Background(), services); err != nil || len(services.Items) > 0 {
		t.Errorf("Services = %d, %v; want none", len(services.Items), err)
	}
}

// A build whose cache has not bound, and binds wherever its provisioner puts
// it, waits for it before placing anything, since its pods could otherwise run
// where the cache can't be mounted. It neither fails nor creates anything.
func TestBuildWaitsForACacheThatBindsOnItsOwn(t *testing.T) {
	build := uploadTestBuild()
	build.Spec.AIB = &automotivev1alpha1.AIBSpec{InputFilesServer: true}
	build.Spec.BuildCachePVC = "ws-cache"
	build.CreationTimestamp = metav1.Now()
	r := newTestReconciler(build, unboundClaim("eager"), storageClass("eager", storagev1.VolumeBindingImmediate))
	result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(build)})
	if err != nil || result.RequeueAfter == 0 {
		t.Fatalf("result = %+v, err = %v; want a requeue", result, err)
	}
	stored := &automotivev1alpha1.ImageBuild{}
	getObject(t, r, "b", stored)
	if stored.Status.Phase == automotivev1alpha1.ImageBuildPhaseFailed {
		t.Fatalf("the build failed: %s", stored.Status.Message)
	}
	claims := &corev1.PersistentVolumeClaimList{}
	if err := r.List(context.Background(), claims); err != nil || len(claims.Items) != 1 {
		t.Errorf("PVCs = %d, %v; want only the cache", len(claims.Items), err)
	}
	pods := &corev1.PodList{}
	if err := r.List(context.Background(), pods); err != nil || len(pods.Items) > 0 {
		t.Errorf("pods = %d, %v; want none", len(pods.Items), err)
	}
}

// Nothing times a build out before it has pods, so one whose cache has not
// bound within buildCacheBindTimeout fails, naming the cache.
func TestBuildFailsWhenItsCacheDoesNotBind(t *testing.T) {
	build := uploadTestBuild()
	build.Spec.AIB = &automotivev1alpha1.AIBSpec{InputFilesServer: true}
	build.Spec.BuildCachePVC = "ws-cache"
	build.CreationTimestamp = metav1.NewTime(time.Now().Add(-buildCacheBindTimeout - time.Second))
	r := newTestReconciler(build, unboundClaim("eager"), storageClass("eager", storagev1.VolumeBindingImmediate))
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(build)}); err != nil {
		t.Fatal(err)
	}
	stored := &automotivev1alpha1.ImageBuild{}
	getObject(t, r, "b", stored)
	if stored.Status.Phase != phaseFailed || !strings.Contains(stored.Status.Message, "ws-cache") {
		t.Fatalf("phase = %q, message = %q; want Failed, naming ws-cache", stored.Status.Phase, stored.Status.Message)
	}
}

// The PVC Tekton creates from the run's claim template carries the build's
// name, as its uploads' PVC does, so the build can find both.
func TestClaimTemplateCarriesTheBuildName(t *testing.T) {
	build := planTestBuild()
	config := &automotivev1alpha1.OperatorConfig{}
	run, err := newPipelineRun(pipelineRunInputs{
		build: build, operatorConfig: config, buildConfig: buildConfigFromOperatorConfig(config), exportFormat: "qcow2",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, workspace := range run.Spec.Workspaces {
		if workspace.Name != "shared-workspace" {
			continue
		}
		if template := workspace.VolumeClaimTemplate; template == nil || template.Labels[automotivev1alpha1.LabelImageBuildName] != build.Name {
			t.Fatalf("shared workspace = %+v, want a claim template labelled with the build's name", workspace)
		}
		return
	}
	t.Fatal("no shared workspace")
}

// Workspace builds never expire, so a finished one deletes what held its
// files: its PipelineRun, whose task pods keep the run's PVC in use, and the
// PVCs labelled with its name, its uploads' and its run's. It waits
// finishedRunGrace first, so a client following its logs can read the last
// tasks' output. The workspace's cache stays, and other builds keep theirs
// until they expire.
func TestFinishedWorkspaceBuildDeletesItsRunAndPVCs(t *testing.T) {
	buildClaim := func(name, build string) *corev1.PersistentVolumeClaim {
		claim := testClaim("test-ns", name, "")
		claim.Labels = map[string]string{automotivev1alpha1.LabelImageBuildName: build}
		return claim
	}
	everything := []string{"other", "pvc-run", "uploads", "ws-cache"}
	for _, phase := range []string{phaseCompleted, phaseFailed, phaseCancelled} {
		for _, tc := range []struct {
			name        string
			workspace   string
			finishedAgo time.Duration
			wantRuns    []string
			wantClaims  []string
			wantWait    bool
		}{
			{name: "build", finishedAgo: finishedRunGrace + time.Second, wantRuns: []string{"run"}, wantClaims: everything},
			{name: "workspace build", workspace: "ws", finishedAgo: finishedRunGrace + time.Second, wantClaims: []string{"other", "ws-cache"}},
			{name: "workspace build that just finished", workspace: "ws", finishedAgo: time.Second,
				wantRuns: []string{"run"}, wantClaims: everything, wantWait: true},
		} {
			t.Run(phase+" "+tc.name, func(t *testing.T) {
				build := uploadTestBuild()
				build.Spec.Workspace = tc.workspace
				if tc.workspace != "" {
					build.Spec.BuildCachePVC = "ws-cache"
				}
				build.Status.Phase = phase
				build.Status.PipelineRunName = "run"
				build.Status.CompletionTime = new(metav1.NewTime(time.Now().Add(-tc.finishedAgo)))
				run := &tektonv1.PipelineRun{ObjectMeta: metav1.ObjectMeta{Name: "run", Namespace: "test-ns"}}
				r := newTestReconciler(build, run, testClaim("test-ns", "ws-cache", ""),
					buildClaim("uploads", "b"), buildClaim("pvc-run", "b"), buildClaim("other", "other-build"))
				result, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(build)})
				if err != nil {
					t.Fatal(err)
				}
				if tc.wantWait && (result.RequeueAfter <= 0 || result.RequeueAfter > finishedRunGrace) {
					t.Errorf("requeue after %v, want a requeue within %v", result.RequeueAfter, finishedRunGrace)
				}
				runs := &tektonv1.PipelineRunList{}
				claims := &corev1.PersistentVolumeClaimList{}
				if err := r.List(context.Background(), runs); err != nil {
					t.Fatal(err)
				}
				if err := r.List(context.Background(), claims); err != nil {
					t.Fatal(err)
				}
				var gotRuns, gotClaims []string
				for _, run := range runs.Items {
					gotRuns = append(gotRuns, run.Name)
				}
				for _, claim := range claims.Items {
					gotClaims = append(gotClaims, claim.Name)
				}
				if !reflect.DeepEqual(gotRuns, tc.wantRuns) {
					t.Errorf("PipelineRuns = %v, want %v", gotRuns, tc.wantRuns)
				}
				if !reflect.DeepEqual(gotClaims, tc.wantClaims) {
					t.Errorf("PVCs = %v, want %v", gotClaims, tc.wantClaims)
				}
			})
		}
	}
}
