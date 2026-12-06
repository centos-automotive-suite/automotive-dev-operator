package imagebuild

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/tasks"
	controllerutils "github.com/centos-automotive-suite/automotive-dev-operator/internal/controller/controllerutils"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
			if len(volumes) != 1 || volumes[0].Name != tasks.VolumeNameBuildCache || volumes[0].VolumeSource.String() != tc.volume.String() {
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

func requiredTerms(terms ...corev1.NodeSelectorTerm) *corev1.VolumeNodeAffinity {
	return &corev1.VolumeNodeAffinity{Required: &corev1.NodeSelector{NodeSelectorTerms: terms}}
}

func labelIn(key string, values ...string) corev1.NodeSelectorRequirement {
	return corev1.NodeSelectorRequirement{Key: key, Operator: corev1.NodeSelectorOpIn, Values: values}
}

// zonedVolume is a volume any of zones can mount, written as one term.
func zonedVolume(name string, zones ...string) *corev1.PersistentVolume {
	return boundVolume(name, requiredTerms(corev1.NodeSelectorTerm{
		MatchExpressions: []corev1.NodeSelectorRequirement{labelIn(zone, zones...)},
	}))
}

// regionalVolume is a volume any of zones can mount, written as CSI
// provisioners write a regional disk's affinity: one term per zone.
func regionalVolume(name string, zones ...string) *corev1.PersistentVolume {
	terms := make([]corev1.NodeSelectorTerm, 0, len(zones))
	for _, z := range zones {
		terms = append(terms, corev1.NodeSelectorTerm{MatchExpressions: []corev1.NodeSelectorRequirement{labelIn(zone, z)}})
	}
	return boundVolume(name, requiredTerms(terms...))
}

func testClaim(namespace, name, volumeName string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: volumeName},
	}
}

func volumes(vs ...*corev1.PersistentVolume) []*corev1.PersistentVolume { return vs }

func withZone(selector map[string]string, value string) map[string]string {
	out := maps.Clone(selector)
	if out == nil {
		out = map[string]string{}
	}
	out[zone] = value
	return out
}

func nodeSelectorConfig(selector map[string]string) *automotivev1alpha1.OperatorConfig {
	return &automotivev1alpha1.OperatorConfig{
		ObjectMeta: metav1.ObjectMeta{Name: "config", Namespace: controllerutils.OperatorNamespace()},
		Spec:       automotivev1alpha1.OperatorConfigSpec{OSBuilds: &automotivev1alpha1.OSBuildsConfig{NodeSelector: selector}},
	}
}

// Tekton's affinity assistant passes on only the node selector, so a build's
// pods reach nodes that can mount its volumes through labels alone. Where a
// volume allows a choice, such as either zone of a regional disk, the selector
// takes one that the configured selector and the build's other volumes allow.
func TestNodeSelectorFor(t *testing.T) {
	builder := map[string]string{"node-role.kubernetes.io/builder": ""}
	for _, tc := range []struct {
		name       string
		configured map[string]string
		volumes    []*corev1.PersistentVolume
		want       map[string]string
		wantErr    bool
	}{
		{name: "no volumes", configured: builder, want: builder},
		{name: "reachable from every node", configured: builder, volumes: volumes(boundVolume("pv", nil)), want: builder},
		{name: "one zone", configured: builder, volumes: volumes(zonedVolume("pv", "a")), want: withZone(builder, "a")},
		{name: "one node", volumes: volumes(boundVolume("pv", requiredTerms(corev1.NodeSelectorTerm{
			MatchExpressions: []corev1.NodeSelectorRequirement{labelIn(corev1.LabelHostname, "node-1"), labelIn(zone, "a")},
		}))), want: map[string]string{corev1.LabelHostname: "node-1", zone: "a"}},
		{name: "either of two zones", volumes: volumes(zonedVolume("pv", "a", "b")), want: withZone(nil, "a")},
		{name: "a regional disk", volumes: volumes(regionalVolume("pv", "a", "b")), want: withZone(nil, "a")},
		{name: "the configured zone of a regional disk", configured: withZone(nil, "b"),
			volumes: volumes(regionalVolume("pv", "a", "b")), want: withZone(nil, "b")},
		{name: "the zone of the uploads in a regional cache",
			volumes: volumes(regionalVolume("cache", "a", "b"), zonedVolume("uploads", "b")), want: withZone(nil, "b")},
		{name: "uploads in another zone than the cache",
			volumes: volumes(zonedVolume("cache", "a"), zonedVolume("uploads", "b")), wantErr: true},
		{name: "configured zone excludes the volume", configured: withZone(builder, "b"),
			volumes: volumes(zonedVolume("pv", "a")), wantErr: true},
		{name: "not in a zone", volumes: volumes(boundVolume("pv", requiredTerms(corev1.NodeSelectorTerm{
			MatchExpressions: []corev1.NodeSelectorRequirement{{Key: zone, Operator: corev1.NodeSelectorOpNotIn, Values: []string{"a"}}},
		}))), wantErr: true},
		{name: "node field", volumes: volumes(boundVolume("pv", requiredTerms(corev1.NodeSelectorTerm{
			MatchFields: []corev1.NodeSelectorRequirement{{Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{"node-1"}}},
		}))), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configured := maps.Clone(tc.configured)
			got, err := nodeSelectorFor(tc.configured, tc.volumes)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %t", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, errTerminalConfig) {
				t.Errorf("err = %v, want a terminal error", err)
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("selector = %v, want %v", got, tc.want)
			}
			if !maps.Equal(tc.configured, configured) {
				t.Errorf("the configured selector was modified: %v", tc.configured)
			}
		})
	}
}

// A build's node selector follows the volumes the API server reports: the
// build API creates a workspace's cache PVC just before the build, so the
// manager's cache may not hold it yet. A volume that is gone fails the build,
// since no retry brings it back.
func TestBuildNodeSelector(t *testing.T) {
	configured := map[string]string{"node-role.kubernetes.io/builder": ""}
	withCache := uploadTestBuild()
	withCache.Spec.BuildCachePVC = "ws-cache"
	deleting := testClaim("test-ns", "ws-cache", "pv-cache")
	deleting.DeletionTimestamp = &metav1.Time{Time: time.Now()}
	deleting.Finalizers = []string{"kubernetes.io/pvc-protection"}
	cache := []client.Object{testClaim("test-ns", "ws-cache", "pv-cache"), regionalVolume("pv-cache", "a", "b")}
	for _, tc := range []struct {
		name    string
		build   *automotivev1alpha1.ImageBuild
		shared  string
		objects []client.Object
		want    map[string]string
		wantErr bool
	}{
		{name: "no cache", build: uploadTestBuild(), shared: "uploads", want: configured},
		{name: "unbound cache", objects: []client.Object{testClaim("test-ns", "ws-cache", "")}, want: configured},
		{name: "cache in one zone", objects: []client.Object{testClaim("test-ns", "ws-cache", "pv-cache"), zonedVolume("pv-cache", "b")},
			want: withZone(configured, "b")},
		{name: "uploads in a zone of a regional cache", shared: "uploads",
			objects: append([]client.Object{testClaim("test-ns", "uploads", "pv-uploads"), zonedVolume("pv-uploads", "b")}, cache...),
			want:    withZone(configured, "b")},
		{name: "cache PVC deleted", wantErr: true},
		{name: "cache PVC being deleted", objects: []client.Object{deleting}, wantErr: true},
		{name: "cache volume deleted", objects: []client.Object{testClaim("test-ns", "ws-cache", "pv-cache")}, wantErr: true},
		{name: "uploads PVC deleted", shared: "uploads", objects: cache, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := tc.build
			if build == nil {
				build = withCache
			}
			// The manager's cached client holds none of the volumes.
			r := newTestReconciler(build)
			r.APIReader = fake.NewClientBuilder().WithScheme(r.Scheme).WithObjects(tc.objects...).Build()
			got, err := r.buildNodeSelector(context.Background(), build, nodeSelectorConfig(configured), tc.shared)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %t", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, errTerminalConfig) {
				t.Errorf("err = %v, want a terminal error", err)
			}
			if !maps.Equal(got, tc.want) {
				t.Errorf("selector = %v, want %v", got, tc.want)
			}
		})
	}
}

// A build with a cache runs, with its whole PipelineRun, where it can mount
// both the cache and the PVC its uploads are on.
func TestCreateBuildPipelineRunRunsNextToTheCache(t *testing.T) {
	for _, tc := range []struct {
		name     string
		uploads  bool
		objects  func(namespace string) []client.Object
		wantZone string
	}{
		{name: "cache in one zone", wantZone: "a", objects: func(ns string) []client.Object {
			return []client.Object{testClaim(ns, "ws-cache", "pv-cache"), zonedVolume("pv-cache", "a")}
		}},
		{name: "uploads in a zone of a regional cache", uploads: true, wantZone: "b", objects: func(ns string) []client.Object {
			return []client.Object{
				testClaim(ns, "ws-cache", "pv-cache"), regionalVolume("pv-cache", "a", "b"),
				testClaim(ns, "uploads", "pv-uploads"), zonedVolume("pv-uploads", "b"),
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := flashPipelineTestBuild()
			build.Spec.BuildCachePVC = "ws-cache"
			if tc.uploads {
				build.Spec.AIB.InputFilesServer = true
				build.Status.PVCName = "uploads"
			}
			r := flashPipelineTestReconciler(t, build, nil)
			for _, obj := range tc.objects(build.Namespace) {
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
			template := runs.Items[0].Spec.TaskRunTemplate.PodTemplate
			if template == nil || template.NodeSelector[zone] != tc.wantZone {
				t.Fatalf("pod template = %+v, want zone %s in its node selector", template, tc.wantZone)
			}
		})
	}
}

// A build whose cache it can't run next to fails instead of retrying forever,
// before it creates a PipelineRun.
func TestStartNewBuildFailsWhenTheCacheCannotBePlaced(t *testing.T) {
	for _, tc := range []struct {
		name    string
		objects func(namespace string) []client.Object
	}{
		{name: "cache PVC deleted", objects: func(string) []client.Object { return nil }},
		{name: "uploads in another zone than the cache", objects: func(ns string) []client.Object {
			return []client.Object{
				testClaim(ns, "ws-cache", "pv-cache"), zonedVolume("pv-cache", "a"),
				testClaim(ns, "uploads", "pv-uploads"), zonedVolume("pv-uploads", "b"),
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := flashPipelineTestBuild()
			build.Spec.BuildCachePVC = "ws-cache"
			build.Spec.AIB.InputFilesServer = true
			build.Status.PVCName = "uploads"
			r := flashPipelineTestReconciler(t, build, nil)
			for _, obj := range tc.objects(build.Namespace) {
				if err := r.Create(t.Context(), obj); err != nil {
					t.Fatal(err)
				}
			}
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
		})
	}
}

// Uploads go to a per-build PVC, not the workspace's cache, and the upload pod
// runs where the cache's volume is, so the build pod can mount both.
func TestCreateUploadPodKeepsUploadsOffTheCache(t *testing.T) {
	build := uploadTestBuild()
	build.Spec.BuildCachePVC = "ws-cache"
	builder := map[string]string{"node-role.kubernetes.io/builder": ""}
	r := newTestReconciler(build, nodeSelectorConfig(builder), testClaim("test-ns", "ws-cache", "pv-cache"), zonedVolume("pv-cache", "a"))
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
	if want := withZone(builder, "a"); !maps.Equal(pod.Spec.NodeSelector, want) {
		t.Fatalf("node selector = %v, want %v", pod.Spec.NodeSelector, want)
	}
}

// A build whose cache the upload pod can't run next to fails instead of
// retrying forever, and before it creates the upload PVC, Secret or Service.
func TestHandleInitialStateFailsWhenTheCacheCannotBePlaced(t *testing.T) {
	notInA := boundVolume("pv-cache", requiredTerms(corev1.NodeSelectorTerm{
		MatchExpressions: []corev1.NodeSelectorRequirement{{Key: zone, Operator: corev1.NodeSelectorOpNotIn, Values: []string{"a"}}},
	}))
	for _, tc := range []struct {
		name    string
		objects []client.Object
	}{
		{name: "cache PVC deleted"},
		{name: "affinity a node selector cannot express", objects: []client.Object{testClaim("test-ns", "ws-cache", "pv-cache"), notInA}},
		{name: "configured zone excludes the cache", objects: []client.Object{
			nodeSelectorConfig(withZone(nil, "b")), testClaim("test-ns", "ws-cache", "pv-cache"), zonedVolume("pv-cache", "a"),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := uploadTestBuild()
			build.Spec.AIB = &automotivev1alpha1.AIBSpec{InputFilesServer: true}
			build.Spec.BuildCachePVC = "ws-cache"
			r := newTestReconciler(append([]client.Object{build}, tc.objects...)...)
			if _, err := r.handleInitialState(context.Background(), build); err != nil {
				t.Fatalf("a terminal config error was retried: %v", err)
			}
			stored := &automotivev1alpha1.ImageBuild{}
			getObject(t, r, "b", stored)
			if stored.Status.Phase != automotivev1alpha1.ImageBuildPhaseFailed {
				t.Fatalf("phase = %q, want Failed", stored.Status.Phase)
			}
			claims := &corev1.PersistentVolumeClaimList{}
			if err := r.List(context.Background(), claims); err != nil {
				t.Fatal(err)
			}
			for _, claim := range claims.Items {
				if claim.Name != "ws-cache" {
					t.Errorf("created PVC %s for a build that failed", claim.Name)
				}
			}
			services := &corev1.ServiceList{}
			if err := r.List(context.Background(), services); err != nil || len(services.Items) > 0 {
				t.Errorf("Services = %d, %v; want none", len(services.Items), err)
			}
		})
	}
}

// The Git checkout is the first pod to mount the build's PVC, which binds
// where that pod runs, so it runs next to the cache.
func TestGitSourceCheckoutRunsNextToTheCache(t *testing.T) {
	gitBuild := func() *automotivev1alpha1.ImageBuild {
		return &automotivev1alpha1.ImageBuild{
			ObjectMeta: metav1.ObjectMeta{Name: "git-build", Namespace: "test-ns", UID: "build-uid"},
			Spec: automotivev1alpha1.ImageBuildSpec{
				BuildCachePVC: "ws-cache",
				AIB: &automotivev1alpha1.AIBSpec{GitSource: &automotivev1alpha1.GitSource{
					URL: "https://git.example.com/os.git", ManifestPath: "demo.aib.yml",
				}},
			},
			Status: automotivev1alpha1.ImageBuildStatus{Phase: automotivev1alpha1.ImageBuildPhasePending},
		}
	}
	t.Run("cache in one zone", func(t *testing.T) {
		build := gitBuild()
		r := newExpiryReconciler(*build)
		for _, obj := range []client.Object{testClaim("test-ns", "ws-cache", "pv-cache"), zonedVolume("pv-cache", "a")} {
			if err := r.Create(t.Context(), obj); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.startGitSource(t.Context(), build, "git-build-source", ""); err != nil {
			t.Fatal(err)
		}
		tr := &tektonv1.TaskRun{}
		if err := r.Get(t.Context(), client.ObjectKey{Namespace: "test-ns", Name: "git-build-source"}, tr); err != nil {
			t.Fatal(err)
		}
		if tr.Spec.PodTemplate == nil || tr.Spec.PodTemplate.NodeSelector[zone] != "a" {
			t.Fatalf("pod template = %+v, want zone a in its node selector", tr.Spec.PodTemplate)
		}
	})
	t.Run("cache PVC deleted", func(t *testing.T) {
		build := gitBuild()
		r := newExpiryReconciler(*build)
		if _, err := r.startGitSource(t.Context(), build, "git-build-source", ""); err != nil {
			t.Fatalf("a terminal config error was retried: %v", err)
		}
		stored := &automotivev1alpha1.ImageBuild{}
		if err := r.Get(t.Context(), client.ObjectKeyFromObject(build), stored); err != nil {
			t.Fatal(err)
		}
		if stored.Status.Phase != automotivev1alpha1.ImageBuildPhaseFailed {
			t.Fatalf("phase = %q, want Failed", stored.Status.Phase)
		}
		claims := &corev1.PersistentVolumeClaimList{}
		if err := r.List(t.Context(), claims); err != nil || len(claims.Items) > 0 {
			t.Fatalf("PVCs = %d, %v; want none", len(claims.Items), err)
		}
	})
}
