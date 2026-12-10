package catalogimage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/s3meta"
)

const testS3Document = `{
  "schemaVersion": 1,
  "mediaType": "application/vnd.automotive.s3.metadata.v1+json",
  "artifactType": "application/vnd.automotive.disk.simg",
  "created": "2026-12-01T10:00:00Z",
  "annotations": {
    "automotive.sdv.cloud.redhat.com/distro": "autosd",
    "automotive.sdv.cloud.redhat.com/arch": "aarch64",
    "automotive.sdv.cloud.redhat.com/builder-image": "quay.io/b@sha256:` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `",
    "automotive.sdv.cloud.redhat.com/operator-version": "v0.4.0"
  },
  "artifacts": [
    {"key": "ws/b1/boot_a.simg.xz", "filename": "boot_a.simg.xz", "mediaType": "application/vnd.automotive.disk.simg+xz",
     "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111", "size": 4},
    {"key": "ws/b1/system_a.simg.xz", "filename": "system_a.simg.xz", "mediaType": "application/vnd.automotive.disk.simg+xz",
     "digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222", "size": 6}
  ],
  "storage": {"bucket": "builds"}
}`

func testS3Location() *automotivev1alpha1.CatalogS3Location {
	return &automotivev1alpha1.CatalogS3Location{Bucket: "builds", MetadataKey: "ws/b1/disk.simg.tar.xz.metadata.json"}
}

var testS3DocumentDigest = func() string {
	sum := sha256.Sum256([]byte(testS3Document))
	return "sha256:" + hex.EncodeToString(sum[:])
}()

// The metadata document maps onto the same status fields an OCI manifest fills.
func TestInspectDocument(t *testing.T) {
	inspection, _, err := inspectDocument(testS3Location(), []byte(testS3Document))
	if err != nil {
		t.Fatal(err)
	}
	if inspection.Digest != testS3DocumentDigest {
		t.Errorf("digest = %s", inspection.Digest)
	}
	m := inspection.Metadata
	if m.ResolvedDigest != inspection.Digest || m.MediaType != s3meta.MediaType || m.SizeBytes != 10 || m.LayerCount != 2 {
		t.Errorf("metadata = %+v", m)
	}
	if m.Platform == nil || m.Platform.Architecture != "arm64" || m.Platform.OS != "linux" {
		t.Errorf("platform = %+v", m.Platform)
	}
	if len(m.BuilderImages) != 1 || !strings.HasPrefix(m.BuilderImages[0], "quay.io/b@") || !m.BuilderImageResolved {
		t.Errorf("builder images = %v resolved=%v", m.BuilderImages, m.BuilderImageResolved)
	}
	if m.CreatedAt == nil || m.CreatedAt.UTC().Format("2006-01-02") != "2026-12-01" {
		t.Errorf("createdAt = %v", m.CreatedAt)
	}
	if m.Annotations["automotive.sdv.cloud.redhat.com/operator-version"] != "v0.4.0" {
		t.Errorf("annotations = %v", m.Annotations)
	}
	want := automotivev1alpha1.ArtifactReference{
		Type: "simg", URL: "s3://builds/ws/b1/boot_a.simg.xz", SizeBytes: 4,
		Digest: "sha256:" + strings.Repeat("1", 64), Format: "application/vnd.automotive.disk.simg+xz",
	}
	if len(inspection.Artifacts) != 2 || inspection.Artifacts[0] != want {
		t.Errorf("artifacts = %+v", inspection.Artifacts)
	}

	for name, doc := range map[string]string{
		"not JSON":       "{",
		"wrong type":     strings.Replace(testS3Document, s3meta.MediaType, "application/json", 1),
		"no artifacts":   `{"schemaVersion":1,"mediaType":"` + s3meta.MediaType + `","artifacts":[]}`,
		"newer schema":   strings.Replace(testS3Document, `"schemaVersion": 1`, `"schemaVersion": 2`, 1),
		"missing digest": strings.Replace(testS3Document, `"sha256:1111`, `"md5:1111`, 1),
	} {
		if _, _, err := inspectDocument(testS3Location(), []byte(doc)); !errors.Is(err, ErrS3InvalidMetadata) {
			t.Errorf("%s: err = %v, want ErrS3InvalidMetadata", name, err)
		}
	}
}

type fakeS3Client struct {
	err   error
	creds *S3Credentials
	calls int
}

func (f *fakeS3Client) Inspect(_ context.Context, loc *automotivev1alpha1.CatalogS3Location, creds *S3Credentials) (*S3Inspection, error) {
	f.calls++
	f.creds = creds
	if f.err != nil {
		return nil, f.err
	}
	inspection, _, err := inspectDocument(loc, []byte(testS3Document))
	return inspection, err
}

func reconcileS3(t *testing.T, s3 *fakeS3Client, spec automotivev1alpha1.CatalogImageSpec, objs ...client.Object) *automotivev1alpha1.CatalogImage {
	t.Helper()
	ci := &automotivev1alpha1.CatalogImage{
		ObjectMeta: metav1.ObjectMeta{
			Name: "img", Namespace: "ns",
			Finalizers: []string{automotivev1alpha1.CatalogImageFinalizer},
		},
		Spec:   spec,
		Status: automotivev1alpha1.CatalogImageStatus{Phase: automotivev1alpha1.CatalogImagePhaseVerifying},
	}
	c := fake.NewClientBuilder().
		WithScheme(newPublisherTestScheme()).
		WithObjects(append(objs, ci)...).
		WithStatusSubresource(&automotivev1alpha1.CatalogImage{}).
		Build()
	r := &CatalogImageReconciler{Client: c, Log: logr.Discard(), S3Client: s3}
	if _, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ci)}); err != nil {
		t.Fatal(err)
	}
	got := &automotivev1alpha1.CatalogImage{}
	if err := c.Get(context.Background(), client.ObjectKeyFromObject(ci), got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestReconcileS3Image(t *testing.T) {
	t.Run("available with metadata and artifacts", func(t *testing.T) {
		s3 := &fakeS3Client{}
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "s3-creds", Namespace: "ns"},
			Data:       map[string][]byte{"access-key-id": []byte("AK"), "secret-access-key": []byte("SK\n")},
		}
		loc := testS3Location()
		loc.CredentialsSecret = "s3-creds"
		got := reconcileS3(t, s3, automotivev1alpha1.CatalogImageSpec{S3: loc, Digest: testS3DocumentDigest}, secret)
		if got.Status.Phase != automotivev1alpha1.CatalogImagePhaseAvailable {
			t.Fatalf("phase = %s, conditions %+v", got.Status.Phase, got.Status.Conditions)
		}
		if s3.creds == nil || s3.creds.AccessKeyID != "AK" || s3.creds.SecretAccessKey != "SK" {
			t.Errorf("credentials = %+v", s3.creds)
		}
		if got.Status.RegistryMetadata == nil || got.Status.RegistryMetadata.LayerCount != 2 || len(got.Status.ArtifactRefs) != 2 {
			t.Errorf("status = %+v", got.Status)
		}
	})

	for name, tc := range map[string]struct {
		err    error
		digest string
		phase  automotivev1alpha1.CatalogImagePhase
		reason string
	}{
		"missing object":   {err: fmt.Errorf("%w: s3://builds/x", ErrS3NotFound), phase: automotivev1alpha1.CatalogImagePhaseUnavailable, reason: "ImageNotFound"},
		"unreachable":      {err: errors.New("dial tcp: timeout"), phase: automotivev1alpha1.CatalogImagePhaseUnavailable, reason: "S3AccessFailed"},
		"invalid document": {err: fmt.Errorf("%w: bad", ErrS3InvalidMetadata), phase: automotivev1alpha1.CatalogImagePhaseFailed, reason: "InvalidMetadata"},
		"overwritten":      {digest: "sha256:" + strings.Repeat("f", 64), phase: automotivev1alpha1.CatalogImagePhaseFailed, reason: "DigestMismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			got := reconcileS3(t, &fakeS3Client{err: tc.err}, automotivev1alpha1.CatalogImageSpec{S3: testS3Location(), Digest: tc.digest})
			if got.Status.Phase != tc.phase {
				t.Errorf("phase = %s, want %s", got.Status.Phase, tc.phase)
			}
			for _, c := range got.Status.Conditions {
				if c.Type == automotivev1alpha1.CatalogImageConditionAvailable && c.Reason != tc.reason {
					t.Errorf("reason = %s, want %s", c.Reason, tc.reason)
				}
			}
		})
	}

	t.Run("missing credentials secret fails", func(t *testing.T) {
		loc := testS3Location()
		loc.CredentialsSecret = "absent"
		s3 := &fakeS3Client{}
		got := reconcileS3(t, s3, automotivev1alpha1.CatalogImageSpec{S3: loc})
		if got.Status.Phase != automotivev1alpha1.CatalogImagePhaseFailed || s3.calls != 0 {
			t.Errorf("phase = %s, S3 calls = %d", got.Status.Phase, s3.calls)
		}
	})
}

func s3ImageBuild(artifacts ...automotivev1alpha1.ArtifactStatus) *automotivev1alpha1.ImageBuild {
	return &automotivev1alpha1.ImageBuild{
		ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: "ns"},
		Spec: automotivev1alpha1.ImageBuildSpec{
			Architecture: "arm64",
			AIB:          &automotivev1alpha1.AIBSpec{Distro: "autosd", Target: "ridesx4"},
			Export: &automotivev1alpha1.ExportSpec{Disk: &automotivev1alpha1.DiskExport{S3: &automotivev1alpha1.S3Export{
				Bucket: "builds", Endpoint: "https://minio.example:9000", Region: "eu-west-1",
				CredentialsSecret: "s3-creds", InsecureSkipTLSVerify: true,
			}}},
		},
		Status: automotivev1alpha1.ImageBuildStatus{Phase: "Completed", Artifacts: artifacts},
	}
}

func TestImageBuildLocation(t *testing.T) {
	meta := automotivev1alpha1.ArtifactStatus{
		Kind: automotivev1alpha1.ArtifactKindS3Metadata, URL: "s3://builds/ws/b1/disk.simg.tar.xz.metadata.json", Digest: testS3DocumentDigest,
	}
	registryURL, loc, digest, err := ImageBuildLocation(s3ImageBuild(automotivev1alpha1.ArtifactStatus{Kind: "s3", URL: "s3://builds/ws/b1/"}, meta))
	if err != nil {
		t.Fatal(err)
	}
	want := automotivev1alpha1.CatalogS3Location{
		Bucket: "builds", MetadataKey: "ws/b1/disk.simg.tar.xz.metadata.json", Endpoint: "https://minio.example:9000",
		Region: "eu-west-1", CredentialsSecret: "s3-creds", InsecureSkipTLSVerify: true,
	}
	if registryURL != "" || loc == nil || *loc != want || digest != meta.Digest {
		t.Errorf("got %q %+v %q", registryURL, loc, digest)
	}

	if _, _, _, err := ImageBuildLocation(s3ImageBuild(automotivev1alpha1.ArtifactStatus{Kind: "s3", URL: "s3://builds/x.raw"})); err == nil ||
		!strings.Contains(err.Error(), "without a metadata document") {
		t.Errorf("build without metadata: err = %v", err)
	}

	oci := s3ImageBuild(meta)
	oci.Spec.Export.Disk.OCI = "quay.io/x/disk:1"
	if url, loc, _, _ := ImageBuildLocation(oci); url != "quay.io/x/disk:1" || loc != nil {
		t.Errorf("OCI export takes precedence: %q %+v", url, loc)
	}
}

func TestPublishFromImageBuildToS3(t *testing.T) {
	newPublisher := func(s3 *fakeS3Client) *Publisher {
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "s3-creds", Namespace: "ns"},
			Data:       map[string][]byte{"access-key-id": []byte("AK"), "secret-access-key": []byte("SK")},
		}
		c := fake.NewClientBuilder().WithScheme(newPublisherTestScheme()).WithObjects(secret).
			WithStatusSubresource(&automotivev1alpha1.CatalogImage{}).Build()
		return NewPublisher(c, nil, nil, logr.Discard()).WithS3Client(s3)
	}
	meta := automotivev1alpha1.ArtifactStatus{
		Kind: automotivev1alpha1.ArtifactKindS3Metadata, URL: "s3://builds/ws/b1/disk.simg.tar.xz.metadata.json", Digest: testS3DocumentDigest,
	}

	t.Run("verified", func(t *testing.T) {
		pub := newPublisher(&fakeS3Client{})
		res, err := pub.PublishFromImageBuild(context.Background(), s3ImageBuild(meta), "", nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		ci := res.CatalogImage
		if !res.Verified || ci.Spec.S3 == nil || ci.Spec.RegistryURL != "" || ci.Spec.Digest != meta.Digest {
			t.Errorf("verified=%v spec=%+v", res.Verified, ci.Spec)
		}
		if ci.Status.Phase != automotivev1alpha1.CatalogImagePhaseAvailable || len(ci.Status.ArtifactRefs) != 2 {
			t.Errorf("status = %+v", ci.Status)
		}
		if ci.Spec.Location() != "s3://builds/ws/b1/disk.simg.tar.xz.metadata.json" {
			t.Errorf("location = %s", ci.Spec.Location())
		}
	})

	t.Run("document replaced since the build keeps the build's digest", func(t *testing.T) {
		replaced := meta
		replaced.Digest = "sha256:" + strings.Repeat("e", 64)
		pub := newPublisher(&fakeS3Client{})
		res, err := pub.PublishFromImageBuild(context.Background(), s3ImageBuild(replaced), "", nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if res.Verified || res.CatalogImage.Spec.Digest != replaced.Digest {
			t.Errorf("verified=%v digest=%s", res.Verified, res.CatalogImage.Spec.Digest)
		}
	})
}
