package caibcommon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
	"github.com/containers/image/v5/types"
)

func TestReadManifestAnnotations_InvalidRef(t *testing.T) {
	_, _, err := ReadManifestAnnotations(context.Background(), ":::invalid", &types.SystemContext{})
	if err == nil {
		t.Fatal("expected error for invalid reference")
	}
}

// A registry that accepts the connection and then never answers must not block
// the caller past its deadline.
func TestReadManifestAnnotations_StalledRegistryHonoursTheDeadline(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	ref := strings.TrimPrefix(srv.URL, "https://") + "/org/disk:v1"
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, _, err := ReadManifestAnnotations(ctx, ref, NewRegistrySystemContext(ref, true, ""))

	if err == nil {
		t.Fatal("expected an error from a registry that never answers")
	}
	if ctx.Err() == nil {
		t.Errorf("returned before the deadline: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("took %s, the deadline was not honoured", elapsed)
	}
}

func TestNewRegistrySystemContext_InsecureTLS(t *testing.T) {
	sysCtx := NewRegistrySystemContext("quay.io/test/image:v1", true, "")
	if sysCtx.DockerInsecureSkipTLSVerify != types.OptionalBoolTrue {
		t.Error("expected InsecureSkipTLSVerify to be set")
	}
}

func TestNewRegistrySystemContext_SecureTLS(t *testing.T) {
	sysCtx := NewRegistrySystemContext("quay.io/test/image:v1", false, "")
	if sysCtx.DockerInsecureSkipTLSVerify == types.OptionalBoolTrue {
		t.Error("expected InsecureSkipTLSVerify to not be set")
	}
}

func TestNewRegistrySystemContext_AuthFile(t *testing.T) {
	sysCtx := NewRegistrySystemContext("quay.io/test/image:v1", false, "/tmp/auth.json")
	if sysCtx.AuthFilePath != "/tmp/auth.json" {
		t.Errorf("expected AuthFilePath = /tmp/auth.json, got %s", sysCtx.AuthFilePath)
	}
}

func TestNewRegistrySystemContext_EnvCredentials(t *testing.T) {
	t.Setenv("REGISTRY_USERNAME", "testuser")
	t.Setenv("REGISTRY_PASSWORD", "testpass")

	sysCtx := NewRegistrySystemContext("quay.io/test/image:v1", false, "")
	if sysCtx.DockerAuthConfig == nil {
		t.Fatal("expected DockerAuthConfig to be set from env")
	}
	if sysCtx.DockerAuthConfig.Username != "testuser" {
		t.Errorf("expected username = testuser, got %s", sysCtx.DockerAuthConfig.Username)
	}
	if sysCtx.DockerAuthConfig.Password != "testpass" {
		t.Errorf("expected password = testpass, got %s", sysCtx.DockerAuthConfig.Password)
	}
}

// A catalog image is pinned as repo:tag@digest, which the docker transport
// rejects. Reading its annotations must still work, so the tag is dropped and
// the digest kept.
func TestReadManifestAnnotations_TagAndDigest(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	targetKey := oci.Get().AnnotationKey("target")
	body := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",` +
		`"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"` + digest + `","size":2},` +
		`"layers":[],"annotations":{"` + targetKey + `":"j784s4evm"}}`)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		case strings.HasSuffix(r.URL.Path, "/manifests/"+digest):
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	ref := strings.TrimPrefix(srv.URL, "https://") + "/org/disk:v1@" + digest

	annotations, _, err := ReadManifestAnnotations(context.Background(), ref, NewRegistrySystemContext(ref, true, ""))
	if err != nil {
		t.Fatal(err)
	}
	if got := annotations[targetKey]; got != "j784s4evm" {
		t.Fatalf("target annotation = %q, want j784s4evm", got)
	}
}
