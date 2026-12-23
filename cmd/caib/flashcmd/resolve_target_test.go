package flashcmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/centos-automotive-suite/automotive-dev-operator/cmd/caib/commandopts"
	buildcontract "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
)

func TestResolveTargetFromAnnotations_Found(t *testing.T) {
	targetKey := oci.Get().AnnotationKey("target")
	target := ""
	h := NewHandler(Options{Build: &commandopts.Build{Target: target}, AnnotationReader: func(_ string) (map[string]string, error) {
		return map[string]string{targetKey: "rcar_s4"}, nil
	}})

	got, err := h.resolveTargetFromAnnotations("quay.io/test/image:v1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "rcar_s4" {
		t.Errorf("expected rcar_s4, got %q", got)
	}
}

func TestResolveTargetFromAnnotations_NotPresent(t *testing.T) {
	target := ""
	h := NewHandler(Options{Build: &commandopts.Build{Target: target}, AnnotationReader: func(_ string) (map[string]string, error) {
		return map[string]string{}, nil
	}})

	got, err := h.resolveTargetFromAnnotations("quay.io/test/image:v1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "" {
		t.Errorf("expected empty string, got %q", got)
	}
}

func TestResolveTargetFromAnnotations_FetchError(t *testing.T) {
	target := ""
	h := NewHandler(Options{Build: &commandopts.Build{Target: target}, AnnotationReader: func(_ string) (map[string]string, error) {
		return nil, fmt.Errorf("network error")
	}})

	got, err := h.resolveTargetFromAnnotations("quay.io/test/image:v1")
	if err == nil {
		t.Fatal("expected the read error")
	}
	if got != "" {
		t.Errorf("expected empty string on error, got %q", got)
	}
}

func TestResolveTargetFromAnnotations_PassesImageRef(t *testing.T) {
	target := ""
	var receivedRef string
	h := NewHandler(Options{Build: &commandopts.Build{Target: target}, AnnotationReader: func(imageRef string) (map[string]string, error) {
		receivedRef = imageRef
		return map[string]string{}, nil
	}})

	_, err := h.resolveTargetFromAnnotations("quay.io/org/specific:tag")
	if err != nil {
		t.Fatal(err)
	}
	if receivedRef != "quay.io/org/specific:tag" {
		t.Errorf("expected imageRef passed through, got %q", receivedRef)
	}
}

func TestIsCatalogName(t *testing.T) {
	tests := []struct {
		ref  string
		want bool
	}{
		{"qa-ebbr", true},
		{"bootc-matrix-test-qemu", true},
		{"quay.io/bzlotnik/qa:disk-ebbr", false},
		{"localhost:5000/foo:tag", false},
	}
	for _, tt := range tests {
		if got := isCatalogName(tt.ref); got != tt.want {
			t.Errorf("isCatalogName(%q) = %v, want %v", tt.ref, got, tt.want)
		}
	}
}

// The target is detected whenever --target is empty, also with --exporter or
// --exporter-name: its mapping supplies the flash command and the selector a
// named exporter is checked against.
func TestDetectTarget(t *testing.T) {
	targetKey := oci.Get().AnnotationKey("target")
	annotated := func(string) (map[string]string, error) { return map[string]string{targetKey: "j784s4evm"}, nil }
	unannotated := func(string) (map[string]string, error) { return map[string]string{}, nil }
	unreadable := func(string) (map[string]string, error) { return nil, fmt.Errorf("network error") }

	for _, tc := range []struct {
		name           string
		flash          commandopts.Flash
		target         string
		reader         func(string) (map[string]string, error)
		wantTarget     string
		wantErr        bool
		catalogTargets []string
		wantRegistry   bool // the registry is read
	}{
		{name: "no flags, annotated", reader: annotated, wantTarget: "j784s4evm", wantRegistry: true},
		{name: "exporter name, annotated", flash: commandopts.Flash{ExporterName: "rpi-5"}, reader: annotated, wantTarget: "j784s4evm", wantRegistry: true},
		{name: "exporter selector, annotated", flash: commandopts.Flash{ExporterSelector: "board=rpi"}, reader: annotated, wantTarget: "j784s4evm", wantRegistry: true},
		{name: "explicit target is kept", target: "explicit", reader: annotated, wantTarget: "explicit"},
		{name: "one catalog target avoids the registry", catalogTargets: []string{"j784s4evm"}, reader: unreadable, wantTarget: "j784s4evm"},
		{name: "several catalog targets fall back to the manifest", catalogTargets: []string{"j784s4evm", "rpi"}, reader: annotated, wantTarget: "j784s4evm", wantRegistry: true},
		{name: "no flags, not annotated", reader: unannotated, wantErr: true, wantRegistry: true},
		{name: "no flags, unreadable", reader: unreadable, wantErr: true, wantRegistry: true},
		{name: "exporter name, not annotated", flash: commandopts.Flash{ExporterName: "rpi-5"}, reader: unannotated, wantRegistry: true},
		{name: "exporter name, unreadable", flash: commandopts.Flash{ExporterName: "rpi-5"}, reader: unreadable, wantRegistry: true},
		{name: "exporter selector, not annotated", flash: commandopts.Flash{ExporterSelector: "board=rpi"}, reader: unannotated, wantRegistry: true},
		{name: "blank exporter name is not a name", flash: commandopts.Flash{ExporterName: "  "}, reader: unannotated, wantErr: true, wantRegistry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flash := tc.flash
			registryRead := false
			h := NewHandler(Options{
				Build: &commandopts.Build{Target: tc.target},
				Flash: &flash,
				AnnotationReader: func(ref string) (map[string]string, error) {
					registryRead = true
					return tc.reader(ref)
				},
			})
			req := &buildcontract.FlashRequest{Target: tc.target}

			err := h.detectTarget(req, "quay.io/org/disk:v1", tc.catalogTargets)

			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %t", err, tc.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "--exporter-name") {
				t.Errorf("error %q does not mention --exporter-name", err)
			}
			if req.Target != tc.wantTarget {
				t.Errorf("request target = %q, want %q", req.Target, tc.wantTarget)
			}
			if registryRead != tc.wantRegistry {
				t.Errorf("registry read = %t, want %t", registryRead, tc.wantRegistry)
			}
		})
	}
}

// A registry that accepts the connection and then never answers must not hang
// the flash: the read is bounded, and with an exporter selected the flash goes
// on without the detected target.
func TestDetectTargetStalledRegistry(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	imageRef := strings.TrimPrefix(srv.URL, "https://") + "/org/disk:v1"

	previous := manifestReadTimeout
	manifestReadTimeout = 300 * time.Millisecond
	t.Cleanup(func() { manifestReadTimeout = previous })

	for _, tc := range []struct {
		name    string
		flash   commandopts.Flash
		wantErr bool
	}{
		{name: "exporter name", flash: commandopts.Flash{ExporterName: "rpi-5"}},
		{name: "exporter selector", flash: commandopts.Flash{ExporterSelector: "board=rpi"}},
		{name: "no exporter", wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flash := tc.flash
			h := NewHandler(Options{
				Connection: &commandopts.Connection{InsecureSkipTLS: true},
				Build:      &commandopts.Build{},
				Flash:      &flash,
			})
			req := &buildcontract.FlashRequest{}

			start := time.Now()
			err := h.detectTarget(req, imageRef, nil)

			if elapsed := time.Since(start); elapsed > 10*time.Second {
				t.Fatalf("detectTarget took %s, the registry read was not bounded", elapsed)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("error = %v, want error %t", err, tc.wantErr)
			}
			if req.Target != "" {
				t.Errorf("target = %q, want none from a registry that never answered", req.Target)
			}
		})
	}
}
