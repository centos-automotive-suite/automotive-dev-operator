package imagereseal

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	containertypes "github.com/containers/image/v5/types"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestNewDetectionSystemContext_RespectsInsecureRegistry(t *testing.T) {
	auth := &containertypes.DockerAuthConfig{Username: "user", Password: "pass"}

	secure := newDetectionSystemContext(false, auth, "")
	if secure.DockerInsecureSkipTLSVerify != containertypes.OptionalBoolFalse {
		t.Fatal("TLS verification must be enforced explicitly when insecureRegistry is disabled")
	}
	if secure.DockerAuthConfig != auth {
		t.Fatal("credentials were not carried into the system context")
	}
	if secure.DockerCertPath != "" {
		t.Fatal("no cert path expected without a trusted CA bundle")
	}

	insecure := newDetectionSystemContext(true, nil, "/tmp/ca")
	if insecure.DockerInsecureSkipTLSVerify != containertypes.OptionalBoolTrue {
		t.Fatal("TLS verification must be skipped when insecureRegistry is enabled")
	}
	if insecure.DockerAuthConfig != nil {
		t.Fatal("nil credentials must stay nil")
	}
	if insecure.DockerCertPath != "/tmp/ca" {
		t.Fatal("trusted CA path was not carried into the system context")
	}
}

func TestTrustedCABundleDir(t *testing.T) {
	const (
		namespace = "ns"
		caPEM     = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	)
	// Keep the service CA out of these cases: they assert only the configured
	// bundle behavior.
	oldServiceCA := serviceCABundlePath
	serviceCABundlePath = filepath.Join(t.TempDir(), "absent-service-ca.crt")
	defer func() { serviceCABundlePath = oldServiceCA }()

	configured := func(kind, name string) *automotivev1alpha1.OperatorConfig {
		return &automotivev1alpha1.OperatorConfig{
			Spec: automotivev1alpha1.OperatorConfigSpec{
				OSBuilds: &automotivev1alpha1.OSBuildsConfig{
					Certificates: &automotivev1alpha1.BuildCertificatesConfig{
						TrustedCABundle: &automotivev1alpha1.CertificateSourceRef{Kind: kind, Name: name},
					},
				},
			},
		}
	}

	tests := []struct {
		name           string
		operatorConfig *automotivev1alpha1.OperatorConfig
		objects        []client.Object
		wantCA         bool
		wantErr        bool
	}{
		{
			name:           "configured configmap",
			operatorConfig: configured("ConfigMap", "my-ca"),
			objects: []client.Object{&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "my-ca", Namespace: namespace},
				Data:       map[string]string{"ca.crt": caPEM},
			}},
			wantCA: true,
		},
		{
			name:           "configured secret",
			operatorConfig: configured("Secret", "my-ca"),
			objects: []client.Object{&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "my-ca", Namespace: namespace},
				Data:       map[string][]byte{"ca.crt": []byte(caPEM)},
			}},
			wantCA: true,
		},
		{
			name: "default configmap is optional",
		},
		{
			name:           "explicitly configured bundle must exist",
			operatorConfig: configured("ConfigMap", "missing"),
			wantErr:        true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(newTestScheme()).WithObjects(tc.objects...).Build()}
			operatorConfig := tc.operatorConfig
			if operatorConfig == nil {
				operatorConfig = &automotivev1alpha1.OperatorConfig{}
			}

			dir, cleanup, err := r.trustedCABundleDir(context.Background(), namespace, operatorConfig)
			defer cleanup()
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("trustedCABundleDir returned error: %v", err)
			}
			if !tc.wantCA {
				if dir != "" {
					t.Fatalf("want no CA dir, got %q", dir)
				}
				return
			}
			data, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
			if err != nil {
				t.Fatalf("read materialized CA: %v", err)
			}
			if !strings.Contains(string(data), caPEM) {
				t.Fatalf("materialized CA = %q, want it to contain the bundle", data)
			}
		})
	}
}

func TestTrustedCABundleDir_IncludesServiceCA(t *testing.T) {
	const servicePEM = "-----BEGIN CERTIFICATE-----\nSERVICE\n-----END CERTIFICATE-----\n"

	caPath := filepath.Join(t.TempDir(), "service-ca.crt")
	if err := os.WriteFile(caPath, []byte(servicePEM), 0o600); err != nil {
		t.Fatalf("write service CA: %v", err)
	}
	oldServiceCA := serviceCABundlePath
	serviceCABundlePath = caPath
	defer func() { serviceCABundlePath = oldServiceCA }()

	r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(newTestScheme()).Build()}
	dir, cleanup, err := r.trustedCABundleDir(context.Background(), "ns", &automotivev1alpha1.OperatorConfig{})
	defer cleanup()
	if err != nil {
		t.Fatalf("trustedCABundleDir returned error: %v", err)
	}
	if dir == "" {
		t.Fatal("expected the service CA to produce a cert directory")
	}
	data, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatalf("read materialized CA: %v", err)
	}
	if !strings.Contains(string(data), servicePEM) {
		t.Fatalf("materialized CA = %q, want it to contain the service CA", data)
	}
}

func TestReadRegistryAuth(t *testing.T) {
	const (
		namespace = "ns"
		secret    = "creds"
		imageRef  = "quay.io/example/bootc:sealed"
	)

	basicAuth := base64.StdEncoding.EncodeToString([]byte("quay-user:quay-pass"))
	teamAAuth := base64.StdEncoding.EncodeToString([]byte("team-a-user:team-a-pass"))
	teamBAuth := base64.StdEncoding.EncodeToString([]byte("team-b-user:team-b-pass"))
	hubAuth := base64.StdEncoding.EncodeToString([]byte("hub-user:hub-pass"))
	exampleAuth := base64.StdEncoding.EncodeToString([]byte("example-user:example-pass"))
	dockerAuth := base64.StdEncoding.EncodeToString([]byte("docker-user:docker-pass"))
	tests := []struct {
		name     string
		data     map[string][]byte
		typ      corev1.SecretType
		imageRef string
		want     *containertypes.DockerAuthConfig
		wantErr  bool
	}{
		{
			name: "registry username and password",
			data: map[string][]byte{
				registryURLKey:      []byte("quay.io"),
				registryUsernameKey: []byte("reg-user"),
				registryPasswordKey: []byte("reg-pass"),
			},
			want: &containertypes.DockerAuthConfig{Username: "reg-user", Password: "reg-pass"},
		},
		{
			name: "registry token",
			data: map[string][]byte{
				registryURLKey:   []byte("quay.io"),
				registryTokenKey: []byte("registry-token"),
			},
			want: &containertypes.DockerAuthConfig{Username: "token", Password: "registry-token"},
		},
		{
			name: "username and password without a registry binding",
			data: map[string][]byte{
				registryUsernameKey: []byte("reg-user"),
				registryPasswordKey: []byte("reg-pass"),
			},
			wantErr: true,
		},
		{
			name: "token without a registry binding",
			data: map[string][]byte{
				registryTokenKey: []byte("registry-token"),
			},
			wantErr: true,
		},
		{
			name: "docker config entry matching image registry",
			typ:  corev1.SecretTypeDockerConfigJson,
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{` +
					`"quay.io":{"auth":"` + basicAuth + `"},` +
					`"registry.example.com":{"auth":"b3RoZXI6b3RoZXI="}}}`),
			},
			want: &containertypes.DockerAuthConfig{Username: "quay-user", Password: "quay-pass"},
		},
		{
			name: "auth file content takes precedence over dockerconfigjson",
			data: map[string][]byte{
				registryAuthFileKey:        []byte(`{"auths":{"quay.io":{"auth":"` + teamAAuth + `"}}}`),
				corev1.DockerConfigJsonKey: []byte(`{"auths":{"quay.io":{"auth":"` + teamBAuth + `"}}}`),
			},
			want: &containertypes.DockerAuthConfig{Username: "team-a-user", Password: "team-a-pass"},
		},
		{
			name: "auth file content takes precedence over plain credentials",
			data: map[string][]byte{
				registryAuthFileKey: []byte(`{"auths":{"quay.io":{"auth":"` + teamBAuth + `"}}}`),
				registryURLKey:      []byte("quay.io"),
				registryUsernameKey: []byte("reg-user"),
				registryPasswordKey: []byte("reg-pass"),
			},
			want: &containertypes.DockerAuthConfig{Username: "team-b-user", Password: "team-b-pass"},
		},
		{
			name: "mismatched plain credentials do not block a matching docker config",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{"quay.io":{"auth":"` + basicAuth + `"}}}`),
				registryURLKey:             []byte("registry.example.com"),
				registryUsernameKey:        []byte("reg-user"),
				registryPasswordKey:        []byte("reg-pass"),
			},
			want: &containertypes.DockerAuthConfig{Username: "quay-user", Password: "quay-pass"},
		},
		{
			name: "docker config single entry for another registry is not used",
			data: map[string][]byte{
				registryAuthFileKey: []byte(`{"auths":{"registry.example.com":{"username":"u","password":"p"}}}`),
			},
		},
		{
			name: "docker config identity token",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{"quay.io":{"identitytoken":"id-token"}}}`),
			},
			want: &containertypes.DockerAuthConfig{IdentityToken: "id-token"},
		},
		{
			name: "legacy dockercfg is not read",
			typ:  corev1.SecretTypeDockercfg,
			data: map[string][]byte{
				corev1.DockerConfigKey: []byte(`{"quay.io":{"auth":"` + basicAuth + `"}}`),
			},
		},
		{
			name: "malformed docker config",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`not-json`),
			},
			wantErr: true,
		},
		{
			name: "docker config without matching registry",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{` +
					`"registry.example.com":{"auth":"b3RoZXI6b3RoZXI="},` +
					`"another.example.com":{"auth":"b3RoZXI6b3RoZXI="}}}`),
			},
		},
		{
			name: "docker config prefers the most specific namespace",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{` +
					`"quay.io/team-a":{"auth":"` + teamAAuth + `"},` +
					`"quay.io/team-b":{"auth":"` + teamBAuth + `"},` +
					`"quay.io":{"auth":"` + basicAuth + `"}}}`),
			},
			imageRef: "quay.io/team-b/image:tag",
			want:     &containertypes.DockerAuthConfig{Username: "team-b-user", Password: "team-b-pass"},
		},
		{
			name: "docker config falls back to the host-only entry",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{` +
					`"quay.io/team-a":{"auth":"` + teamAAuth + `"},` +
					`"quay.io":{"auth":"` + basicAuth + `"}}}`),
			},
			imageRef: "quay.io/team-c/image:tag",
			want:     &containertypes.DockerAuthConfig{Username: "quay-user", Password: "quay-pass"},
		},
		{
			name: "docker config legacy Docker Hub key",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{"https://index.docker.io/v1/":{"auth":"` + hubAuth + `"}}}`),
			},
			imageRef: "docker.io/acme/private:sealed",
			want:     &containertypes.DockerAuthConfig{Username: "hub-user", Password: "hub-pass"},
		},
		{
			name: "docker config URL key with a path matches the host",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{"https://registry.example.com/v1/":{"auth":"` + exampleAuth + `"}}}`),
			},
			imageRef: "registry.example.com/team/img:tag",
			want:     &containertypes.DockerAuthConfig{Username: "example-user", Password: "example-pass"},
		},
		{
			name: "docker config skips an unusable duplicate host entry",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{` +
					`"docker.io":{},` +
					`"https://index.docker.io/v1/":{"auth":"` + dockerAuth + `"}}}`),
			},
			imageRef: "docker.io/acme/private:tag",
			want:     &containertypes.DockerAuthConfig{Username: "docker-user", Password: "docker-pass"},
		},
		{
			name: "docker config breaks ties deterministically",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{` +
					`"docker.io":{"auth":"` + dockerAuth + `"},` +
					`"https://index.docker.io/v1/":{"auth":"` + hubAuth + `"}}}`),
			},
			imageRef: "docker.io/acme/private:tag",
			want:     &containertypes.DockerAuthConfig{Username: "docker-user", Password: "docker-pass"},
		},
		{
			name: "docker config skips an unusable more-specific entry",
			data: map[string][]byte{
				corev1.DockerConfigJsonKey: []byte(`{"auths":{` +
					`"quay.io/team-b":{},` +
					`"quay.io":{"auth":"` + basicAuth + `"}}}`),
			},
			imageRef: "quay.io/team-b/image:tag",
			want:     &containertypes.DockerAuthConfig{Username: "quay-user", Password: "quay-pass"},
		},
		{
			name: "registry url matches the image registry",
			data: map[string][]byte{
				registryURLKey:   []byte("quay.io"),
				registryTokenKey: []byte("registry-token"),
			},
			want: &containertypes.DockerAuthConfig{Username: "token", Password: "registry-token"},
		},
		{
			name: "registry url mismatch rejects the token",
			data: map[string][]byte{
				registryURLKey:   []byte("registry.example.com"),
				registryTokenKey: []byte("registry-token"),
			},
			wantErr: true,
		},
		{
			name: "registry url mismatch rejects username and password",
			data: map[string][]byte{
				registryURLKey:      []byte("registry.example.com"),
				registryUsernameKey: []byte("reg-user"),
				registryPasswordKey: []byte("reg-pass"),
			},
			wantErr: true,
		},
		{
			name: "empty secret",
			data: map[string][]byte{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: secret, Namespace: namespace},
				Type:       tc.typ,
				Data:       tc.data,
			}
			r := &Reconciler{Client: fake.NewClientBuilder().WithScheme(newTestScheme()).WithObjects(s).Build()}

			ref := imageRef
			if tc.imageRef != "" {
				ref = tc.imageRef
			}
			got, err := r.readRegistryAuth(context.Background(), namespace, secret, ref)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("readRegistryAuth returned error: %v", err)
			}
			if tc.want == nil {
				if got != nil {
					t.Fatalf("want nil auth, got %+v", got)
				}
				return
			}
			if got == nil || *got != *tc.want {
				t.Fatalf("auth = %+v, want %+v", got, tc.want)
			}
		})
	}
}
