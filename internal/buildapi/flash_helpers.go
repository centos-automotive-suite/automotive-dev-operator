package buildapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/oci"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/registryutil"
	"github.com/containers/image/v5/docker"
	"github.com/containers/image/v5/types"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

type httpError struct {
	code    int
	message string
}

// resolveFlashTargetConfig resolves exporter selector and flash command from request and OperatorConfig.
func resolveFlashTargetConfig(req buildcontract.FlashRequest, operatorConfig *automotivev1alpha1.OperatorConfig) (string, string) {
	exporterSelector := req.ExporterSelector
	flashCmd := req.FlashCmd
	if req.Target != "" && operatorConfig.Spec.Jumpstarter != nil {
		if mapping, ok := operatorConfig.Spec.Jumpstarter.TargetMappings[req.Target]; ok {
			if exporterSelector == "" {
				exporterSelector = mapping.Selector
			}
			if flashCmd == "" {
				flashCmd = mapping.FlashCmd
			}
		}
	}
	return exporterSelector, flashCmd
}

func catalogFlashDigest(img *automotivev1alpha1.CatalogImage) string {
	if img.Spec.Digest != "" {
		return img.Spec.Digest
	}
	if img.Status.RegistryMetadata != nil {
		return img.Status.RegistryMetadata.ResolvedDigest
	}
	return ""
}

func resolveFlashImageFromCatalog(ctx context.Context, k8sClient client.Client, namespace, name string) (string, *httpError) {
	img := &automotivev1alpha1.CatalogImage{}
	if err := k8sClient.Get(ctx, k8stypes.NamespacedName{Name: name, Namespace: namespace}, img); err != nil {
		if k8serrors.IsNotFound(err) {
			return "", &httpError{code: http.StatusNotFound, message: fmt.Sprintf("catalog image %q not found", name)}
		}
		return "", &httpError{code: http.StatusInternalServerError, message: "failed to get catalog image"}
	}
	if img.Status.Phase != automotivev1alpha1.CatalogImagePhaseAvailable {
		return "", &httpError{
			code:    http.StatusBadRequest,
			message: fmt.Sprintf("catalog image %q is not Available (phase: %s)", name, img.Status.Phase),
		}
	}
	if img.Spec.RegistryURL == "" {
		return "", &httpError{code: http.StatusBadRequest, message: fmt.Sprintf("catalog image %q has no registry URL", name)}
	}
	return registryutil.PinDigest(img.Spec.RegistryURL, catalogFlashDigest(img)), nil
}

// readImageAnnotationsFn reads OCI manifest annotations for a given image reference.
// Overridable for testing.
var readImageAnnotationsFn = readImageAnnotations

func readImageAnnotations(ctx context.Context, imageRef string, sysCtx *types.SystemContext) (map[string]string, error) {
	ref, err := docker.ParseReference("//" + imageRef)
	if err != nil {
		return nil, fmt.Errorf("parse reference: %w", err)
	}

	if sysCtx == nil {
		sysCtx = &types.SystemContext{}
	}

	src, err := ref.NewImageSource(ctx, sysCtx)
	if err != nil {
		return nil, fmt.Errorf("open image source: %w", err)
	}
	defer func() { _ = src.Close() }()

	rawManifest, _, err := src.GetManifest(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("get manifest: %w", err)
	}

	var parsed struct {
		Annotations map[string]string `json:"annotations"`
	}
	if err := json.Unmarshal(rawManifest, &parsed); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	return parsed.Annotations, nil
}

// imageDigest asks the registry which digest a reference has now.
func imageDigest(ctx context.Context, imageRef string, sysCtx *types.SystemContext) (string, error) {
	ref, err := docker.ParseReference("//" + imageRef)
	if err != nil {
		return "", err
	}
	if sysCtx == nil {
		sysCtx = &types.SystemContext{}
	}
	digest, err := docker.GetDigest(ctx, sysCtx, ref)
	return digest.String(), err
}

// systemContextFromCredentials builds a types.SystemContext with Docker auth
// from FlashRequest registry credentials. Returns nil if no credentials.
func systemContextFromCredentials(creds *buildcontract.RegistryCredentials) *types.SystemContext {
	if creds == nil || !creds.Enabled {
		return nil
	}
	username, password, err := extractOCICredentials(creds)
	if err != nil || username == "" {
		return nil
	}
	return &types.SystemContext{
		DockerAuthConfig: &types.DockerAuthConfig{
			Username: username,
			Password: password,
		},
	}
}

// resolveTargetFromImage inspects OCI image annotations and returns the target name if present.
func resolveTargetFromImage(ctx context.Context, imageRef string, creds *buildcontract.RegistryCredentials) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	sysCtx := systemContextFromCredentials(creds)
	annotations, err := readImageAnnotationsFn(ctx, imageRef, sysCtx)
	if err != nil {
		return ""
	}
	return annotations[oci.Get().AnnotationKey("target")]
}

// createFlashClientConfigSecret creates the Jumpstarter client config secret for a standalone flash job.
func createFlashClientConfigSecret(
	ctx context.Context, clientset kubernetes.Interface, namespace string, req buildcontract.FlashRequest,
) (string, *corev1.Secret, *httpError) {
	clientConfigBytes, err := base64.StdEncoding.DecodeString(req.ClientConfig)
	if err != nil {
		return "", nil, &httpError{code: http.StatusBadRequest, message: "clientConfig must be base64 encoded"}
	}
	secretName := fmt.Sprintf("%s-jumpstarter-client", req.Name)
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: namespace,
			Labels: map[string]string{
				labels.ManagedBy:    labels.ValueBuildAPI,
				labels.PartOf:       labels.ValueAutomotiveDev,
				labels.FlashTaskRun: req.Name,
				labels.ResourceType: "jumpstarter-client",
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"client.yaml": clientConfigBytes,
		},
	}
	created, createErr := clientset.CoreV1().Secrets(namespace).Create(ctx, secret, metav1.CreateOptions{})
	if createErr != nil {
		if k8serrors.IsAlreadyExists(createErr) {
			return "", nil, &httpError{code: http.StatusConflict, message: fmt.Sprintf("flash %s already exists", req.Name)}
		}
		return "", nil, &httpError{code: http.StatusInternalServerError, message: fmt.Sprintf("failed to create secret: %v", createErr)}
	}
	return secretName, created, nil
}

// createFlashOCIAuthSecret creates a Kubernetes secret with OCI credentials for flash image pull.
// Returns the secret name, the created secret (for owner ref setup), and an error if creation fails.
// Returns empty name and nil secret if no credentials are provided.
func createFlashOCIAuthSecret(
	ctx context.Context, clientset kubernetes.Interface, namespace, flashName string, creds *buildcontract.RegistryCredentials,
) (string, *corev1.Secret, *httpError) {
	data, httpErr := pullSecretData(creds)
	if data == nil || httpErr != nil {
		return "", nil, httpErr
	}
	secretName := fmt.Sprintf("%s-flash-oci-auth", flashName)
	ociSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: namespace,
			Labels: map[string]string{
				labels.ManagedBy:    labels.ValueBuildAPI,
				labels.PartOf:       labels.ValueAutomotiveDev,
				labels.FlashTaskRun: flashName,
				labels.Transient:    labels.ValueTrue,
				labels.ResourceType: "flash-oci-auth",
			},
		},
		Type: corev1.SecretTypeOpaque,
		Data: data,
	}
	created, createErr := clientset.CoreV1().Secrets(namespace).Create(ctx, ociSecret, metav1.CreateOptions{})
	if createErr != nil {
		if k8serrors.IsAlreadyExists(createErr) {
			return "", nil, &httpError{code: http.StatusConflict, message: fmt.Sprintf("flash OCI auth secret %s already exists", secretName)}
		}
		return "", nil, &httpError{
			code:    http.StatusInternalServerError,
			message: fmt.Sprintf("failed to create flash OCI auth secret: %v", createErr),
		}
	}
	return secretName, created, nil
}

// pullSecretData returns the content of the Secret that an exporter's pull
// credentials are mounted from, nil without credentials.
func pullSecretData(creds *buildcontract.RegistryCredentials) (map[string][]byte, *httpError) {
	if creds == nil || !creds.Enabled {
		return nil, nil
	}
	username, password, err := extractOCICredentials(creds)
	if err != nil {
		return nil, &httpError{code: http.StatusBadRequest, message: fmt.Sprintf("invalid registry credentials: %v", err)}
	}
	if username == "" || password == "" {
		return nil, &httpError{code: http.StatusBadRequest, message: "registry credentials enabled but missing username or password"}
	}
	return map[string][]byte{"username": []byte(username), "password": []byte(password)}, nil
}

// extractOCICredentials extracts username/password from RegistryCredentials.
// For docker-config auth, it returns the entry matching RegistryURL.
func extractOCICredentials(creds *buildcontract.RegistryCredentials) (string, string, error) {
	if creds == nil || !creds.Enabled {
		return "", "", nil
	}
	switch creds.AuthType {
	case authTypeUsernamePassword:
		if creds.Username == "" || creds.Password == "" {
			return "", "", fmt.Errorf("username-password auth enabled but missing username or password")
		}
		return creds.Username, creds.Password, nil
	case authTypeDockerConfig:
		if creds.DockerConfig == "" {
			return "", "", fmt.Errorf("docker config is empty")
		}
		return decodeDockerConfigAuth(creds.DockerConfig, creds.RegistryURL)
	default:
		return "", "", fmt.Errorf("unsupported auth type for flash OCI credentials: %s", creds.AuthType)
	}
}

// decodeDockerConfigAuth parses a docker config JSON and extracts username/password
// for the entry matching registryURL.
func decodeDockerConfigAuth(dockerConfig, registryURL string) (string, string, error) {
	var cfg struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if err := json.Unmarshal([]byte(dockerConfig), &cfg); err != nil {
		return "", "", fmt.Errorf("failed to parse docker config: %w", err)
	}

	for key, entry := range cfg.Auths {
		if !registryutil.RegistryHostMatches(key, registryURL) {
			continue
		}
		if user, pass, ok := decodeAuthField(entry.Auth); ok {
			return user, pass, nil
		}
	}
	return "", "", fmt.Errorf("no credentials found for registry %s", registryURL)
}

// decodeAuthField decodes a base64-encoded "user:password" auth field.
func decodeAuthField(auth string) (string, string, bool) {
	if auth == "" {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(auth)
	if err != nil {
		return "", "", false
	}
	parts := strings.SplitN(string(decoded), ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}
