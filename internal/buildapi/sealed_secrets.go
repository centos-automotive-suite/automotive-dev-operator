package buildapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/sealedsecrets"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// sealedSecretTakenError reports that a Secret the request needs already exists
// under its planned name, so the caller can name the Secret instead of
// reporting a job conflict for a job that does not exist.
type sealedSecretTakenError struct {
	name string
	err  error
}

func (e *sealedSecretTakenError) Error() string {
	return fmt.Sprintf("secret %s already exists", e.name)
}

func (e *sealedSecretTakenError) Unwrap() error { return e.err }

// sealedSecretRefs holds the resolved secret references for a sealed operation.
type sealedSecretRefs struct {
	secretRef            string
	keySecretRef         string
	keyPasswordSecretRef string
}

// sealedSecretLabels returns the labels for a transient Secret created for a
// sealed request. They match the label set build Secrets carry, plus the
// ImageReseal name so the sweep can tell which job a leftover Secret belongs to.
func sealedSecretLabels(job, resourceType string) map[string]string {
	return map[string]string{
		labels.ImageReseal:  job,
		labels.Transient:    labels.ValueTrue,
		labels.ManagedBy:    labels.ValueBuildAPI,
		labels.PartOf:       labels.ValueAutomotiveDev,
		labels.CreatedBy:    labels.ValueBuildAPICreator,
		labels.ResourceType: resourceType,
	}
}

// planSealedSecrets resolves which transient Secrets the request needs and the
// names they will carry. The names derive from the request, so the API can
// record them on the ImageReseal before creating the Secrets themselves.
func planSealedSecrets(req *buildcontract.SealedRequest) *sealedSecretRefs {
	refs := &sealedSecretRefs{
		keySecretRef:         req.KeySecretRef,
		keyPasswordSecretRef: req.KeyPasswordSecretRef,
	}
	if req.RegistryCredentials != nil && req.RegistryCredentials.Enabled {
		refs.secretRef = req.Name + sealedsecrets.RegistryAuthSuffix
	}
	if strings.TrimSpace(req.KeyContent) != "" && refs.keySecretRef == "" {
		refs.keySecretRef = req.Name + sealedsecrets.SealKeySuffix
		if strings.TrimSpace(req.KeyPassword) != "" {
			refs.keyPasswordSecretRef = req.Name + sealedsecrets.SealKeyPasswordSuffix
		}
	}
	return refs
}

// createdSecret identifies a Secret this request created, so cleanup can remove
// it without touching one that already existed under the same name.
type createdSecret struct {
	name string
	uid  types.UID
}

// createSealedSecrets materializes the planned transient Secrets (registry
// auth, seal key, key password), each born with the job as its owner so
// garbage collection removes it even if the API dies mid-request. A ref the
// requester supplied is left for the job to mount as-is. It returns the Secrets
// it created, including those created before a failure, so the caller removes
// only what this request added.
func createSealedSecrets(
	ctx context.Context,
	clientset kubernetes.Interface,
	namespace string,
	req *buildcontract.SealedRequest,
	refs *sealedSecretRefs,
	job *automotivev1alpha1.ImageReseal,
) ([]createdSecret, error) {
	var created []createdSecret
	owner := metav1.OwnerReference{
		APIVersion: automotivev1alpha1.GroupVersion.String(),
		Kind:       "ImageReseal",
		Name:       job.Name,
		UID:        job.UID,
	}
	create := func(name, resourceType string, data map[string][]byte) error {
		secret := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:            name,
				Namespace:       namespace,
				Labels:          sealedSecretLabels(job.Name, resourceType),
				OwnerReferences: []metav1.OwnerReference{owner},
			},
			Type: corev1.SecretTypeOpaque,
			Data: data,
		}
		createdObj, err := clientset.CoreV1().Secrets(namespace).Create(ctx, secret, metav1.CreateOptions{})
		if err != nil {
			if k8serrors.IsAlreadyExists(err) {
				return &sealedSecretTakenError{name: name, err: err}
			}
			return fmt.Errorf("failed to create %s secret: %w", resourceType, err)
		}
		created = append(created, createdSecret{name: createdObj.Name, uid: createdObj.UID})
		return nil
	}

	if refs.secretRef != "" {
		data, err := buildSealedRegistrySecretData(req.RegistryCredentials)
		if err != nil {
			return created, err
		}
		if err := create(refs.secretRef, "registry-auth", data); err != nil {
			return created, err
		}
	}
	if refs.keySecretRef != "" && refs.keySecretRef != req.KeySecretRef {
		if err := create(refs.keySecretRef, "seal-key", map[string][]byte{
			"private-key": []byte(req.KeyContent),
		}); err != nil {
			return created, err
		}
	}
	if refs.keyPasswordSecretRef != "" && refs.keyPasswordSecretRef != req.KeyPasswordSecretRef {
		if err := create(refs.keyPasswordSecretRef, "seal-key-password", map[string][]byte{
			"password": []byte(req.KeyPassword),
		}); err != nil {
			return created, err
		}
	}
	return created, nil
}

func buildSealedRegistrySecretData(creds *buildcontract.RegistryCredentials) (map[string][]byte, error) {
	secretData := make(map[string][]byte)

	switch creds.AuthType {
	case authTypeUsernamePassword:
		if creds.RegistryURL == "" || creds.Username == "" || creds.Password == "" {
			return nil, fmt.Errorf("registry URL, username, and password are required for username-password authentication")
		}
		secretData["REGISTRY_URL"] = []byte(creds.RegistryURL)
		secretData["REGISTRY_USERNAME"] = []byte(creds.Username)
		secretData["REGISTRY_PASSWORD"] = []byte(creds.Password)

		auth := base64.StdEncoding.EncodeToString([]byte(creds.Username + ":" + creds.Password))
		dockerConfig, err := json.Marshal(map[string]any{
			"auths": map[string]any{
				creds.RegistryURL: map[string]string{
					"auth": auth,
				},
			},
		})
		if err != nil {
			return nil, fmt.Errorf("failed to create docker config: %w", err)
		}
		secretData[".dockerconfigjson"] = dockerConfig
	case authTypeToken:
		if creds.RegistryURL == "" || creds.Token == "" {
			return nil, fmt.Errorf("registry URL and token are required for token authentication")
		}
		secretData["REGISTRY_URL"] = []byte(creds.RegistryURL)
		secretData["REGISTRY_TOKEN"] = []byte(creds.Token)
	case authTypeDockerConfig:
		if creds.DockerConfig == "" {
			return nil, fmt.Errorf("docker config is required for docker-config authentication")
		}
		secretData["REGISTRY_AUTH_FILE_CONTENT"] = []byte(creds.DockerConfig)
		secretData[".dockerconfigjson"] = []byte(creds.DockerConfig)
	default:
		return nil, fmt.Errorf("unsupported authentication type: %s", creds.AuthType)
	}

	return secretData, nil
}

// cleanupSealedSecrets removes the transient Secrets this request created, and
// only those: a name that already existed (another job's Secret, or a caller's
// own) was never added to created, so it is left alone. The delete is pinned to
// the UID we created, so a Secret deleted and replaced meanwhile is not removed
// either.
func cleanupSealedSecrets(ctx context.Context, clientset kubernetes.Interface, namespace string, created []createdSecret) {
	for _, secret := range created {
		uid := secret.uid
		_ = clientset.CoreV1().Secrets(namespace).Delete(ctx, secret.name,
			metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &uid}})
	}
}
