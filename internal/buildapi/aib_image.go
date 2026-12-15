package buildapi

import (
	"context"
	"fmt"
	"strings"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// resolveAIBImage returns the automotive-image-builder image for a request.
// A requested image wins. Otherwise the cluster's OperatorConfig image applies,
// and the built-in default only when no OperatorConfig exists. An OperatorConfig
// that cannot be read is an error: falling back would silently pin the default
// over the cluster's configured image.
func (a *APIServer) resolveAIBImage(ctx context.Context, k8sClient client.Client, namespace, requested string) (string, error) {
	if image := strings.TrimSpace(requested); image != "" {
		return image, nil
	}
	operatorConfig, err := a.deps.loadOperatorConfig(ctx, k8sClient, namespace)
	if err != nil {
		if k8serrors.IsNotFound(err) {
			return automotivev1alpha1.DefaultAutomotiveImageBuilderImage, nil
		}
		return "", fmt.Errorf("failed to read OperatorConfig for the AIB image: %w", err)
	}
	if operatorConfig == nil {
		return automotivev1alpha1.DefaultAutomotiveImageBuilderImage, nil
	}
	return operatorConfig.Spec.GetImages().GetAutomotiveImageBuilderImage(), nil
}
