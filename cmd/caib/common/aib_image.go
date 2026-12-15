package caibcommon

import (
	"strings"

	automotivev1alpha1 "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
)

// ResolveAIBImage returns the automotive-image-builder image the Build API will
// use: an explicit --aib-image value, else the cluster's OperatorConfig image,
// else the built-in default. caib uses it only for local manifest validation;
// requests carry the raw flag so the server, which reads OperatorConfig
// directly, makes the final choice.
func ResolveAIBImage(flagValue, operatorConfigImage string) string {
	if image := strings.TrimSpace(flagValue); image != "" {
		return image
	}
	if image := strings.TrimSpace(operatorConfigImage); image != "" {
		return image
	}
	return automotivev1alpha1.DefaultAutomotiveImageBuilderImage
}
