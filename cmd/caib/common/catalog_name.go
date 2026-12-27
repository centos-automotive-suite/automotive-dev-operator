package caibcommon

import "strings"

// IsCatalogName reports whether ref is a CatalogImage name rather than an OCI
// image reference. Kubernetes object names are RFC 1123 labels and cannot
// contain "/", while registry refs always include at least one "/" (e.g.
// quay.io/org/image:tag or localhost/image@sha256:...).
func IsCatalogName(ref string) bool {
	return !strings.Contains(ref, "/")
}
