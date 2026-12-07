/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package e2e

import (
	"fmt"
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2" //nolint:revive // Dot import is standard for Ginkgo
	. "github.com/onsi/gomega"    //nolint:revive // Dot import is standard for Gomega

	utils "github.com/centos-automotive-suite/automotive-dev-operator/test/utils"
)

// orphanedClusterObjects are the cluster-scoped objects the operator creates
// for namespace ns, named as the operator names them.
func orphanedClusterObjects(ns string) []string {
	return []string{
		"validatingadmissionpolicybindings.admissionregistration.k8s.io/ado-build-pod-patch-" + ns,
		"validatingadmissionpolicies.admissionregistration.k8s.io/ado-build-pod-patch-" + ns,
		"validatingadmissionpolicybindings.admissionregistration.k8s.io/ado-workload-accounts-" + ns,
		"validatingadmissionpolicies.admissionregistration.k8s.io/ado-workload-accounts-" + ns,
		"clusterrolebindings.rbac.authorization.k8s.io/ado-metrics-reader-" + ns,
	}
}

// orphanedPolicyManifest is an admission policy and its binding named like one
// the operator creates for namespace ns. It admits everything.
func orphanedPolicyManifest(name, ns string) string {
	return fmt.Sprintf(`---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: %[1]s
spec:
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE"]
      resources: ["configmaps"]
  validations:
  - expression: "true"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: %[1]s
spec:
  policyName: %[1]s
  validationActions: ["Deny"]
  matchResources:
    namespaceSelector:
      matchLabels:
        kubernetes.io/metadata.name: %[2]s
`, name, ns)
}

// createOrphanedNamespace applies what a namespace looks like once its operator
// is gone: an OperatorConfig and a CatalogImage that carry the finalizers
// earlier operator versions added, and the cluster-scoped objects the operator
// created for the namespace. The deployed operator only watches its own
// namespace, so no controller removes any of them.
func createOrphanedNamespace() string {
	const (
		operatorConfigName = "config"
		catalogImageName   = "orphan"
	)

	suffix, err := utils.GenerateRandomString(6)
	Expect(err).NotTo(HaveOccurred())
	ns := "e2e-test-orphan-" + suffix

	// Registered before apply so a rejected manifest cannot leak anything.
	DeferCleanup(func() {
		for _, obj := range []string{
			"operatorconfigs.automotive.sdv.cloud.redhat.com/" + operatorConfigName,
			"catalogimages.automotive.sdv.cloud.redhat.com/" + catalogImageName,
		} {
			_, _ = utils.Run(exec.Command(
				"kubectl", "patch", obj,
				"-n", ns,
				"--type=merge",
				"-p", `{"metadata":{"finalizers":[]}}`,
			))
		}
		_, _ = utils.Run(exec.Command(
			"kubectl", "delete", "ns", ns,
			"--ignore-not-found=true",
			"--wait=false",
		))
		_, _ = utils.Run(exec.Command("kubectl",
			append([]string{"delete", "--ignore-not-found=true"}, orphanedClusterObjects(ns)...)...))
	})

	manifest := fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
---
apiVersion: automotive.sdv.cloud.redhat.com/v1alpha1
kind: OperatorConfig
metadata:
  name: %[2]s
  namespace: %[1]s
  finalizers:
    - operatorconfig.automotive.sdv.cloud.redhat.com/finalizer
spec: {}
---
apiVersion: automotive.sdv.cloud.redhat.com/v1alpha1
kind: CatalogImage
metadata:
  name: %[3]s
  namespace: %[1]s
  finalizers:
    - catalogimage.automotive.sdv.cloud.redhat.com/finalizer
spec:
  registryUrl: registry.access.redhat.com/ubi9/ubi-micro:latest
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ado-metrics-reader-%[1]s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: ado-metrics-reader
`, ns, operatorConfigName, catalogImageName) +
		orphanedPolicyManifest("ado-build-pod-patch-"+ns, ns) +
		orphanedPolicyManifest("ado-workload-accounts-"+ns, ns)

	cmd := exec.Command("kubectl", "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	_, err = utils.Run(cmd)
	Expect(err).NotTo(HaveOccurred())

	return ns
}

var _ = Describe("E2E namespace cleanup", Label("smoke"), Ordered, func() {
	BeforeAll(func() {
		ensureOperatorDeployed()
	})

	It("frees a namespace no controller will clean up, and deletes the cluster objects the operator made for it", func() {
		ns := createOrphanedNamespace()

		// Well under the 60s a blocking namespace delete took before the first
		// strip, which an interrupted AfterSuite never reached.
		started := time.Now()
		utils.CleanupNamespace(ns)
		Expect(time.Since(started)).To(BeNumerically("<", 45*time.Second))

		output, err := utils.Run(exec.Command("kubectl",
			append([]string{"get", "--ignore-not-found", "-o", "name"}, orphanedClusterObjects(ns)...)...))
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.TrimSpace(string(output))).To(BeEmpty(), "left behind after the namespace was deleted")
	})

	// CleanupNamespace removes finalizers itself, so the spec above passes even
	// if the controllers add them again. Namespace deletion removes the
	// operator's pods first, so a finalizer they add keeps the namespace in
	// Terminating.
	It("reconciles the OperatorConfig and a CatalogImage without adding a finalizer", func() {
		const catalogImageName = "e2e-no-finalizer"
		DeferCleanup(func() {
			_, _ = utils.Run(exec.Command("kubectl", "delete",
				"catalogimages.automotive.sdv.cloud.redhat.com", catalogImageName,
				"-n", testNamespace, "--ignore-not-found=true"))
		})

		cmd := exec.Command("kubectl", "apply", "-f", "-")
		cmd.Stdin = strings.NewReader(fmt.Sprintf(`apiVersion: automotive.sdv.cloud.redhat.com/v1alpha1
kind: CatalogImage
metadata:
  name: %s
  namespace: %s
spec:
  registryUrl: registry.access.redhat.com/ubi9/ubi-micro:latest
`, catalogImageName, testNamespace))
		_, err := utils.Run(cmd)
		Expect(err).NotTo(HaveOccurred())

		for _, obj := range []string{
			"operatorconfigs.automotive.sdv.cloud.redhat.com/config",
			"catalogimages.automotive.sdv.cloud.redhat.com/" + catalogImageName,
		} {
			// Earlier versions added the finalizer before the first status write.
			By("waiting for the controller to set the status of " + obj)
			Eventually(func() (string, error) {
				output, err := utils.Run(exec.Command("kubectl", "get", obj,
					"-n", testNamespace, "-o", "jsonpath={.status.phase}"))
				return strings.TrimSpace(string(output)), err
			}, 2*time.Minute, 5*time.Second).ShouldNot(BeEmpty())

			output, err := utils.Run(exec.Command("kubectl", "get", obj,
				"-n", testNamespace, "-o", "jsonpath={.metadata.finalizers}"))
			Expect(err).NotTo(HaveOccurred())
			Expect(strings.TrimSpace(string(output))).To(BeEmpty(), "%s has finalizers", obj)
		}
	})
})
