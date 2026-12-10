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

// createSecondInstall creates a namespace holding what an install of the
// operator there binds to cluster objects: its metrics ClusterRoleBinding and,
// on OpenShift, its RoleBindings to the ClusterRoles every install shares.
//
// It stands in for a real second install, which make deploy cannot create: it
// gives the operator's ClusterRoleBindings fixed names, so a second deploy
// would take them over from the first. Nothing recreates these objects, so the
// specs see any change the lane's install makes to them.
func createSecondInstall() string {
	suffix, err := utils.GenerateRandomString(6)
	Expect(err).NotTo(HaveOccurred())
	ns := "e2e-test-second-install-" + suffix

	// Registered before apply so a rejected manifest cannot leak anything.
	// CleanupNamespace also deletes the metrics ClusterRoleBinding.
	DeferCleanup(func() { utils.CleanupNamespace(ns) })

	manifest := fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: ado-metrics-reader-%[1]s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: ado-metrics-reader
subjects:
- kind: ServiceAccount
  name: ado-metrics-scraper
  namespace: %[1]s
`, ns)
	if openShiftCluster {
		for _, binding := range []struct{ clusterRole, serviceAccount string }{
			{"ado-build-privileged", "ado-build"},
			{"ado-workspace-privileged", "ado-workspace"},
		} {
			manifest += fmt.Sprintf(`---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: %[2]s
  namespace: %[1]s
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: %[2]s
subjects:
- kind: ServiceAccount
  name: %[3]s
  namespace: %[1]s
`, ns, binding.clusterRole, binding.serviceAccount)
		}
	}

	cmd := exec.Command("kubectl", "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(manifest)
	_, err = utils.Run(cmd)
	Expect(err).NotTo(HaveOccurred())

	return ns
}

// patchLaneOperatorConfig merge-patches the lane's OperatorConfig.
func patchLaneOperatorConfig(patch string) {
	_, err := utils.Run(exec.Command("kubectl", "patch",
		"operatorconfigs.automotive.sdv.cloud.redhat.com", "config",
		"-n", testNamespace, "--type=merge", "-p", patch))
	ExpectWithOffset(1, err).NotTo(HaveOccurred())
}

// bindingSubjectNamespaces returns the namespaces of the subjects of
// ClusterRoleBinding name, or none if it does not exist.
func bindingSubjectNamespaces(name string) ([]string, error) {
	output, err := utils.Run(exec.Command("kubectl", "get",
		"clusterrolebindings.rbac.authorization.k8s.io", name,
		"--ignore-not-found", "-o", "jsonpath={.subjects[*].namespace}"))
	return strings.Fields(string(output)), err
}

// waitForOSBuildsDeployed waits until the lane's OperatorConfig reports
// osBuildsDeployed as want, which it does once the reconcile that deploys or
// cleans up OS builds has finished.
func waitForOSBuildsDeployed(want bool) {
	EventuallyWithOffset(1, func() (bool, error) {
		output, err := utils.Run(exec.Command("kubectl", "get",
			"operatorconfigs.automotive.sdv.cloud.redhat.com", "config",
			"-n", testNamespace, "-o", "jsonpath={.status.osBuildsDeployed}"))
		// false is omitted from the status (omitempty), so it reads as "".
		return strings.TrimSpace(string(output)) == statusTrue, err
	}, 3*time.Minute, 5*time.Second).Should(Equal(want))
}

var _ = Describe("Two installs in one cluster", Label("operator"), Ordered, func() {
	var secondNamespace string

	BeforeAll(func() {
		ensureOperatorDeployed()
		secondNamespace = createSecondInstall()
	})

	It("gives each install its own metrics binding, and removes only its own", func() {
		laneBinding := "ado-metrics-reader-" + testNamespace
		secondBinding := "ado-metrics-reader-" + secondNamespace

		output, err := utils.Run(exec.Command("kubectl", "get",
			"operatorconfigs.automotive.sdv.cloud.redhat.com", "config",
			"-n", testNamespace, "-o", "jsonpath={.spec.monitoring}"))
		Expect(err).NotTo(HaveOccurred())
		original := strings.TrimSpace(string(output))
		DeferCleanup(func() {
			By("restoring the lane's monitoring settings")
			patchLaneOperatorConfig(`{"spec":{"monitoring":null}}`)
			if original != "" {
				patchLaneOperatorConfig(`{"spec":{"monitoring":` + original + `}}`)
			}
		})

		By("turning monitoring on in the lane's install")
		patchLaneOperatorConfig(`{"spec":{"monitoring":{"enabled":true}}}`)
		Eventually(bindingSubjectNamespaces).WithArguments(laneBinding).
			WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).
			Should(Equal([]string{testNamespace}))
		Expect(bindingSubjectNamespaces(secondBinding)).To(Equal([]string{secondNamespace}))
		Expect(bindingSubjectNamespaces("ado-metrics-reader")).NotTo(ContainElement(testNamespace),
			"the lane bound in the ClusterRoleBinding earlier versions shared between installs")

		By("turning monitoring off in the lane's install")
		patchLaneOperatorConfig(`{"spec":{"monitoring":{"enabled":false}}}`)
		Eventually(bindingSubjectNamespaces).WithArguments(laneBinding).
			WithTimeout(2 * time.Minute).WithPolling(5 * time.Second).
			Should(BeEmpty())
		Expect(bindingSubjectNamespaces(secondBinding)).To(Equal([]string{secondNamespace}))
	})

	It("keeps the cluster objects other installs bind to when OS builds are disabled", func() {
		if !openShiftCluster {
			Skip("the operator creates the shared ClusterRoles and SCC only on OpenShift")
		}

		DeferCleanup(func() {
			By("re-enabling OS builds in the lane's install")
			patchLaneOperatorConfig(`{"spec":{"osBuilds":{"enabled":true}}}`)
			waitForOSBuildsDeployed(true)
			repatchTasks()
		})

		By("disabling OS builds in the lane's install")
		// A status that never read true would pass the wait for false before
		// the disable is reconciled.
		waitForOSBuildsDeployed(true)
		patchLaneOperatorConfig(`{"spec":{"osBuilds":{"enabled":false}}}`)
		waitForOSBuildsDeployed(false)

		By("checking the shared ClusterRoles and SCC are kept")
		_, err := utils.Run(exec.Command("kubectl", "get", "clusterroles.rbac.authorization.k8s.io",
			"ado-build-privileged", "ado-workspace-privileged"))
		Expect(err).NotTo(HaveOccurred())
		_, err = utils.Run(exec.Command("kubectl", "get", "securitycontextconstraints.security.openshift.io",
			"ado-workspace-scc"))
		Expect(err).NotTo(HaveOccurred())

		By("checking the second install's service accounts may still use their SCCs")
		for serviceAccount, scc := range map[string]string{
			"ado-build":     "privileged",
			"ado-workspace": "ado-workspace-scc",
		} {
			// can-i exits non-zero when the answer is no.
			output, err := utils.Run(exec.Command("kubectl", "auth", "can-i", "use",
				"securitycontextconstraints.security.openshift.io/"+scc,
				"--as=system:serviceaccount:"+secondNamespace+":"+serviceAccount,
				"-n", secondNamespace))
			Expect(err).NotTo(HaveOccurred(), "%s may not use SCC %s", serviceAccount, scc)
			Expect(strings.TrimSpace(string(output))).To(HaveSuffix("yes"))
		}
	})
})
