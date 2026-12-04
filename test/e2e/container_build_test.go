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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2" //nolint:revive // Dot import is standard for Ginkgo
	. "github.com/onsi/gomega"    //nolint:revive // Dot import is standard for Gomega

	utils "github.com/centos-automotive-suite/automotive-dev-operator/test/utils"
)

const (
	containerBuildTimeout = 15 * time.Minute
	containerBuildContext = "test/config/container-build-context"
	containerBuildName    = "e2e-container-build"
	containerBuildArgName = "e2e-container-buildarg"
)

func dumpContainerBuildLogs(buildName string) {
	// Dump BuildRun paramValues to verify registries-insecure is set
	brJSON, _ := utils.Run(exec.Command("kubectl", "get", "buildruns.shipwright.io",
		"-n", testNamespace,
		"-o", "jsonpath={.items[-1].spec.build.spec.paramValues}"))
	_, _ = fmt.Fprintf(GinkgoWriter, "\n--- BuildRun paramValues for %s ---\n%s\n", buildName, string(brJSON))

	// Dump ContainerBuild spec
	cbJSON, _ := utils.Run(exec.Command("kubectl", "get", "containerbuilds.automotive.sdv.cloud.redhat.com",
		"-n", testNamespace, buildName,
		"-o", "jsonpath={.spec}"))
	_, _ = fmt.Fprintf(GinkgoWriter, "\n--- ContainerBuild spec for %s ---\n%s\n", buildName, string(cbJSON))

	pods, _ := utils.Run(exec.Command("kubectl", "get", "pods",
		"-n", testNamespace,
		"-l", "buildrun.shipwright.io/name",
		"--sort-by=.metadata.creationTimestamp",
		"-o", "jsonpath={.items[-1].metadata.name}"))
	podName := string(pods)
	if podName == "" {
		_, _ = fmt.Fprintf(GinkgoWriter, "\n--- no build pod found for %s ---\n", buildName)
		return
	}
	for _, container := range []string{"step-source-local", "step-build-and-push"} {
		logs, _ := utils.Run(exec.Command("kubectl", "logs", podName,
			"-n", testNamespace, "--container="+container))
		_, _ = fmt.Fprintf(GinkgoWriter, "\n--- %s / %s ---\n%s\n", podName, container, string(logs))
	}

	// Dump build controller logs for reconciliation debugging
	opLogs, _ := utils.Run(exec.Command("kubectl", "logs",
		"-n", testNamespace, "deployment/ado-build-controller",
		"--tail=50"))
	_, _ = fmt.Fprintf(GinkgoWriter, "\n--- build controller logs (last 50 lines) ---\n%s\n", string(opLogs))
}

// isShipwrightInstalled checks if Shipwright CRDs are present on the cluster.
func isShipwrightInstalled() bool {
	cmd := exec.Command("kubectl", "api-resources", "--api-group=shipwright.io", "--no-headers")
	out, err := utils.Run(cmd)
	return err == nil && len(out) > 0
}

func isBuildahStrategyInstalled() bool {
	_, err := utils.Run(exec.Command("kubectl", "get", "clusterbuildstrategy", "buildah"))
	return err == nil
}

func verifyContainerBuild(buildName, wantVersionLabel string) {
	phaseOut, err := utils.Run(exec.Command("kubectl", "get", "containerbuild", buildName,
		"-n", testNamespace, "-o", "jsonpath={.status.phase}"))
	Expect(err).NotTo(HaveOccurred())
	Expect(strings.TrimSpace(string(phaseOut))).To(Equal("Completed"))

	digestOut, err := utils.Run(exec.Command("kubectl", "get", "containerbuild", buildName,
		"-n", testNamespace, "-o", "jsonpath={.status.imageDigest}"))
	Expect(err).NotTo(HaveOccurred())
	imageDigest := strings.TrimSpace(string(digestOut))
	Expect(imageDigest).To(HavePrefix("sha256:"))

	// Kind's registry is the OpenShift registry hostname spoofed onto localhost.
	// OpenShift pushes to the real internal registry, which is not on this port.
	if openShiftCluster {
		return
	}

	repo := testNamespace + "/" + buildName
	var tags struct {
		Tags []string `json:"tags"`
	}
	Expect(json.Unmarshal(kindRegistryGet("/v2/"+repo+"/tags/list", ""), &tags)).To(Succeed())
	Expect(tags.Tags).To(ContainElement("latest"))

	manifest := kindRegistryGet("/v2/"+repo+"/manifests/latest",
		"application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
	sum := sha256.Sum256(manifest)
	Expect("sha256:"+hex.EncodeToString(sum[:])).To(Equal(imageDigest),
		"registry manifest of %s:latest does not match status.imageDigest", repo)

	if wantVersionLabel == "" {
		return
	}
	var parsed struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
	}
	Expect(json.Unmarshal(manifest, &parsed)).To(Succeed())
	Expect(parsed.Config.Digest).NotTo(BeEmpty(), "manifest config digest missing: %s", manifest)
	var cfg struct {
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"config"`
	}
	blob := kindRegistryGet("/v2/"+repo+"/blobs/"+parsed.Config.Digest, "")
	Expect(json.Unmarshal(blob, &cfg)).To(Succeed())
	Expect(cfg.Config.Labels["version"]).To(Equal(wantVersionLabel))
}

func kindRegistryGet(path, accept string) []byte {
	port := os.Getenv("REGISTRY_PORT")
	if port == "" {
		port = "5001"
	}
	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+path, nil)
	Expect(err).NotTo(HaveOccurred())
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	Expect(err).NotTo(HaveOccurred())
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	Expect(err).NotTo(HaveOccurred())
	Expect(resp.StatusCode).To(Equal(http.StatusOK), string(body))
	return body
}

var _ = Describe("Container Build (Shipwright)", Label("container-build"), Ordered, func() {

	BeforeAll(func() {
		Expect(isShipwrightInstalled()).To(BeTrue(),
			"container build tests require Shipwright (OpenShift Builds, or hack/e2e/setup-shipwright.sh on Kind)")
		Expect(isBuildahStrategyInstalled()).To(BeTrue(),
			"container build tests require ClusterBuildStrategy buildah")
		ensureOperatorDeployed()
		ensureRegistryConfigured()
		ensureBuildAPIAccess()
		ensureCaibCredentials()
	})

	It("should build and push to internal registry", func() {
		ctx, cancel := context.WithTimeout(context.Background(), containerBuildTimeout)
		defer cancel()
		DeferCleanup(func() {
			if CurrentSpecReport().Failed() {
				dumpContainerBuildLogs(containerBuildName)
			}
		})

		By("launching container build with --internal-registry")
		output, err := runCaibCommand(ctx,
			"container", "build",
			"--containerfile", containerBuildContext+"/Containerfile",
			"--name", containerBuildName,
			"--internal-registry",
			"--arch", arch,
			containerBuildContext,
		)

		By("verifying container build completed successfully")
		_, _ = fmt.Fprintf(GinkgoWriter, "\n--- caib container build (%s) ---\n%s\n",
			containerBuildName, string(output))
		ExpectWithOffset(1, err).NotTo(HaveOccurred(),
			fmt.Sprintf("container build failed:\n%sError: %v\n", string(output), err))
		verifyContainerBuild(containerBuildName, "")
	})

	It("should build with --build-arg", func() {
		ctx, cancel := context.WithTimeout(context.Background(), containerBuildTimeout)
		defer cancel()
		DeferCleanup(func() {
			if CurrentSpecReport().Failed() {
				dumpContainerBuildLogs(containerBuildArgName)
			}
		})

		By("launching container build with --build-arg and --internal-registry")
		output, err := runCaibCommand(ctx,
			"container", "build",
			"--containerfile", containerBuildContext+"/Containerfile",
			"--name", containerBuildArgName,
			"--internal-registry",
			"--build-arg", "VERSION=1.0-e2e",
			"--arch", arch,
			containerBuildContext,
		)

		By("verifying build-arg container build completed successfully")
		_, _ = fmt.Fprintf(GinkgoWriter, "\n--- caib container build with build-arg (%s) ---\n%s\n",
			containerBuildArgName, string(output))
		ExpectWithOffset(1, err).NotTo(HaveOccurred(),
			fmt.Sprintf("build-arg container build failed:\n%sError: %v\n", string(output), err))
		verifyContainerBuild(containerBuildArgName, "1.0-e2e")
	})
})
