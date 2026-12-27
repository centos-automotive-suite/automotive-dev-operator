package buildapi

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/buildcontract"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/jumpstarter"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/labels"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/registryutil"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/common/terminal"
	"github.com/centos-automotive-suite/automotive-dev-operator/internal/featuregates"
	"github.com/containers/image/v5/docker/reference"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/opencontainers/go-digest"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
)

// registerTestRunRoutes adds the TestRun routes to a group that authenticates.
func (a *APIServer) registerTestRunRoutes(tests *gin.RouterGroup) {
	tests.POST("", a.wrapHandler("create test run", a.createTestRun))
	tests.GET("", a.wrapHandler("list test runs", a.listTestRuns))
	tests.GET("/:name", a.wrapNamedHandler("get test run", a.getTestRun))
	tests.GET("/:name/logs", a.wrapNamedHandler("test run logs requested", a.streamTestRunLogs))
	tests.POST("/:name/cancel", a.wrapNamedHandler("cancel test run", a.cancelTestRun))
	tests.DELETE("/:name", a.wrapNamedHandler("delete test run", a.deleteTestRun))
}

func (a *APIServer) createTestRun(c *gin.Context) {
	var req buildcontract.TestRunRequest
	if !bindOperationRequest(c, &req) {
		return
	}
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}
	run, secrets, httpErr := a.newTestRun(c, k8sClient, req)
	if httpErr == nil {
		httpErr = submitTestRun(c.Request.Context(), k8sClient, run, secrets)
	}
	if httpErr != nil {
		c.JSON(httpErr.code, gin.H{"error": httpErr.message})
		return
	}
	writeJSON(c, http.StatusAccepted, testRunResponse(run))
}

// newTestRun returns the TestRun a request asks for and the Secrets it needs.
// Rules that the CRD has too are left to the API server.
func (a *APIServer) newTestRun(c *gin.Context, k8sClient client.Client, req buildcontract.TestRunRequest) (*api.TestRun, []*corev1.Secret, *httpError) {
	ctx, namespace, requester := c.Request.Context(), resolveNamespace(), a.resolveRequester(c)
	config, httpErr := a.testRunsConfig(ctx, k8sClient, namespace)
	if httpErr != nil {
		return nil, nil, httpErr
	}
	name := cmp.Or(req.Name, "test-"+uuid.NewString()[:8])
	if problems := validation.IsDNS1123Label(name); len(problems) > 0 {
		return nil, nil, badRequest("invalid name %q: %s", name, strings.Join(problems, "; "))
	}
	clientConfig, err := base64.StdEncoding.DecodeString(req.ClientConfig)
	if err != nil || len(clientConfig) == 0 {
		return nil, nil, badRequest("clientConfig must be a base64-encoded Jumpstarter client config")
	}
	if httpErr := validateSuite(ctx, k8sClient, namespace, requester, req.Suite); httpErr != nil {
		return nil, nil, httpErr
	}
	image, httpErr := a.resolveTestImage(c, k8sClient, namespace, req)
	if httpErr != nil {
		return nil, nil, httpErr
	}
	pullSecret, httpErr := pullSecretData(image.credentials)
	if httpErr != nil {
		return nil, nil, httpErr
	}

	if image.target == "" && req.ExporterSelector == "" {
		return nil, nil, badRequest("target or exporterSelector is required: the image does not say which target it is for")
	}
	mapping := config.Spec.Jumpstarter.TargetMapping(image.target)
	if req.LeaseName == "" && cmp.Or(req.ExporterSelector, mapping.Selector) == "" {
		return nil, nil, badRequest("the OperatorConfig has no board for target %q; set exporterSelector or leaseName", image.target)
	}
	timeoutMinutes := cmp.Or(req.TimeoutMinutes, api.DefaultTestRunTimeoutMinutes)
	limits := time.Duration(mapping.Test.WithDefaults().BootTimeoutSeconds) * time.Second
	if req.Suite != nil {
		limits += time.Duration(timeoutMinutes) * time.Minute
	}
	leaseDuration, httpErr := testRunLeaseDuration(req, config, limits)
	if httpErr != nil {
		return nil, nil, httpErr
	}

	run := &api.TestRun{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Namespace:   namespace,
			Labels:      map[string]string{labels.ManagedBy: labels.ValueBuildAPI, labels.PartOf: labels.ValueAutomotiveDev},
			Annotations: map[string]string{labels.RequestedBy: requester},
		},
		Spec: api.TestRunSpec{
			Image:  api.TestRunImage{Ref: image.ref},
			Target: image.target,
			Suite:  req.Suite,
			Jumpstarter: api.FlashSpec{
				ClientConfigSecretRef: name + "-testrun-client",
				LeaseDuration:         leaseDuration,
				LeaseName:             req.LeaseName,
				LeaseTags:             req.LeaseTags,
				ExporterSelector:      req.ExporterSelector,
				FlashCmd:              req.FlashCmd,
			},
			SkipFlash:      req.SkipFlash,
			ReleaseLease:   req.ReleaseLease,
			TimeoutMinutes: timeoutMinutes,
		},
	}
	if req.Build != "" {
		run.Annotations[labels.ImageBuildName] = req.Build
	}
	secrets := []*corev1.Secret{
		testRunSecret(run, run.Spec.Jumpstarter.ClientConfigSecretRef, "jumpstarter-client", map[string][]byte{"client.yaml": clientConfig}),
	}
	if pullSecret != nil {
		run.Spec.Image.PullSecretRef = name + "-testrun-pull"
		secrets = append(secrets, testRunSecret(run, run.Spec.Image.PullSecretRef, "flash-oci-auth", pullSecret))
	}
	return run, secrets, nil
}

func badRequest(format string, args ...any) *httpError {
	return &httpError{code: http.StatusBadRequest, message: fmt.Sprintf(format, args...)}
}

// testRunsConfig returns the OperatorConfig if its TestRuns feature gate is on.
// The gate matters only to new runs: existing ones finish and stay readable.
func (a *APIServer) testRunsConfig(ctx context.Context, k8sClient client.Client, namespace string) (*api.OperatorConfig, *httpError) {
	config, err := a.deps.loadOperatorConfig(ctx, k8sClient, namespace)
	if client.IgnoreNotFound(err) != nil {
		return nil, &httpError{code: http.StatusInternalServerError, message: fmt.Sprintf("failed to read OperatorConfig: %v", err)}
	}
	if err != nil || !featuregates.NewFromConfig(&config.Spec).Enabled(featuregates.TestRuns) {
		return nil, badRequest("test runs are disabled: the OperatorConfig's TestRuns feature gate is off")
	}
	return config, nil
}

func validateSuite(ctx context.Context, k8sClient client.Client, namespace, requester string, suite *api.TestSuite) *httpError {
	if err := api.ValidateTestSuite(suite); err != nil {
		return badRequest("%v", err)
	}
	if suite == nil || suite.Git == nil {
		return nil
	}
	return validateGitCredentials(ctx, k8sClient, namespace, requester,
		&api.GitSource{URL: suite.Git.URL, CredentialsSecretRef: suite.Git.CredentialsSecretRef})
}

// testImage is the image a request names.
type testImage struct {
	ref         string
	target      string
	credentials *buildcontract.RegistryCredentials
}

// resolveTestImage finds the image a request names, pins it to a digest and
// finds out which target it is for if the request names no board.
func (a *APIServer) resolveTestImage(c *gin.Context, k8sClient client.Client, namespace string, req buildcontract.TestRunRequest) (testImage, *httpError) {
	ctx := c.Request.Context()
	sources := slices.DeleteFunc([]string{req.ImageRef, req.CatalogImage, req.Build}, func(source string) bool { return source == "" })
	if len(sources) != 1 {
		return testImage{}, badRequest("exactly one of imageRef, catalogImage and build is required")
	}
	image := testImage{ref: req.ImageRef, target: req.Target, credentials: req.RegistryCredentials}
	var httpErr *httpError
	switch {
	case req.CatalogImage != "":
		image.ref, httpErr = resolveFlashImageFromCatalog(ctx, k8sClient, namespace, req.CatalogImage)
	case req.Build != "":
		image, httpErr = a.builtTestImage(c, k8sClient, namespace, req)
	}
	if httpErr != nil {
		return testImage{}, httpErr
	}
	if image.ref, httpErr = a.pinImage(ctx, image.ref, image.credentials); httpErr != nil {
		return testImage{}, httpErr
	}
	if image.target == "" && req.ExporterSelector == "" {
		image.target = resolveTargetFromImage(ctx, image.ref, image.credentials)
	}
	return image, nil
}

// builtTestImage returns the disk image of one of the requester's builds.
func (a *APIServer) builtTestImage(c *gin.Context, k8sClient client.Client, namespace string, req buildcontract.TestRunRequest) (testImage, *httpError) {
	ctx := c.Request.Context()
	build := &api.ImageBuild{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: req.Build}, build); err != nil {
		if k8serrors.IsNotFound(err) {
			return testImage{}, &httpError{code: http.StatusNotFound, message: fmt.Sprintf("build %q not found", req.Build)}
		}
		return testImage{}, &httpError{code: http.StatusInternalServerError, message: fmt.Sprintf("failed to read build: %v", err)}
	}
	if build.Annotations[labels.RequestedBy] != a.resolveRequester(c) {
		return testImage{}, &httpError{code: http.StatusForbidden, message: "you can only test your own builds"}
	}
	artifacts := storedArtifacts(build)
	disk := slices.IndexFunc(artifacts, func(artifact buildcontract.ArtifactStatus) bool {
		return artifact.Kind == string(buildcontract.ModeDisk)
	})
	if disk < 0 {
		return testImage{}, badRequest("build %q has no disk image to test (phase: %s)", req.Build, build.Status.Phase)
	}
	image := testImage{
		ref:         registryutil.PinDigest(artifacts[disk].URL, artifacts[disk].Digest),
		target:      cmp.Or(req.Target, build.Spec.GetTarget()),
		credentials: req.RegistryCredentials,
	}
	if !strings.HasPrefix(image.ref, defaultInternalRegistryURL+"/") {
		return image, nil
	}
	// Boards are outside the cluster: they pull through the registry's route.
	route, err := getExternalRegistryRoute(ctx, k8sClient, namespace)
	if err != nil {
		return testImage{}, badRequest("%v", err)
	}
	token, _, err := a.mintRegistryToken(ctx, c, namespace, a.resolveTokenLifetime(ctx, k8sClient, namespace))
	if err != nil {
		return testImage{}, &httpError{code: http.StatusInternalServerError, message: fmt.Sprintf("failed to mint registry token: %v", err)}
	}
	image.ref = translateToExternalURL(image.ref, route)
	image.credentials = &buildcontract.RegistryCredentials{
		Enabled: true, AuthType: authTypeUsernamePassword, Username: "serviceaccount", Password: token,
	}
	return image, nil
}

// pinImage returns the repository and digest of an image reference. It asks the
// registry for the digest if the reference has none.
func (a *APIServer) pinImage(ctx context.Context, ref string, credentials *buildcontract.RegistryCredentials) (string, *httpError) {
	named, err := reference.ParseNormalizedNamed(ref)
	if err != nil {
		return "", badRequest("invalid imageRef %q: %v", ref, err)
	}
	var imageDigest digest.Digest
	if canonical, ok := named.(reference.Canonical); ok {
		imageDigest = canonical.Digest()
	} else {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		resolved, err := a.deps.imageDigest(ctx, named.String(), systemContextFromCredentials(credentials))
		if err != nil {
			return "", badRequest("cannot find the digest of %s: %v", ref, err)
		}
		imageDigest = digest.Digest(resolved)
	}
	pinned, err := reference.WithDigest(reference.TrimNamed(named), imageDigest)
	if err != nil {
		return "", badRequest("cannot pin %s to %q: %v", ref, imageDigest, err)
	}
	return pinned.String(), nil
}

// testRunLeaseDuration returns how long to lease a board for, empty when the
// request brings its own lease. limits is how long the boot check and the suite
// may take. A lease that is shorter would end the run without a verdict.
func testRunLeaseDuration(req buildcontract.TestRunRequest, config *api.OperatorConfig, limits time.Duration) (string, *httpError) {
	if req.LeaseName != "" {
		if req.LeaseDuration != "" {
			return "", badRequest("leaseName and leaseDuration are mutually exclusive")
		}
		return "", nil
	}
	if req.LeaseDuration == "" {
		// The default is long enough to flash a board. The rest comes on top.
		flash, err := jumpstarter.ParseLeaseDuration(config.Spec.Jumpstarter.GetDefaultLeaseDuration())
		if err != nil {
			return "", &httpError{code: http.StatusInternalServerError, message: fmt.Sprintf("the OperatorConfig's jumpstarter.defaultLeaseDuration: %v", err)}
		}
		return jumpstarter.FormatLeaseDuration(flash + limits), nil
	}
	lease, err := jumpstarter.ParseLeaseDuration(req.LeaseDuration)
	if err != nil {
		return "", badRequest("%v", err)
	}
	if lease < limits {
		return "", badRequest("leaseDuration %s is too short: the boot check and the suite may take %s, and flashing comes on top",
			req.LeaseDuration, jumpstarter.FormatLeaseDuration(limits))
	}
	return req.LeaseDuration, nil
}

func testRunSecret(run *api.TestRun, name, resourceType string, data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: run.Namespace,
			Labels: map[string]string{
				labels.ManagedBy:    labels.ValueBuildAPI,
				labels.PartOf:       labels.ValueAutomotiveDev,
				labels.TestRun:      run.Name,
				labels.ResourceType: resourceType,
			},
		},
		Data: data,
	}
}

// submitTestRun creates a run and then its Secrets, so that each Secret has an
// owner from the start. The run's pod waits for them. A run that cannot have
// them is withdrawn.
func submitTestRun(ctx context.Context, k8sClient client.Client, run *api.TestRun, secrets []*corev1.Secret) *httpError {
	if err := k8sClient.Create(ctx, run); err != nil {
		switch {
		case k8serrors.IsAlreadyExists(err):
			return &httpError{code: http.StatusConflict, message: fmt.Sprintf("test run %q already exists", run.Name)}
		case k8serrors.IsInvalid(err):
			return badRequest("%v", err)
		default:
			return &httpError{code: http.StatusInternalServerError, message: fmt.Sprintf("failed to create test run: %v", err)}
		}
	}
	for _, secret := range secrets {
		err := controllerutil.SetOwnerReference(run, secret, k8sClient.Scheme())
		if err == nil {
			err = k8sClient.Create(ctx, secret)
		}
		if err != nil {
			err = errors.Join(err, k8sClient.Delete(context.WithoutCancel(ctx), run))
			return &httpError{code: http.StatusInternalServerError, message: fmt.Sprintf("failed to create the test run's Secrets: %v", err)}
		}
	}
	return nil
}

func testRunResponse(run *api.TestRun) buildcontract.TestRun {
	lease := run.Status.Lease
	if run.Status.Phase.Finished() && run.MustReleaseLease() {
		// The controller records the verdict first. Do not call the board kept
		// in the meantime.
		lease = &api.TestRunLease{ID: lease.ID, State: api.TestRunLeaseReleasing}
	}
	timestamp := func(t *metav1.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	return buildcontract.TestRun{
		Name:           run.Name,
		Phase:          cmp.Or(run.Status.Phase, api.TestRunPending),
		Message:        run.Status.Message,
		RequestedBy:    run.Annotations[labels.RequestedBy],
		Image:          run.Spec.Image.Ref,
		Build:          run.Annotations[labels.ImageBuildName],
		Target:         run.Spec.Target,
		SkipFlash:      run.Spec.SkipFlash,
		Suite:          run.Spec.Suite,
		Steps:          run.Status.Steps,
		Exporter:       run.Status.Exporter,
		Lease:          lease,
		SuiteCommit:    run.Status.SuiteCommit,
		Measurements:   run.Status.Measurements,
		TaskRunName:    run.Status.TaskRunName,
		CreatedAt:      timestamp(&run.CreationTimestamp),
		StartTime:      timestamp(run.Status.StartTime),
		CompletionTime: timestamp(run.Status.CompletionTime),
	}
}

func (a *APIServer) listTestRuns(c *gin.Context) {
	allUsers, ok := allUsersOrFail(c)
	if !ok {
		return
	}
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}
	runs := &api.TestRunList{}
	if err := k8sClient.List(c.Request.Context(), runs, client.InNamespace(resolveNamespace())); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to list test runs: %v", err)})
		return
	}
	requester, build, digest, target := a.resolveRequester(c), c.Query("build"), c.Query("digest"), c.Query("target")
	runs.Items = slices.DeleteFunc(runs.Items, func(run api.TestRun) bool {
		return !allUsers && run.Annotations[labels.RequestedBy] != requester ||
			build != "" && run.Annotations[labels.ImageBuildName] != build ||
			digest != "" && !strings.HasSuffix(run.Spec.Image.Ref, "@"+digest) ||
			target != "" && run.Spec.Target != target
	})
	slices.SortFunc(runs.Items, func(a, b api.TestRun) int { return b.CreationTimestamp.Compare(a.CreationTimestamp.Time) })
	limit, offset := parsePagination(c)
	page := applyPagination(runs.Items, limit, offset)
	response := make([]buildcontract.TestRun, 0, len(page))
	for i := range page {
		response = append(response, testRunResponse(&page[i]))
	}
	writeJSON(c, http.StatusOK, response)
}

func (a *APIServer) getTestRun(c *gin.Context, name string) {
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}
	run := &api.TestRun{}
	if err := getResourceOrFail(c.Request.Context(), c, k8sClient, name, resolveNamespace(), run, "test run"); err != nil {
		return
	}
	writeJSON(c, http.StatusOK, testRunResponse(run))
}

// ownTestRunOrFail returns a run that the requester may change.
func (a *APIServer) ownTestRunOrFail(c *gin.Context, k8sClient client.Client, name, action string) (*api.TestRun, bool) {
	run := &api.TestRun{}
	if err := getResourceOrFail(c.Request.Context(), c, k8sClient, name, resolveNamespace(), run, "test run"); err != nil {
		return nil, false
	}
	if run.Annotations[labels.RequestedBy] != a.resolveRequester(c) {
		c.JSON(http.StatusForbidden, gin.H{"error": fmt.Sprintf("you can only %s your own test runs", action)})
		return nil, false
	}
	return run, true
}

func (a *APIServer) cancelTestRun(c *gin.Context, name string) {
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}
	run, ok := a.ownTestRunOrFail(c, k8sClient, name, "cancel")
	if !ok {
		return
	}
	if run.Status.Phase.Finished() {
		c.JSON(http.StatusConflict, gin.H{"error": fmt.Sprintf("test run has already finished (%s)", run.Status.Phase)})
		return
	}
	before := run.DeepCopy()
	metav1.SetMetaDataAnnotation(&run.ObjectMeta, terminal.CancellationAnnotation, labels.ValueTrue)
	if err := k8sClient.Patch(c.Request.Context(), run, client.MergeFrom(before)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to request cancellation: %v", err)})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("cancellation of test run %q requested", name)})
}

// deleteTestRun deletes a run that is done with its lease. Deleting it earlier
// would delete the Jumpstarter client Secret that the release needs.
func (a *APIServer) deleteTestRun(c *gin.Context, name string) {
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}
	run, ok := a.ownTestRunOrFail(c, k8sClient, name, "delete")
	if !ok {
		return
	}
	if !run.Status.Phase.Finished() {
		c.JSON(http.StatusConflict, gin.H{"error": "test run has not finished; cancel it first"})
		return
	}
	if run.MustReleaseLease() {
		c.JSON(http.StatusConflict, gin.H{"error": "test run is still releasing its board; try again shortly"})
		return
	}
	if err := k8sClient.Delete(c.Request.Context(), run); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to delete test run: %v", err)})
		return
	}
	c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("test run %q deleted", name)})
}

func (a *APIServer) streamTestRunLogs(c *gin.Context, name string) {
	follow, ok := followOrFail(c)
	if !ok {
		return
	}
	k8sClient, err := a.getK8sClientOrFail(c)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), time.Duration(a.limits.MaxLogStreamDurationMinutes)*time.Minute)
	defer cancel()
	run := &api.TestRun{}
	if err := getResourceOrFail(ctx, c, k8sClient, name, resolveNamespace(), run, "test run"); err != nil {
		return
	}
	switch {
	case run.Status.TaskRunName != "":
	case run.Status.Phase.Finished():
		c.JSON(http.StatusNotFound, gin.H{"error": "test run has no logs: it ended before it started"})
		return
	default:
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "logs not available yet"})
		return
	}
	clientset, err := a.getClientsetOrFail(c)
	if err != nil {
		return
	}
	setupLogStreamHeaders(c)
	pod, err := startedTestRunPod(ctx, c, clientset, k8sClient, run, follow)
	if err != nil {
		_, _ = fmt.Fprintf(c.Writer, "\n[Error finding the test run's pod: %v]\n", err)
	}
	hadStream := false
	if pod != nil {
		// A pod's steps start together and wait for their turn, so following them
		// one after the other misses nothing.
		for _, container := range getStepContainerNames(*pod) {
			if streamContainerLogs(ctx, c, clientset, pod.Namespace, pod.Name, container, run.Name, parseSinceTime(c.Query("since")), follow) {
				hadStream = true
			}
		}
	}
	// A stream that reached its time limit says nothing about the rest.
	if ctx.Err() == nil {
		writeLogStreamFooter(c, hadStream)
	}
}

// startedTestRunPod returns the run's pod, nil if its steps have not started.
// With wait it returns nil only once they never will.
func startedTestRunPod(ctx context.Context, c *gin.Context, clientset kubernetes.Interface, k8sClient client.Client, run *api.TestRun, wait bool) (*corev1.Pod, error) {
	for {
		pods, err := clientset.CoreV1().Pods(run.Namespace).List(ctx, metav1.ListOptions{LabelSelector: "tekton.dev/taskRun=" + run.Status.TaskRunName})
		if err != nil {
			return nil, err
		}
		if len(pods.Items) > 0 && pods.Items[0].Status.Phase != corev1.PodPending {
			return &pods.Items[0], nil
		}
		if !wait || run.Status.Phase.Finished() {
			return nil, nil
		}
		_, _ = c.Writer.Write([]byte("."))
		c.Writer.Flush()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(run), run); err != nil {
			return nil, err
		}
	}
}
