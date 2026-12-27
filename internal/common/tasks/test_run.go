package tasks

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path"
	"time"

	api "github.com/centos-automotive-suite/automotive-dev-operator/api/v1alpha1"
	"github.com/tektoncd/pipeline/pkg/apis/pipeline/pod"
	tektonv1 "github.com/tektoncd/pipeline/pkg/apis/pipeline/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

//go:embed scripts/test_run.py
var testRunScript string

// Steps of a TestRun's pod, in the order they run.
const (
	TestRunStepClone = "clone"
	TestRunStepLease = "lease"
	TestRunStepFlash = "flash"
	TestRunStepBoot  = "boot"
	TestRunStepSuite = "suite"
)

// Results of a TestRun's TaskRun.
const (
	// TestRunResultFailure says how the image misbehaved.
	TestRunResultFailure = "failure"
	// TestRunResultError says why the run could not judge the image.
	TestRunResultError       = "error"
	TestRunResultExporter    = "exporter"
	TestRunResultBootMillis  = "boot-millis"
	TestRunResultSuiteCommit = "suite-commit"
)

const (
	testRunSuiteVolume = "suite"
	testRunSuitePath   = "/workspace/suite"
	// testRunCheckoutPath is where clone_git_source.sh leaves the repository.
	testRunCheckoutPath = testRunSuitePath + "/.caib-source/repository"

	// testRunOverhead is the time a run gets beyond the limits of its steps, for
	// pulling images, cloning the suite and connecting to the board.
	testRunOverhead = 30 * time.Minute
)

// TestRunPlan is a TestRun with everything its pod needs looked up.
type TestRunPlan struct {
	Spec api.TestRunSpec
	// LeaseID is the lease the run uses. The run creates it unless its spec names one.
	LeaseID   string
	LeaseTags string
	Selector  string
	// FlashCmd is empty for flash_image.sh's default.
	FlashCmd    string
	Boot        api.BootCheckConfig
	BoardWait   time.Duration
	RunnerImage string
}

// testRunConfig is what test_run.py reads from TEST_RUN_CONFIG.
type testRunConfig struct {
	LeaseID          string `json:"leaseId"`
	CreateLease      bool   `json:"createLease"`
	Selector         string `json:"selector"`
	LeaseDuration    string `json:"leaseDuration"`
	LeaseTags        string `json:"leaseTags"`
	BoardWaitSeconds int64  `json:"boardWaitSeconds"`

	ReadyPattern       string `json:"readyPattern"`
	BootTimeoutSeconds int32  `json:"bootTimeoutSeconds"`
	PowerDriver        string `json:"powerDriver"`
	ConsoleDriver      string `json:"consoleDriver"`

	SuiteCommand        []string `json:"suiteCommand"`
	SuiteDirectory      string   `json:"suiteDirectory"`
	SuiteTimeoutSeconds int32    `json:"suiteTimeoutSeconds"`
	ImageRef            string   `json:"imageRef"`
	Target              string   `json:"target"`
}

func (p TestRunPlan) config() testRunConfig {
	config := testRunConfig{
		LeaseID:            p.LeaseID,
		CreateLease:        p.Spec.Jumpstarter.LeaseName == "",
		Selector:           p.Selector,
		LeaseDuration:      p.Spec.Jumpstarter.LeaseDuration,
		LeaseTags:          p.LeaseTags,
		BoardWaitSeconds:   int64(p.BoardWait.Seconds()),
		ReadyPattern:       p.Boot.ReadyPattern,
		BootTimeoutSeconds: p.Boot.BootTimeoutSeconds,
		PowerDriver:        p.Boot.PowerDriver,
		ConsoleDriver:      p.Boot.ConsoleDriver,
		ImageRef:           p.Spec.Image.Ref,
		Target:             p.Spec.Target,
	}
	if suite := p.Spec.Suite; suite != nil {
		config.SuiteCommand = suite.Command
		config.SuiteTimeoutSeconds = p.Spec.TimeoutMinutes * 60
		config.SuiteDirectory = testRunSuitePath
		if suite.Git != nil {
			config.SuiteDirectory = path.Join(testRunCheckoutPath, suite.Git.Path)
		}
	}
	return config
}

// step returns a step that runs one of test_run.py's STEPS.
func (p TestRunPlan) step(name string) tektonv1.Step {
	config, err := json.Marshal(p.config())
	if err != nil {
		panic(fmt.Sprintf("encoding a TestRun's configuration: %v", err))
	}
	return tektonv1.Step{
		Name:   name,
		Image:  p.RunnerImage,
		Script: testRunScript,
		Args:   []string{name},
		Env: []corev1.EnvVar{
			// Encoded, because Tekton and Kubernetes would both expand $(...) in a
			// suite's command, and Kubernetes turns $$ into $.
			{Name: "TEST_RUN_CONFIG", Value: base64.StdEncoding.EncodeToString(config)},
			{Name: "JMP_CLIENT_CONFIG", Value: "/workspace/jumpstarter-client/client.yaml"},
		},
	}
}

// GenerateTestRunTaskRunSpec returns the TaskRun that carries out a TestRun:
// fetch the suite, lease a board, flash it, check that it boots and run the
// suite. Steps the run does not need are left out. A step that fails stops the
// run, so the TaskRun succeeds only if the image passed.
//
// It leaves the lease alone: GenerateTestRunReleaseSpec's TaskRun releases it,
// which also works when this one was killed.
func GenerateTestRunTaskRunSpec(plan TestRunPlan, buildConfig *BuildConfig) tektonv1.TaskRunSpec {
	task := GenerateFlashTask("", buildConfig).Spec
	flash := task.Steps[0]
	suite := plan.Spec.Suite
	timeout := plan.BoardWait + time.Duration(plan.Boot.BootTimeoutSeconds)*time.Second + testRunOverhead

	task.Steps = nil
	if suite != nil && suite.Git != nil {
		task.Steps = append(task.Steps, testRunCloneStep(suite.Git, buildConfig))
		task.Volumes = append(task.Volumes, corev1.Volume{Name: "source-ca", VolumeSource: trustedCABundleVolumeSource(buildConfig)})
		task.Workspaces = append(task.Workspaces, tektonv1.WorkspaceDeclaration{Name: "git-auth", Optional: true, MountPath: "/git-auth", ReadOnly: true})
	}
	task.Steps = append(task.Steps, plan.step(TestRunStepLease))
	if !plan.Spec.SkipFlash {
		flash.Env = append(flash.Env, corev1.EnvVar{Name: "RESULTS_ERROR_PATH", Value: "$(results." + TestRunResultError + ".path)"})
		task.Steps = append(task.Steps, flash)
		timeout += flash.Timeout.Duration
	}
	task.Steps = append(task.Steps, plan.step(TestRunStepBoot))
	if suite != nil {
		step := plan.step(TestRunStepSuite)
		step.VolumeMounts = []corev1.VolumeMount{{Name: testRunSuiteVolume, MountPath: testRunSuitePath}}
		task.Steps = append(task.Steps, step)
		task.Volumes = append(task.Volumes, corev1.Volume{Name: testRunSuiteVolume, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}})
		timeout += time.Duration(plan.Spec.TimeoutMinutes) * time.Minute
	}
	for _, name := range []string{TestRunResultFailure, TestRunResultError, TestRunResultExporter, TestRunResultBootMillis, TestRunResultSuiteCommit} {
		task.Results = append(task.Results, tektonv1.TaskResult{Name: name, Type: tektonv1.ResultsTypeString})
	}

	workspaces := []tektonv1.WorkspaceBinding{secretWorkspace("jumpstarter-client", plan.Spec.Jumpstarter.ClientConfigSecretRef)}
	if plan.Spec.Image.PullSecretRef != "" {
		workspaces = append(workspaces, secretWorkspace("flash-oci-auth", plan.Spec.Image.PullSecretRef))
	}
	if suite != nil && suite.Git != nil && suite.Git.CredentialsSecretRef != "" {
		workspaces = append(workspaces, secretWorkspace("git-auth", suite.Git.CredentialsSecretRef))
	}

	return tektonv1.TaskRunSpec{
		ServiceAccountName: api.BuildServiceAccountName,
		PodTemplate:        testRunPodTemplate(),
		TaskSpec:           &task,
		Timeout:            &metav1.Duration{Duration: timeout},
		Workspaces:         workspaces,
		// The flash step's parameters. The lease exists by then, so it needs none
		// of those for creating one.
		Params: tektonv1.Params{
			testRunParam("image-ref", plan.Spec.Image.Ref),
			testRunParam("exporter-selector", plan.Selector),
			testRunParam("flash-cmd", plan.FlashCmd),
			testRunParam("lease-name", plan.LeaseID),
			testRunParam("jumpstarter-image", plan.RunnerImage),
		},
	}
}

// GenerateTestRunReleaseSpec returns the TaskRun that ends the lease a TestRun created.
func GenerateTestRunReleaseSpec(plan TestRunPlan) tektonv1.TaskRunSpec {
	return tektonv1.TaskRunSpec{
		ServiceAccountName: api.BuildServiceAccountName,
		PodTemplate:        testRunPodTemplate(),
		TaskSpec: &tektonv1.TaskSpec{
			Workspaces: []tektonv1.WorkspaceDeclaration{{Name: "jumpstarter-client", MountPath: "/workspace/jumpstarter-client"}},
			Steps:      []tektonv1.Step{plan.step("release")},
			Results:    []tektonv1.TaskResult{{Name: TestRunResultError, Type: tektonv1.ResultsTypeString}},
		},
		Retries:    3,
		Timeout:    &metav1.Duration{Duration: 10 * time.Minute},
		Workspaces: []tektonv1.WorkspaceBinding{secretWorkspace("jumpstarter-client", plan.Spec.Jumpstarter.ClientConfigSecretRef)},
	}
}

// testRunPodTemplate keeps the Kubernetes API token out of the pod. The
// controller follows a run by its steps, so flash_image.sh's progress updates,
// which need the token and are skipped without it, are not missed.
func testRunPodTemplate() *pod.Template {
	return &pod.Template{AutomountServiceAccountToken: new(false)}
}

func testRunCloneStep(git *api.TestSuiteGit, buildConfig *BuildConfig) tektonv1.Step {
	return tektonv1.Step{
		Name:  TestRunStepClone,
		Image: buildConfig.GitCloneImage,
		// The runner image may run as another user than the clone image, and a
		// suite may write to its directory.
		Script: CloneGitSourceScript + "chmod -R a+rwX .\ncp ../commit \"$SUITE_COMMIT_RESULT\"\n",
		Env: []corev1.EnvVar{
			{Name: "SOURCE_URL", Value: git.URL},
			{Name: "SOURCE_REVISION", Value: git.Revision},
			{Name: "SOURCE_WORKSPACE", Value: testRunSuitePath},
			{Name: "SUITE_COMMIT_RESULT", Value: "$(results." + TestRunResultSuiteCommit + ".path)"},
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: testRunSuiteVolume, MountPath: testRunSuitePath},
			{Name: "source-ca", MountPath: "/source-ca", ReadOnly: true},
		},
	}
}

func testRunParam(name, value string) tektonv1.Param {
	return tektonv1.Param{Name: name, Value: tektonv1.ParamValue{Type: tektonv1.ParamTypeString, StringVal: value}}
}

func secretWorkspace(name, secret string) tektonv1.WorkspaceBinding {
	return tektonv1.WorkspaceBinding{Name: name, Secret: &corev1.SecretVolumeSource{SecretName: secret}}
}
