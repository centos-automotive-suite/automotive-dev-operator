package tasks

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// s3Emulator is an AWS Emulator started by hack/s3-emulator.sh.
type s3Emulator struct {
	endpoint string
	keyID    string
	secret   string
	caFile   string
}

// newS3Emulator connects to the emulator named by S3_EMULATOR_ENDPOINT, and
// skips the test when it is unset so plain "go test" needs no emulator.
func newS3Emulator(t *testing.T) s3Emulator {
	t.Helper()
	endpoint := os.Getenv("S3_EMULATOR_ENDPOINT")
	if endpoint == "" {
		t.Skip("S3_EMULATOR_ENDPOINT not set; start one with hack/s3-emulator.sh")
	}
	if _, err := exec.LookPath("aws"); err != nil {
		t.Fatal("S3_EMULATOR_ENDPOINT is set but the aws CLI is not on PATH")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Port() == "" {
		t.Fatalf("S3_EMULATOR_ENDPOINT %q needs a port", endpoint)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".aws", "emulator", u.Port())

	creds, err := os.Open(filepath.Join(dir, "emulator_credentials"))
	if err != nil {
		t.Fatalf("reading emulator credentials: %v", err)
	}
	defer func() { _ = creds.Close() }()
	emu := s3Emulator{endpoint: endpoint, caFile: filepath.Join(dir, "ca.pem")}
	scanner := bufio.NewScanner(creds)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "aws_access_key_id":
			emu.keyID = strings.TrimSpace(value)
		case "aws_secret_access_key":
			emu.secret = strings.TrimSpace(value)
		}
	}
	if emu.keyID == "" || emu.secret == "" {
		t.Fatalf("no access key in %s", creds.Name())
	}
	return emu
}

// aws runs the AWS CLI against the emulator, isolated from any real AWS
// configuration on the machine.
func (e s3Emulator) aws(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("aws", append([]string{"--endpoint-url", e.endpoint}, args...)...)
	cmd.Env = append(withoutAWSEnv(os.Environ()),
		"AWS_ACCESS_KEY_ID="+e.keyID,
		"AWS_SECRET_ACCESS_KEY="+e.secret,
		"AWS_CA_BUNDLE="+e.caFile,
		"AWS_REGION=us-east-1",
		"AWS_CONFIG_FILE="+os.DevNull,
		"AWS_SHARED_CREDENTIALS_FILE="+os.DevNull,
		"AWS_EC2_METADATA_DISABLED=true",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("aws %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// newBucket creates an empty bucket so each test sees only its own objects.
func (e s3Emulator) newBucket(t *testing.T) string {
	t.Helper()
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		t.Fatal(err)
	}
	bucket := "push-artifact-" + hex.EncodeToString(suffix)
	e.aws(t, "s3api", "create-bucket", "--bucket", bucket)
	return bucket
}

// push runs push_artifact_s3.sh against the emulator the way the Tekton task
// does: credentials from the s3-auth workspace and the CA from the custom mount.
func (e s3Emulator) push(t *testing.T, bucket, prefix, artifact string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	authDir := filepath.Join(dir, "s3-auth")
	caDir := filepath.Join(dir, "ca")
	ca, err := os.ReadFile(e.caFile)
	if err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{
		filepath.Join(authDir, "access-key-id"):     e.keyID,
		filepath.Join(authDir, "secret-access-key"): e.secret,
		filepath.Join(caDir, "emulator-ca.pem"):     string(ca),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	_, results := execPushArtifactS3(t, files, pushArtifactS3Env{authDir: authDir, caDir: caDir, env: []string{
		"S3_BUCKET=" + bucket,
		"S3_PREFIX=" + prefix,
		"S3_ENDPOINT=" + e.endpoint,
		"S3_REGION=us-east-1",
		"S3_INSECURE=false",
		"ARTIFACT_FILE=" + artifact,
		"AWS_CONFIG_FILE=" + os.DevNull,
		"AWS_SHARED_CREDENTIALS_FILE=" + os.DevNull,
		"AWS_EC2_METADATA_DISABLED=true",
	}})
	s3URL, err := os.ReadFile(filepath.Join(results, "S3_URL"))
	if err != nil {
		t.Fatal(err)
	}
	return string(s3URL)
}

// download fetches everything under s3URL and returns file name -> content.
func (e s3Emulator) download(t *testing.T, s3URL string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	if strings.HasSuffix(s3URL, "/") {
		e.aws(t, "s3", "cp", "--recursive", s3URL, dir)
	} else {
		e.aws(t, "s3", "cp", s3URL, filepath.Join(dir, filepath.Base(s3URL)))
		e.aws(t, "s3", "cp", s3URL+".sha256", filepath.Join(dir, filepath.Base(s3URL)+".sha256"))
	}
	got := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		content, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		got[entry.Name()] = string(content)
	}
	return got
}

// The upload script works against a real S3 API: the reported S3_URL resolves
// with the endpoint, and every object downloads with a matching checksum.
func TestPushArtifactS3AgainstEmulator(t *testing.T) {
	emu := newS3Emulator(t)

	t.Run("single file", func(t *testing.T) {
		bucket := emu.newBucket(t)
		s3URL := emu.push(t, bucket, "builds/b1/", "autosd-qemu.raw.xz", map[string]string{
			"autosd-qemu.raw.xz": "disk",
		})
		if want := "s3://" + bucket + "/builds/b1/autosd-qemu.raw.xz"; s3URL != want {
			t.Fatalf("S3_URL = %q, want %q", s3URL, want)
		}
		assertDownloaded(t, emu.download(t, s3URL), map[string]string{"autosd-qemu.raw.xz": "disk"})
	})

	t.Run("separate partitions", func(t *testing.T) {
		bucket := emu.newBucket(t)
		parts := "autosd-ride4.simg.tar.xz-parts/"
		s3URL := emu.push(t, bucket, "ws/RideSX4/key.aboot", "autosd-ride4.simg.tar.xz", map[string]string{
			parts + "boot_a.simg.xz":        "boot",
			parts + "boot_a.simg.xz.size":   "4",
			parts + "system_a.simg.xz":      "system",
			parts + "system_a.simg.xz.size": "6",
			parts + "aib-manifest.yml":      "name: x",
		})
		if want := "s3://" + bucket + "/ws/RideSX4/key.aboot/"; s3URL != want {
			t.Fatalf("S3_URL = %q, want %q", s3URL, want)
		}
		assertDownloaded(t, emu.download(t, s3URL), map[string]string{
			"boot_a.simg.xz":   "boot",
			"system_a.simg.xz": "system",
		})
	})
}

// assertDownloaded checks that got holds exactly the artifacts plus a
// sha256sum-format sidecar for each.
func assertDownloaded(t *testing.T, got, artifacts map[string]string) {
	t.Helper()
	want := map[string]string{}
	for name, content := range artifacts {
		want[name] = content
		want[name+".sha256"] = sha256Line(content, name)
	}
	if strings.Join(objectKeys(got), ",") != strings.Join(objectKeys(want), ",") {
		t.Fatalf("downloaded %v, want %v", objectKeys(got), objectKeys(want))
	}
	for name, content := range want {
		if got[name] != content {
			t.Errorf("%s = %q, want %q", name, got[name], content)
		}
	}
}

// withoutAWSEnv drops AWS_* variables so real credentials or profiles on the
// machine cannot leak into requests meant for the emulator.
func withoutAWSEnv(env []string) []string {
	kept := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, "AWS_") {
			kept = append(kept, kv)
		}
	}
	return kept
}
