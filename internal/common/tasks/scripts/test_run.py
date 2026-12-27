#!/usr/bin/env python3
"""The steps of a TestRun's pod that talk to Jumpstarter.

A step exits 0 only when it did its job, so the TaskRun succeeds only if the
image passed. A step that cannot go on exits 1 after writing one of two results,
which tell the controller why:

  failure  the image misbehaved: the run is Failed
  error    the run could not judge the image: the run is an Error
"""

import base64
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

RESULTS = Path(os.environ.get("RESULTS_DIR", "/tekton/results"))
# testRunConfig in test_run.go.
CONFIG = json.loads(base64.b64decode(os.environ["TEST_RUN_CONFIG"]))

POLL_SECONDS = float(os.environ.get("POLL_SECONDS", "5"))
# How long the power stays off between two boots.
POWER_OFF_SECONDS = 2
# The suite's exit code for "this image could not be tested", as in git bisect.
CANNOT_TEST = 125


class ImageFailed(Exception):
    """The image misbehaved."""


class RunError(Exception):
    """The run could not judge the image."""


class LookupFailed(RunError):
    """Jumpstarter did not say how the lease is doing."""


def write_result(name, value):
    # All results of a step share 4 KiB, and Tekton drops them all beyond that.
    (RESULTS / name).write_bytes(str(value).encode()[:1000].decode(errors="ignore").encode())


# --- Steps ---


def lease():
    """Lease a board, or take the lease the run names, and wait until it has one."""
    lease_id = CONFIG["leaseId"]
    if CONFIG["createLease"]:
        tags = [arg for tag in CONFIG["leaseTags"].split(",") if tag for arg in ("--tag", tag)]
        print(f"Leasing a board matching {CONFIG['selector']} as {lease_id}", flush=True)
        created = jmp(
            "create", "lease", "--lease-id", lease_id, "-l", CONFIG["selector"],
            "--duration", CONFIG["leaseDuration"], *tags, "-o", "name",
        )
        if created.returncode:
            raise RunError(f"could not create a lease for {CONFIG['selector']}: {complaint(created)}")
    deadline = time.monotonic() + CONFIG["boardWaitSeconds"]
    while time.monotonic() < deadline:
        time.sleep(POLL_SECONDS)
        try:
            held = active_lease(lease_id)
        except LookupFailed:
            print("Could not look up the lease, trying again", flush=True)
            continue
        if held is None:
            raise RunError(why_ended(lease_id))
        if held["exporter"]:
            print(f"Leased {held['exporter']}")
            write_result("exporter", held["exporter"])
            return
    raise RunError(f"no board was free within {CONFIG['boardWaitSeconds'] // 60} minutes")


def boot():
    """Check that the board boots, and record how long it takes."""
    millis = in_shell("boot-check")["bootMillis"]
    if millis is None:
        confirm_board()
        raise ImageFailed(
            f"the board did not print {CONFIG['readyPattern']!r} within {CONFIG['bootTimeoutSeconds']} seconds of power-on"
        )
    print(f"\nBooted in {millis / 1000:.1f} seconds")
    write_result("boot-millis", millis)


def suite():
    """Run the suite on the board."""
    outcome = in_shell("suite-command")
    if outcome["timedOut"]:
        confirm_board()
        raise ImageFailed(f"the suite did not finish within {CONFIG['suiteTimeoutSeconds'] // 60} minutes")
    code = outcome["exitCode"]
    if code == CANNOT_TEST:
        raise RunError(f"the suite could not test the image (exit code {CANNOT_TEST})")
    if code != 0:
        confirm_board()
        raise ImageFailed(f"the suite exited with code {code}")


def release():
    """End the lease the run created, unless it has ended already."""
    lease_id = CONFIG["leaseId"]
    if active_lease(lease_id) is None:
        print(f"Lease {lease_id} has already ended")
        return
    deleted = jmp("delete", "leases", lease_id)
    if deleted.returncode:
        raise RunError(f"could not release lease {lease_id}: {complaint(deleted)}")


# --- Jumpstarter ---


def use_client_config():
    """Give jmp a client config it can save refreshed credentials to, as flash_image.sh does."""
    home = tempfile.mkdtemp()
    config = Path(home, "clients", "client.yaml")
    config.parent.mkdir()
    shutil.copy(os.environ["JMP_CLIENT_CONFIG"], config)
    os.environ["JMP_CLIENT_CONFIG_HOME"] = home
    os.environ["JMP_CLIENT_CONFIG"] = str(config)
    login = subprocess.run(["timeout", "30", "jmp", "login", "--nointeractive", "--client-config", str(config)])
    if login.returncode:
        print("WARNING: jmp login failed, continuing with the existing credentials", flush=True)


def jmp(*args, **kwargs):
    """Run a jmp command. Its stderr goes to the log and stays in the result, for complaint."""
    config = ["--client-config", os.environ["JMP_CLIENT_CONFIG"]]
    done = subprocess.run(["jmp", *args[:2], *config, *args[2:]], stderr=subprocess.PIPE, **kwargs)
    sys.stderr.buffer.write(done.stderr)
    sys.stderr.flush()
    return done


def complaint(done):
    """Return the last thing that a failed jmp command said."""
    lines = [line.strip() for line in done.stderr.decode(errors="replace").splitlines() if line.strip()]
    return lines[-1].removeprefix("Error: ") if lines else f"jmp exited with code {done.returncode}"


def active_lease(lease_id):
    """Return the lease, or None once it has ended."""
    listed = jmp("get", "leases", "-o", "json", stdout=subprocess.PIPE)
    if listed.returncode:
        raise LookupFailed(f"could not look up lease {lease_id}: {complaint(listed)}")
    return next((held for held in json.loads(listed.stdout)["leases"] if held["name"] == lease_id), None)


def why_ended(lease_id):
    """Explain why active_lease has no lease: Jumpstarter ends one that no board can satisfy."""
    shown = jmp("get", "leases", lease_id, "-o", "json", stdout=subprocess.PIPE)
    if shown.returncode == 0:
        for condition in json.loads(shown.stdout)["conditions"]:
            if condition["type"] == "Unsatisfiable" and condition["status"] == "True":
                return f"no board can satisfy the lease: {condition['message']}"
    return f"lease {lease_id} has ended or does not exist"


def in_shell(step):
    """Run one of SHELL_STEPS in jmp shell on the leased board and return what it recorded.

    jmp shell's exit code is no verdict. It is 1 both when the command fails and
    when the board cannot be reached, and depending on the version it is 0 or 1
    when the lease ends before the command has started. So only a step that ran to
    its end counts. When the lease ends during a step, jmp hangs up on it and
    nothing is recorded.
    """
    with tempfile.TemporaryDirectory() as directory:
        outcome = Path(directory, "outcome")
        subprocess.run([
            "jmp", "shell", "--client-config", os.environ["JMP_CLIENT_CONFIG"], "--lease", CONFIG["leaseId"],
            "--", "python3", os.path.abspath(__file__), step, str(outcome),
        ])
        if not outcome.exists():
            raise RunError(f"{step} did not finish: the board was lost, its lease ended or a driver failed; see the log")
        recorded = json.loads(outcome.read_text())
    if "error" in recorded:
        raise RunError(recorded["error"])
    return recorded


def confirm_board():
    """Make sure the board is still there before blaming the image for a failure."""
    in_shell("probe")


# --- Steps in jmp shell ---


def boot_check():
    """Power-cycle the board and wait for the ready pattern on its console."""
    import pexpect
    from jumpstarter.common.utils import env

    try:
        ready = re.compile(CONFIG["readyPattern"].encode())
    except re.error as error:
        raise RunError(f"readyPattern {CONFIG['readyPattern']!r} is not a regular expression: {error}") from None
    with env() as client:
        power = driver(client, CONFIG["powerDriver"])
        with driver(client, CONFIG["consoleDriver"]).pexpect() as console:
            console.logfile_read = sys.stdout.buffer
            try:
                power.off()
                # What the board printed before it lost power is not from this boot.
                discard_output(console, POWER_OFF_SECONDS)
                start = time.monotonic()
                power.on()
                console.expect(ready, timeout=CONFIG["bootTimeoutSeconds"])
            except pexpect.TIMEOUT:
                return {"bootMillis": None}
            except pexpect.EOF:
                raise RunError("the board's console closed during the boot check") from None
            return {"bootMillis": round((time.monotonic() - start) * 1000)}


def discard_output(console, seconds):
    import pexpect

    end = time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        try:
            console.read_nonblocking(4096, timeout=left)
        except pexpect.TIMEOUT:
            return


def driver(client, path):
    """Return the driver at a dotted path, such as dutlink.power."""
    found = client
    for name in path.split("."):
        if name not in found.children:
            names = ", ".join(sorted(found.children)) or "none"
            raise RunError(f"the board has no driver {path!r}: there is no {name!r} among {names}")
        found = found.children[name]
    return found


def suite_command():
    ref = CONFIG["imageRef"]
    environment = os.environ | {
        "CAIB_IMAGE_REF": ref,
        "CAIB_IMAGE_DIGEST": ref.partition("@")[2],
        "CAIB_TARGET": CONFIG["target"],
    }
    try:
        # A session of its own lets a timeout stop everything the suite started.
        process = subprocess.Popen(
            CONFIG["suiteCommand"], cwd=CONFIG["suiteDirectory"], env=environment, start_new_session=True
        )
    except OSError as error:
        raise RunError(f"could not start the suite: {error}") from None
    try:
        code = process.wait(CONFIG["suiteTimeoutSeconds"])
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        return {"timedOut": True}
    return {"timedOut": False, "exitCode": code if code >= 0 else 128 - code}


def probe():
    return {}


STEPS = {"lease": lease, "boot": boot, "suite": suite, "release": release}
SHELL_STEPS = {"boot-check": boot_check, "suite-command": suite_command, "probe": probe}


def main():
    step = sys.argv[1]
    if step in SHELL_STEPS:
        try:
            recorded = SHELL_STEPS[step]()
        except RunError as error:
            recorded = {"error": str(error)}
        Path(sys.argv[2]).write_text(json.dumps(recorded))
        return
    use_client_config()
    try:
        STEPS[step]()
    except (ImageFailed, RunError) as reason:
        write_result("failure" if isinstance(reason, ImageFailed) else "error", reason)
        sys.exit(f"{'FAILED' if isinstance(reason, ImageFailed) else 'ERROR'}: {reason}")


if __name__ == "__main__":
    main()
