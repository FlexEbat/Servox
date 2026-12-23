"""Check the entire integration build and require the real SSH probe to pass."""
import json
import subprocess
import sys


def main():
    seen_probe = False
    # Output is streamed. A test failure elsewhere or an error building any
    # package must survive even when the expected testhost probe passes.
    with subprocess.Popen(["go", "test", "-count=1", "-tags=integration", "-json", "./..."],
                          stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            try:
                event = json.loads(line)
            except ValueError:
                print(line, end="", file=sys.stderr)
                continue
            if (event.get("Action"), event.get("Package"), event.get("Test")) == (
                    "pass", "servox/internal/sshx", "TestS0B_10Testhost"):
                seen_probe = True
            if event.get("Action") == "output":
                print(event.get("Output", ""), end="")
        rc = proc.wait()
    if rc:
        return rc
    if not seen_probe:
        print("The integration suite did not run and pass TestS0B_10Testhost.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
