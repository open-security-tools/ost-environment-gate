"""Enforce the production-graph assumptions used by the dependency audit."""
import subprocess
import sys


def violations(packages):
    minimum = {"h2": (0, 4, 16), "rustls-webpki": (0, 103, 13), "spin": (0, 9, 9), "hyper": (1, 0, 0)}
    errors = []
    for line in packages.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        name, version = parts[:2]
        if name == "rsa":
            errors.append("rsa must remain a test-only dependency")
        if name in minimum:
            release = tuple(int(part) for part in version.removeprefix("v").split("-", 1)[0].split("."))
            if release < minimum[name]:
                errors.append(f"unexpected runtime dependency: {name} {version}")
    return errors


if __name__ == "__main__":
    tree = subprocess.check_output([
        "cargo", "tree", "--locked", "--target", "aarch64-unknown-linux-gnu",
        "--edges", "normal,build", "--prefix", "none", "--format", "{p}",
    ], text=True)
    errors = violations(tree)
    if errors:
        print("\n".join(sorted(set(errors))), file=sys.stderr)
        sys.exit(1)
    print("Runtime dependency assumptions verified")
