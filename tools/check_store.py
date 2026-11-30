#!/usr/bin/env python3
"""Light checks of app-builder.json and the built .deb against the Store rules
in the Cardputer Zero guide (docs/06-building-and-packaging.md). The official
validator runs when the package is submitted; this catches mistakes earlier.

Usage: check_store.py [path/to/tracerzero_X_arm64.deb]
"""
import json, re, struct, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATEGORIES = {"System Tools", "Development", "Hardware & IoT", "Security", "Radio & Comms", "AI",
              "Creative & Office", "Media", "Games", "Emulators", "Education", "Lifestyle", "Other"}
PERMS = {"camera", "microphone", "imu", "network", "additional_hardware", "background_service", "external_display"}
errors = []


def check(cond, msg):
    if not cond:
        errors.append(msg)


def png_size(path):
    with open(path, "rb") as f:
        head = f.read(24)
    check(head[:8] == b"\x89PNG\r\n\x1a\n", f"{path} is not a PNG")
    return struct.unpack(">II", head[16:24])


m = json.load(open(ROOT / "app-builder.json"))
s = m["store"]
cmake_version = re.search(r"project\(TracerZero VERSION ([0-9.]+)", (ROOT / "CMakeLists.txt").read_text()).group(1)
check(re.fullmatch(r"[a-z0-9][a-z0-9.+-]+", m["package_name"]) is not None, "package_name is not a Debian name")
check(m["version"] == cmake_version, f"version {m['version']} != CMake project version {cmake_version}")
check(0 < len(s["summary"]) <= 80, "summary must be 1-80 characters")
check(1 <= len(s["categories"]) <= 2 and set(s["categories"]) <= CATEGORIES, "bad categories")
check(1 <= len(s["screenshots"]) <= 6, "need 1-6 screenshots")
for shot in s["screenshots"]:
    check(png_size(ROOT / shot) == (320, 170), f"{shot} must be 320x170")
w, h = png_size(ROOT / s["icon"])
check(w == h and 128 <= w <= 512, "icon must be square, 128-512 px")
check(re.fullmatch(r"[A-Za-z0-9]{4}", s["share_code"]) is not None, "share_code must be 4 letters/digits")
check(set(s["permissions"]) == PERMS and all(isinstance(v, bool) for v in s["permissions"].values()),
      "permissions must be exactly the seven booleans")
blob = json.dumps(m).lower()
check("todo" not in blob and "your name" not in blob and "template" not in blob, "placeholder text left in manifest")

if len(sys.argv) > 1:
    deb = sys.argv[1]
    field = lambda f: subprocess.run(["dpkg-deb", "-f", deb, f], capture_output=True, text=True).stdout.strip()
    files = subprocess.run(["dpkg-deb", "-c", deb], capture_output=True, text=True, check=True).stdout
    check(field("Package") == m["package_name"], "deb Package != package_name")
    check(field("Version").split("-")[0] == m["version"], "deb Version != manifest version")
    check(field("Architecture") in ("arm64", "all"), "deb must be arm64")
    check("example.invalid" not in field("Maintainer") and "TODO" not in field("Maintainer"), "placeholder Maintainer")
    check("./usr/share/APPLaunch/applications/tracerzero.desktop" in files, "launcher entry missing")
    check("./usr/share/APPLaunch/share/images/tracerzero.png" in files, "launcher icon missing")
    check("./usr/bin/tracerzero\n" in files or "./usr/bin/tracerzero " in files + " ", "binary missing")
    check("/usr/local" not in files, "files under /usr/local")
    check(not re.search(r"^[-d]..[sS]|^[-d].....[sS]", files, re.M), "setuid/setgid file")
    check("tracerzero-cli" not in files, "the CLI is a dev tool and should not be packaged")

if errors:
    print("Store check FAILED:\n  " + "\n  ".join(errors))
    sys.exit(1)
print("Store check passed")
