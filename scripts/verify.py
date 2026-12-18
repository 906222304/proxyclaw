"""Local end-to-end verification (replaces scripts/verify.sh).

Stages, each with its own wall-clock budget:
  1. frontend unit tests and build (npm test, npm run build)
  2. native build (cmake --build build --config Release --parallel 4)
  3. unit tests (ctest --parallel 4)
  4. layering checks & packaging script tests (scripts/check_layering.py, tests/test_packaging_scripts.py)
  5. unprivileged loopback integration tests (tests/run_proxy_health_tests.py, tests/run_dns_network_tests.py)
  6. real-WinDivert & hook-mode e2e (tests/e2e_rule_policy.py, tests/e2e_api_test.py,
     tests/e2e_hook_mode.py; each launches its own proxyclaw.exe)
  7. optional stress smoke (--stress: tests/stress_backend.py --ci, ~1 min)

Stages 6 and 7 need an administrator shell; skip 6 with --no-e2e. The build
directory must already be configured (cmake --preset windows).
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def run(label: str, seconds: int, command: list[str], cwd: Path = ROOT) -> None:
    print(f"\n==> {label}", flush=True)
    exe = shutil.which(command[0]) or command[0]
    try:
        result = subprocess.run([exe, *command[1:]], cwd=cwd, timeout=seconds)
    except subprocess.TimeoutExpired:
        sys.exit(f"FAIL: {label} exceeded {seconds}s timeout")
    if result.returncode != 0:
        sys.exit(f"FAIL: {label} exited {result.returncode}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--no-e2e", action="store_true", help="skip the elevated e2e stage")
    parser.add_argument("--stress", action="store_true", help="also run the bounded stress smoke (admin)")
    args = parser.parse_args()

    if not (ROOT / "build").is_dir():
        sys.exit("FAIL: build/ missing. Run 'python scripts/prepare_release_deps.py' and 'cmake --preset windows' first.")

    run("frontend lint", 120, ["npm", "run", "lint"], ROOT / "frontend")
    run("frontend typecheck", 120, ["npm", "run", "typecheck"], ROOT / "frontend")
    run("frontend unit tests", 180, ["npm", "test"], ROOT / "frontend")
    run("frontend build", 240, ["npm", "run", "build"], ROOT / "frontend")
    run("native build", 900, ["cmake", "--build", "build", "--config", "Release", "--parallel", "4"])
    run("unit tests", 300, ["ctest", "--test-dir", "build", "-C", "Release", "--output-on-failure", "--parallel", "4"])
    run("layering checks", 30, [sys.executable, "scripts/check_layering.py"])
    run("packaging script tests", 30, [sys.executable, "tests/test_packaging_scripts.py"])
    run("loopback proxy health", 180,
        [sys.executable, "tests/run_proxy_health_tests.py", "--exe", "build/Release/proxy_health_harness.exe"])
    run("loopback DNS network", 180,
        [sys.executable, "tests/run_dns_network_tests.py", "--exe", "build/Release/dns_forwarder_harness.exe"])
    if not args.no_e2e:
        run("e2e rule policy", 300, [sys.executable, "tests/e2e_rule_policy.py", "--exe", "build/Release/proxyclaw.exe"])
        run("e2e API", 300, [sys.executable, "tests/e2e_api_test.py", "--exe", "build/Release/proxyclaw.exe"])
        hook32_dst = ROOT / "build/Release/proxyclaw_hook32.dll"
        hook32_src = ROOT / "build-hook32/Release/proxyclaw_hook32.dll"
        if not hook32_dst.is_file() and hook32_src.is_file():
            hook32_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(hook32_src, hook32_dst)
        probe32 = ROOT / "build/Release/hook32_probe.exe"
        if not probe32.is_file():
            probe32 = ROOT / "build-hook32/Release/hook32_probe.exe"
        hook_cmd = [sys.executable, "tests/e2e_hook_mode.py", "--exe", "build/Release/proxyclaw.exe"]
        if probe32.is_file():
            hook_cmd += ["--probe32", str(probe32)]
        run("e2e hook mode", 300, hook_cmd)
    if args.stress:
        run("stress smoke", 180, [sys.executable, "tests/stress_backend.py", "--exe", "build/Release/proxyclaw.exe",
                                  "--ci", "--duration", "45", "--summary-json", "build/stress/stress-summary.json"])
    print("\nALL GREEN")


if __name__ == "__main__":
    main()
