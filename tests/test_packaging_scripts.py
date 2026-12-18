"""Fast stdlib unit tests for scripts/package_local.py."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_SCRIPT = ROOT / "scripts/package_local.py"

REQUIRED_BINARIES = (
    "proxyclaw.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "proxyclaw_hook64.dll",
    "proxyclaw_hook32.dll",
)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _create_fixture(root: Path) -> tuple[Path, Path, Path, Path]:
    build_dir = root / "build"
    for idx, name in enumerate(REQUIRED_BINARIES):
        _write(build_dir / name, f"binary:{name}:{idx}\n".encode("utf-8"))

    frontend_dist = root / "frontend_dist"
    _write(
        frontend_dist / "index.html",
        (
            "<!doctype html>\n"
            "<html><head>"
            '<link rel="stylesheet" href="assets/app.css">'
            '</head><body><script type="module" src="assets/app.js"></script>'
            "</body></html>\n"
        ).encode("utf-8"),
    )
    _write(frontend_dist / "assets/app.js", b"console.log('proxyclaw');\n")
    _write(frontend_dist / "assets/app.css", b"body { margin: 0; }\n")

    deps_dir = root / "deps"
    _write(deps_dir / "WinDivert-2.2.2-A/LICENSE", b"WinDivert license text\n")
    _write(deps_dir / "webview2/LICENSE.txt", b"WebView2 license text\n")

    output_dir = root / "dist/proxyclaw-test-windows-x64"
    return build_dir, frontend_dist, deps_dir, output_dir


def _run_package(
    build_dir: Path,
    frontend_dist: Path,
    deps_dir: Path,
    output_dir: Path,
    version: str = "v0.0.0-test",
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(PACKAGE_SCRIPT),
            "--build-dir",
            str(build_dir),
            "--frontend-dist",
            str(frontend_dist),
            "--deps-dir",
            str(deps_dir),
            "--output-dir",
            str(output_dir),
            "--version",
            version,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=15,
    )


class PackageLocalTests(unittest.TestCase):
    def test_happy_path_creates_package_and_zip_without_compile_time_assets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir, frontend_dist, deps_dir, output_dir = _create_fixture(root)

            res = _run_package(build_dir, frontend_dist, deps_dir, output_dir)
            self.assertEqual(res.returncode, 0, msg=f"stdout={res.stdout}\nstderr={res.stderr}")

            zip_path = output_dir.parent / f"{output_dir.name}.zip"
            self.assertTrue(output_dir.is_dir())
            self.assertTrue(zip_path.is_file())

            expected_files = [
                *REQUIRED_BINARIES,
                "frontend/dist/index.html",
                "frontend/dist/assets/app.js",
                "frontend/dist/assets/app.css",
                "licenses/WinDivert-LICENSE.txt",
                "licenses/WebView2-LICENSE.txt",
                "LICENSE",
                "THIRD_PARTY_NOTICES.md",
                "README.md",
                "README.en.md",
                "BUILDINFO.json",
            ]
            for rel in expected_files:
                self.assertTrue((output_dir / rel).is_file(), f"Missing packaged file: {rel}")

            self.assertEqual(
                (output_dir / "licenses/WinDivert-LICENSE.txt").read_bytes(),
                (deps_dir / "WinDivert-2.2.2-A/LICENSE").read_bytes(),
            )
            self.assertEqual(
                (output_dir / "licenses/WebView2-LICENSE.txt").read_bytes(),
                (deps_dir / "webview2/LICENSE.txt").read_bytes(),
            )

            # Compile-time assets/ (.rc, .manifest, proxyclaw.png) must stay out of output_dir.
            self.assertFalse((output_dir / "assets").exists())
            all_rel = [p.relative_to(output_dir).as_posix() for p in output_dir.rglob("*") if p.is_file()]
            for rel in all_rel:
                self.assertFalse(rel.startswith("assets/"), f"Unexpected compile-time asset dir: {rel}")
                self.assertFalse(rel.endswith((".rc", ".manifest")), f"Unexpected compile-time file: {rel}")
                self.assertNotEqual(Path(rel).name, "proxyclaw.png")

            # BUILDINFO.json must record exact SHA256s matching every packaged file (except itself).
            buildinfo = json.loads((output_dir / "BUILDINFO.json").read_text(encoding="utf-8"))
            self.assertEqual(buildinfo["application"], "ProxyClaw")
            self.assertEqual(buildinfo["version"], "v0.0.0-test")
            self.assertEqual(buildinfo["architecture"], "x64")
            actual_hashes = {
                p.relative_to(output_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in output_dir.rglob("*")
                if p.is_file() and p.name != "BUILDINFO.json"
            }
            self.assertEqual(buildinfo["sha256"], actual_hashes)

            # Verify archive mirrors output_dir and also excludes compile-time assets/.
            with zipfile.ZipFile(zip_path) as zf:
                names = set(zf.namelist())
                prefix = f"{output_dir.name}/"
                for rel in expected_files:
                    self.assertIn(prefix + rel, names)
                for member in names:
                    self.assertFalse(
                        member.startswith(prefix + "assets/"),
                        f"Unexpected compile-time assets/ in zip: {member}",
                    )
                    self.assertFalse(member.endswith((".rc", ".manifest")))
                    self.assertNotEqual(Path(member).name, "proxyclaw.png")

    def test_error_missing_hook32_dll(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir, frontend_dist, deps_dir, output_dir = _create_fixture(root)
            (build_dir / "proxyclaw_hook32.dll").unlink()

            res = _run_package(build_dir, frontend_dist, deps_dir, output_dir)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("proxyclaw_hook32.dll", res.stderr)
            self.assertFalse(output_dir.exists())

    def test_error_missing_referenced_frontend_asset(self) -> None:
        for rel in ("assets/app.css", "assets/app.js"):
            with self.subTest(missing=rel):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    build_dir, frontend_dist, deps_dir, output_dir = _create_fixture(root)
                    (frontend_dist / rel).unlink()

                    res = _run_package(build_dir, frontend_dist, deps_dir, output_dir)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn(rel, res.stderr)
                    self.assertFalse(output_dir.exists())

    def test_error_missing_license_in_deps_dir(self) -> None:
        for rel in ("WinDivert-2.2.2-A/LICENSE", "webview2/LICENSE.txt"):
            with self.subTest(missing=rel):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    build_dir, frontend_dist, deps_dir, output_dir = _create_fixture(root)
                    (deps_dir / rel).unlink()

                    res = _run_package(build_dir, frontend_dist, deps_dir, output_dir)
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("Missing license file", res.stderr)
                    self.assertFalse(output_dir.exists())


if __name__ == "__main__":
    unittest.main()
