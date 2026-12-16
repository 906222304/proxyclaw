"""Restore pinned, SHA256-verified binary/source SDK dependencies (WinDivert,
Microsoft Detours, and WebView2) for a clean Windows build.

Header-only C++ library dependencies (quill, nlohmann-json, cpp-httplib, asio)
are managed declaratively via the root vcpkg.json manifest.
"""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
WINDIVERT_URL = 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip'
WINDIVERT_SHA256 = '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15'
# Microsoft Detours (MIT), source only: the hook-mode DLL compiles it in.
DETOURS_COMMIT = '1dbd4ea281d73d478aa8d09a8b83fbd265f715f7'
DETOURS_URL = f'https://codeload.github.com/microsoft/Detours/tar.gz/{DETOURS_COMMIT}'
DETOURS_SHA256 = '38d435d2750b4e3af57f56c77af52bc058123c5e7dd734945b7680ec52e5c91c'
WEBVIEW_SHA256 = 'ef128016dd1e51c59178c827ed5b8aa3322c57afa8675d930f8109505542ad74'


def verify(path, expected):
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise RuntimeError(f'SHA256 mismatch for {path.name}: {actual}')


def download(url, attempts=10):
    """GET with retries: GitHub release downloads intermittently answer 5xx
    (seen as HTTP 504 on CI). The checksum is still verified afterwards."""
    request = urllib.request.Request(url, headers={'User-Agent': 'ProxyClaw-release-build'})
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
            retryable = not isinstance(error, urllib.error.HTTPError) or error.code >= 500 or error.code == 429
            if attempt == attempts or not retryable:
                raise
            delay = min(5 * attempt, 30)
            print(f'download failed ({error}); retry {attempt}/{attempts - 1} in {delay}s: {url}', flush=True)
            time.sleep(delay)
    raise AssertionError('unreachable')


def acquire(cache, name, url, sha256):
    path = cache / name
    if not path.exists():
        path.write_bytes(download(url))
    verify(path, sha256)
    return path


def extract_zip(archive, target):
    with zipfile.ZipFile(archive) as bundle:
        for member in bundle.namelist():
            if not (target / member).resolve().is_relative_to(target.resolve()):
                raise RuntimeError(f'Archive path escapes destination: {member}')
        bundle.extractall(target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--destination', type=Path, default=ROOT / 'build/release-deps')
    parser.add_argument('--cache-dir', type=Path)
    args = parser.parse_args()
    destination = args.destination.resolve()
    cache = (args.cache_dir or destination / 'downloads').resolve()
    destination.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)

    windivert = acquire(cache, 'WinDivert-2.2.2-A.zip', WINDIVERT_URL, WINDIVERT_SHA256)
    extract_zip(windivert, destination)
    print('Prepared WinDivert 2.2.2-A', flush=True)

    detours = acquire(cache, 'detours.tar.gz', DETOURS_URL, DETOURS_SHA256)
    with tarfile.open(detours) as bundle:
        bundle.extractall(destination, filter='data')
    detours_dir = destination / f'Detours-{DETOURS_COMMIT}'
    if not (detours_dir / 'src/detours.h').is_file():
        raise RuntimeError(f'Missing Detours source: {detours_dir}')
    print('Prepared Detours', DETOURS_COMMIT[:12], flush=True)

    webview = ROOT / 'src/ui/third_party/webview2.nupkg'
    verify(webview, WEBVIEW_SHA256)
    extract_zip(webview, destination / 'webview2')
    print('Prepared WebView2 SDK', flush=True)

    for name in ('WinDivert.dll', 'WinDivert.lib', 'WinDivert64.sys'):
        if not (destination / 'WinDivert-2.2.2-A/x64' / name).is_file():
            raise RuntimeError(f'Missing WinDivert runtime/import library: {name}')
    for rel in ('WinDivert-2.2.2-A/include/windivert.h',
                'WinDivert-2.2.2-A/LICENSE',
                'webview2/LICENSE.txt'):
        if not (destination / rel).is_file():
            raise RuntimeError(f'Missing required SDK file: {destination / rel}')
    print(json.dumps({'webview2': str(destination / 'webview2'),
                      'windivert': str(destination / 'WinDivert-2.2.2-A/x64'),
                      'detours': str(detours_dir)}))


if __name__ == '__main__':
    main()
