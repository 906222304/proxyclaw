# Windows 自动打包与 Release

GitHub Actions 工作流：`.github/workflows/release.yml`。

## 日常构建

- 推送 `main` 或对 `main` 提交 PR：构建并测试，生成 Actions artifact，不创建 Release。
- 在 Actions 的 **Windows build and release → Run workflow** 手动运行：
  `tag` 留空且 `publish_release=false` 时，只生成当前所选分支的快照包。
- artifact 名称为 `windows-x64`，包含完整 ZIP 和 SHA256 校验文件，保留 14 天。

## 发布正式版本

在准备发布的 `main` 提交上创建版本标签并推送：

```powershell
git switch main
git pull --ff-only
git tag v0.10.1
git push origin v0.10.1
```

`v0.10.1` 是示例，请使用尚未存在的版本号。推送标签后，工作流完成构建、
测试和打包，再创建对应 GitHub Release。`v0.10.1-rc.1` 这类标签会生成预发布。

也可以手动输入**已存在的版本标签**并勾选 `publish_release`。此时只构建该标签，
不创建或移动 Git 标签。已有 Release 的同名附件会被此次成功构建替换。

发布产物：

```text
proxyclaw-v0.10.1-windows-x64.zip
proxyclaw-v0.10.1-windows-x64.zip.sha256
```

完整解压后运行 `proxyclaw.exe`。ZIP 包含 `frontend/dist`、WinDivert 运行库、
项目说明及第三方许可证。CI 不打包个人 `proxyclaw.json`、日志、账户数据或转储。

## 构建过程

1. Python 3.12（依赖统一声明在根目录 `pyproject.toml`）与 Node.js 22；Actions 固定到完整提交 SHA；先运行 `scripts/check_layering.py` 与 `tests/test_packaging_scripts.py`。
2. C++ 头文件库（`quill`、`nlohmann-json`、`cpp-httplib`、`asio`）通过根目录 `vcpkg.json` manifest 固定版本与 baseline；`scripts/prepare_release_deps.py` 拉取并校验 SHA256 后的 WinDivert 2.2.2、Microsoft Detours 源码并解压仓库内已有的 `src/ui/third_party/webview2.nupkg`。CI 通过 `actions/cache` 缓存 `.cache/release-deps`（`--cache-dir`）与 `.cache/vcpkg-archives`（经 `VCPKG_DEFAULT_BINARY_CACHE` 启用 vcpkg 二进制缓存）。
3. CMake 将版本常量生成到构建目录（`build/generated/core/version.hpp` 与 `build/generated/frontend/version.ts`），不写入源码树；`npm ci` 使用 lockfile 安装并在构建时自动读取构建目录中的版本常量。
4. 当前 `windows-2025` 镜像上的 Visual Studio 2026 x64 Release 构建，静态链接 MSVC 运行时（`CMakeLists.txt` 启用 `/MP` 与 `PROXYCLAW_ENABLE_PCH` 预编译头加速）；`ctest --parallel 4` 运行各模块单元测试，不打开驱动；额外构建 32 位 `proxyclaw_hook32.dll`（WOW64 Hook 模式）。
5. `scripts/package_local.py` 校验首页引用的资源，从 `--deps-dir`（默认 `build/release-deps`）复制 WinDivert 与 WebView2 许可证到 `licenses/`，并排除仅编译期使用的 `assets/`（图标与清单已内嵌至 `proxyclaw.exe`），生成完整 ZIP。
6. 构建任务只有 `contents: read`；发布任务在构建成功后才使用 `contents: write`。

CI 不执行需要管理员权限的全机透明转发实验。本机的 live 集成测试需在退出
其他 ProxyClaw 实例后单独运行。

## 本机复用 CI 依赖

```powershell
python scripts/prepare_release_deps.py
cmake --preset windows-vs2026
Push-Location frontend
npm ci
npm run build
Pop-Location
cmake --build build --config Release --parallel 4
ctest --test-dir build -C Release --output-on-failure --parallel 4
python scripts/package_local.py --build-dir build/Release --frontend-dist frontend/dist --deps-dir build/release-deps --output-dir dist/proxyclaw-local-windows-x64 --version local
```

本机安装 Visual Studio 2022 时，可将 preset 替换为 `cmake --preset windows`（需设置 `VCPKG_ROOT` 环境变量指向本地 vcpkg 目录）。Python 端到端测试依赖可通过 `python -m pip install ".[dev]"` 一键安装。
