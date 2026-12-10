# Build LegacyFix from source

LegacyFix builds as a 32-bit Metamod:Source plugin with AMBuild. The pinned CS:GO SDK, Metamod:Source and AMBuild sources are fetched by `fetch-deps.sh`.

## Linux

Use a 32-bit C++ toolchain with multilib support. CI builds inside the included Ubuntu 18.04 image for compatibility with older server hosts.

```bash
bash fetch-deps.sh
docker build -t legacyfix-csgo-build:bionic -f docker/Dockerfile .
mkdir -p build/linux
docker run --rm -v "$PWD:/src" -w /src/build/linux legacyfix-csgo-build:bionic \
  sh -c 'python3 ../../configure.py --enable-optimize && ambuild'
```

The binary is `build/linux/legacyfix_mm/linux-x86/legacyfix_mm.so`.

## Windows

Use an x86 MSVC developer prompt and Python. Fetch dependencies with Git Bash, then install AMBuild and build:

```powershell
bash fetch-deps.sh
python -m pip install ./deps/ambuild
New-Item -ItemType Directory -Force build/windows | Out-Null
Set-Location build/windows
python ../../configure.py --enable-optimize
ambuild
```

The binary is `build/windows/legacyfix_mm/windows-x86/legacyfix_mm.dll`.

The [CI workflow](.github/workflows/build-release.yml) runs policy checks, builds both platforms, and packages one installable ZIP per platform. Version tags create GitHub releases containing only the ZIP files.
