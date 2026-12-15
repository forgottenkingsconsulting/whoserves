# Installation

WhoServes is a native Linux CLI. The v0.1.0 source passed the full regression suite on Ubuntu 24.04 (x86-64, Python 3.12) and Debian 13.8 (ARM64, Python 3.13). The v0.1.0 release-candidate wheel was also validated on ARM64 using native curl 8.14.1, with HTTP/1.1, HTTP/2 and HTTP/3 over both IPv4 and IPv6. Other operating systems and Python versions beyond 3.13 have not been validated.

## Native requirements

- Python >=3.12, with virtual environment support if using pipx or venv.
- curl >=8.4.0. HTTP/2 and HTTP/3 are optional curl capabilities, not separate Python packages.
- `dig` for DNS, reverse DNS and routing-origin lookups.
- A working DNS resolver, Internet connectivity and a usable system/curl CA trust store for HTTPS.

On Debian or Ubuntu, the usual distribution packages are `python3`, `python3-venv`, `curl`, `dnsutils` and `ca-certificates`. Check their versions first; older distributions may not meet the minimum requirements. Install missing native dependencies using your distribution's package manager. Normal WhoServes execution does not require root.

## Install from a wheel

The examples use a local release wheel. During development substitute the actual filename of the development wheel. No PyPI publication is assumed.

With pipx installed and its application directory on PATH:

```bash
pipx install ./whoserves-0.1.0-py3-none-any.whl
whoserves --version
whoserves --doctor
```

Alternatively use a dedicated virtual environment:

```bash
python3 -m venv ~/.local/share/whoserves/venv
~/.local/share/whoserves/venv/bin/python -m pip install \
  --no-index --no-deps ./whoserves-0.1.0-py3-none-any.whl
~/.local/share/whoserves/venv/bin/whoserves --doctor
```

The wheel contains Python code and its provider registry, not curl or dig. It has no external Python runtime dependencies and can be installed offline. Offline installation and removal of the v0.1.0 release-candidate wheel using venv/pip have been verified on ARM64. Earlier development builds were installed, upgraded and removed using venv/pip on both architectures. Installation and upgrade using pipx were also tested on Ubuntu 24.04 x86-64 with development builds. Final distribution artifacts are validated separately.

## HTTP/3 and alternative curl builds

```bash
whoserves --doctor
whoserves --curl /path/to/curl --doctor
whoserves --curl /path/to/curl --protocols h3 --require-h3 www.example.com
```

If the native curl lacks HTTP/3, WhoServes reports that local capability as unavailable. HTTP/1.1 and HTTP/2 remain usable where supported. Prefer distribution-maintained curl builds. If you select an independently installed curl, verify its origin and integrity and maintain it separately. WhoServes neither downloads curl nor replaces the system executable.

## Upgrade and remove

Use the same installation manager that originally installed WhoServes. For pipx, install/upgrade using the desired local wheel (for a newer local wheel, `pipx install --force ./NEW_WHEEL.whl`); remove with `pipx uninstall whoserves`. For the dedicated venv:

```bash
~/.local/share/whoserves/venv/bin/python -m pip install \
  --upgrade --no-index --no-deps ./NEW_WHEEL.whl
~/.local/share/whoserves/venv/bin/python -m pip uninstall whoserves
```

Replace `NEW_WHEEL.whl` with the actual artifact. Native dependencies are managed independently and are not removed by uninstalling WhoServes.
