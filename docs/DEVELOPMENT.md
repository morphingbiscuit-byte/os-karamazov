# Development Guide: `os-karamazov`

Repository layout, build and test commands, and the rules CI enforces. See also [CONTRIBUTING.md](../CONTRIBUTING.md).

## 1. Repository Layout

```text
os-karamazov/
├── Makefile                        # build, test, hygiene, stage and pkg targets (GNU make)
├── README.md, LICENSE, SECURITY.md, CONTRIBUTING.md
├── daemon/
│   ├── karamazov-dpid/             # C11 Active DPI daemon (nDPI + bpf(4) + Capsicum)
│   ├── karamazov-ml/               # C11 iForest/GBDT inference, stdlib trainer, model rollback
│   ├── karamazov-enforcer/         # root, privilege-separated pfctl/cscli IPC daemon
│   ├── karamazov-heuristics/       # behavioral detectors, dual EVE reader, SQLite WAL
│   ├── karamazov-avd/              # 5-stage antivirus, RFC 3507 ICAP server, quarantine vault
│   └── rules/                      # custom Suricata and YARA rules
├── opnsense-plugin/
│   ├── Makefile                    # OPNsense Mk/plugins.mk compatible
│   └── src/                        # MVC, Volt views, JS and widget, rc.d, templates, scripts
├── deploy/
│   ├── build_pkg.sh                # build, stage, factory model, tarball + SHA256SUMS
│   ├── install.sh                  # installer that runs on the firewall
│   └── uninstall.sh                # remover that runs on the firewall
├── docs/                           # architecture, security model, runbook, UI guide, this file
└── tests/                          # C tests (ASan/UBSan), Python unit and static tests, harness
```

## 2. Workflow

1. Fork, branch from `main`, and write a failing test before the fix.
2. Use Conventional Commits, for example `fix(heuristics): cap zone modes by the global mode`.
3. Open a pull request with the template; CI must be green.

## 3. Rules CI Enforces

- `tests/hygiene.py`: no tracked `*.local.env` or `.hygiene-patterns.local`, no private-key headers, no em-dash characters, and none of your local patterns (one regular expression per line in the gitignored `.hygiene-patterns.local`).
- Examples use documentation ranges only: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`.
- Both C suites must build and pass; the Python run fails on any error, on zero tests and on any skipped test.
- No `shell=True` in Python, no `innerHTML`, `.html()`, `eval()` or inline handlers in JS and Volt, no unchecked `strcpy`, `sprintf` or `gets` in C.

## 4. Commands

The root `Makefile` uses GNU make (`make` on Linux, `gmake` on FreeBSD); `opnsense-plugin/Makefile` uses BSD make for `Mk/plugins.mk`.

```sh
make test                         # hygiene + both C suites + all Python tests
python3 tests/run_all.py          # same checks plus XML, PHP, shell and DOM-sink scans, one report
python3 tests/run_all.py --require-c   # fail instead of skip when no C compiler is installed
python3 -B -m unittest test_root_helper   # in tests/: the root helper test starts as root, through sudo if you are not root
```

### C tests with sanitizers

```sh
make -C daemon/karamazov-dpid test
make -C daemon/karamazov-ml test
```

or directly:

```sh
clang -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Idaemon/karamazov-dpid tests/test_policy.c \
  daemon/karamazov-dpid/flow_table.c daemon/karamazov-dpid/packet_parse.c \
  daemon/karamazov-dpid/dpi_engine.c daemon/karamazov-dpid/policy.c daemon/karamazov-dpid/rst_inject.c \
  -lm -o build/test_policy && ./build/test_policy

clang -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Idaemon/karamazov-ml tests/test_ml.c daemon/karamazov-ml/karamazov_ml.c -lm -o build/test_ml && ./build/test_ml
```

### Python, PHP and shell

```sh
python3 -B -m unittest discover -s tests -p "test_*.py" -v
php -l opnsense-plugin/src/etc/inc/plugins.inc.d/karamazov.inc
sh -n deploy/install.sh deploy/uninstall.sh && bash -n deploy/build_pkg.sh
```

`tests/test_static_validation.py` also runs `php -l`, XML parsing, `node --check` and shell syntax checks when those tools are installed.

### Packaging

```sh
bash deploy/build_pkg.sh --with-ndpi                 # FreeBSD 15 host: full package + tarball
bash deploy/build_pkg.sh --without=dpi,av --variant=lite   # small package: core, feeds, lists, behaviour checks
bash deploy/build_pkg.sh --cpu=v3 --with-ndpi        # faster code for AVX2 CPUs (2015+); not for Atom/Celeron J
bash deploy/build_pkg.sh --skip-c-build --stage-only # any host: stage the Python/PHP parts only
bash deploy/build_pkg.sh --help                      # every option
```

Releases are built by `.github/workflows/release.yml` on FreeBSD 15 when a `v*` tag is pushed; the tarball and `SHA256SUMS` are attached to the GitHub release that `install.sh` downloads from.

### Testing on an appliance

`tests/appliance/karamazov_api_scenarios.php` drives the real API controllers through OPNsense's MVC on a test firewall (it snapshots and restores `custom.yar`):

```sh
cd /usr/local/opnsense/mvc && php /path/to/karamazov_api_scenarios.php
```

### Build options

| Option | What it does |
| --- | --- |
| `--components=dpi,heuristics,av` | Pick components. The firewall core (enforcer, pf tables, feeds, your lists) is always in. |
| `--without=LIST` | Leave components out. Left-out services are hidden and never started. |
| `--cpu=generic\|v2\|v3\|native` | Code generation. `generic` (default) runs on any amd64 CPU. |
| `--with-ndpi` | Build Active DPI against nDPI (adds the ndpi dependency). |
| `--variant=NAME` | Suffix for the output files, e.g. `lite`. |

The package records its choices in `/usr/local/share/karamazov/build.json`.

## 5. README and Figures

- The README opens with what the project does and a diagram of where it sits, then the safety limits, then installation. Reference material that most readers skip sits in `<details>` blocks. Commands, links and limits stay in Markdown, never only in a picture.
- `docs/figures/build_figures.py` draws every SVG. Edit the script, run it, look at the result at full width and at 360 pixels, and commit both. A test fails when a committed SVG differs from what the script writes.
- Figures follow the look of IEEE papers: black lines and serif text on white, thin lines, and dashes, markers or shapes where others would use colour. There is one file for both GitHub themes. Captions ("Fig. 1.") and table titles ("TABLE I") are text in the README; number them in the order they appear.
- Figures carry no version number, so a release only has to change the text. The release badge reads the latest release from GitHub.
- `docs/figures/luci-overview.png` is a screenshot of the LuCI page on an OpenWrt test system with simulated findings and documentation addresses, converted to greyscale. Take a new one when the page changes visibly, under the same conditions.
