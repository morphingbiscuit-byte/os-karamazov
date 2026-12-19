# Contributing

Bug reports, fixes and new detections are welcome.

## Before you start

- Open an issue for anything bigger than a small fix, so we can agree on the approach first.
- Security problems go through [SECURITY.md](SECURITY.md), never public issues.

## Making a change

1. Fork the repository and create a branch from `main`.
2. Write a failing test first, then the fix. Tests live in `tests/`; they run offline and must not start network services or send traffic anywhere.
3. Run the checks:
   ```sh
   make test             # hygiene, C tests with sanitizers, Python tests (gmake on FreeBSD)
   python3 tests/run_all.py
   ```
   CI fails on any skipped test, so do not add `skip` decorators.
4. Use [Conventional Commits](https://www.conventionalcommits.org/) (`fix(heuristics): ...`, `feat(avd): ...`).
5. Open a pull request using the template and describe how you verified the change.

## Rules the CI enforces

- No credentials, private keys or real network addresses in tracked files. Use the documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`. To guard your own site details locally, list regular expressions in `.hygiene-patterns.local` (gitignored); `tests/hygiene.py` will refuse matching files.
- No em-dash characters.
- Python: no `shell=True`; validate every value that reaches `configd` or `pfctl`.
- JavaScript and Volt: render untrusted data with `textContent`; no `innerHTML`, `.html()` or inline event handlers.
- C: C11, builds cleanly with `-Wall -Wextra -Werror`, bounds-check every packet field.
- Never edit `/usr/local/etc/suricata/suricata.yaml`; use the `conf.d` drop-in.

By contributing you agree that your contribution is licensed under the BSD 2-Clause license of this project.
