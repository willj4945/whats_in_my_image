# Developer guide

`wimi` is a pure standard-library Python package. There is nothing to install to work on it beyond Python 3.9+ and the
lint tools.

## Layout

| Path                                            | Contents                                                                                                  |
|-------------------------------------------------|-----------------------------------------------------------------------------------------------------------|
| `whats_in_my_image/cli.py`                      | Command line, base resolution and output writing.                                                         |
| `whats_in_my_image/sources.py`, `registry.py`   | Reading images from registries, archives, OCI layouts and local engines.                                  |
| `whats_in_my_image/walker.py`                   | Walks the layers in build order and snapshots package databases at each one.                              |
| `whats_in_my_image/describe.py`                 | Build steps in plain English, and risky build practices.                                                  |
| `whats_in_my_image/suppliers.py`                | Plain-language supplier names from package metadata.                                                      |
| `whats_in_my_image/parsers/`                    | RPM, Go build info and language ecosystem parsers.                                                        |
| `whats_in_my_image/analyze.py`                  | Origins, component attribution, supplier evidence and findings.                                           |
| `whats_in_my_image/catalog.py`                  | The base image catalog.                                                                                   |
| `whats_in_my_image/vulns.py`                    | Scanner import and vulnerability attribution.                                                             |
| `whats_in_my_image/scanners.py`, `engine.py`    | Running Trivy or Grype as a binary or a sidecar container, and the Docker Engine API client.              |
| `whats_in_my_image/report.py`, `html_report.py` | The report model, and the HTML renderer.                                                                  |
| `tests/`                                        | Offline tests that build synthetic images.                                                                |
| `fuzz/`                                         | Fuzz targets (Atheris) for the code that reads untrusted image contents.                                  |
| `testbed/`                                      | The [local testbed](testbed.md) for trying changes against real images.                                   |
| `contrib/`                                      | The `wimi-docker` wrapper.                                                                                |
| `.github/`                                      | Workflows, rulesets, Dependabot, and the hash-locked tool versions CI installs (`.github/requirements/`). |
| `docs/`, `mkdocs.yml`                           | This documentation site.                                                                                  |

## Checks

```bash
python3 -m unittest discover -s tests     # offline tests with synthetic images
ruff check . && ruff format --check .     # lint and formatting
bandit -c pyproject.toml -r whats_in_my_image
```

CI installs the exact tool versions in `.github/requirements/` (hash-locked); install from there to match it. GitHub
Actions runs these on every push and pull request, along with tests on Python 3.9 to 3.14, CodeQL, Trivy,
Gitleaks, workflow security checks and OpenSSF Scorecard. Findings appear under the repository's
**Security → Code scanning** tab.

To try changes against real images, set up the [local testbed](testbed.md).

## Fuzzing

`fuzz/` holds coverage-guided fuzz targets, written with [Atheris](https://github.com/google/atheris), for everything
that reads untrusted image contents:

* `fuzz_image.py` builds a small image from each input (layer tars, whiteouts, symlinks, build history) with files at
  the paths `wimi` reads package metadata from, and runs the whole walk and analysis on it.
* `fuzz_parsers.py` feeds raw bytes to each parser on its own: os-release, dpkg, apk, Python, npm, Java archives, Go
  build info, and RPM headers, signatures and databases.

Any exception that escapes is a crash, except where `wimi` catches it on purpose (an unreadable image, a corrupt RPM
database). The *Fuzzing* workflow runs each target for two minutes on pull requests that change the code and for half
an hour every week, and uploads any crashing input as an artifact. To run one locally (Atheris has wheels for Python
3.12 to 3.14 on Linux):

```bash
python3 -m venv .venv-fuzz && .venv-fuzz/bin/pip install --require-hashes -r .github/requirements/fuzz.txt
PYTHONPATH=. .venv-fuzz/bin/python fuzz/fuzz_image.py -max_total_time=60
PYTHONPATH=. .venv-fuzz/bin/python fuzz/fuzz_parsers.py /path/to/crash-file   # replay a crash
```

A crash found by fuzzing is a bug: fix it with a test in `tests/` that reproduces it, as for any other bug.

For where the project is heading and what to pick up next, see the [roadmap](roadmap.md).

## Working on the documentation

The site is built with [Material for MkDocs](https://squidfunk.github.io/mkdocs-material/). The pinned, hash-locked
build dependencies are in `docs/requirements.txt`.

```bash
python3 -m venv .venv-docs
.venv-docs/bin/pip install --require-hashes -r docs/requirements.txt
.venv-docs/bin/mkdocs serve                 # live preview at http://127.0.0.1:8000
.venv-docs/bin/mkdocs build --strict        # what CI runs
```

* The [command line reference](../reference/cli.md) is generated from `wimi --help` by `docs/hooks.py`, so update the
  help text in `cli.py` rather than the page.
* [Security](security.md) and the [Changelog](changelog.md) are included from `SECURITY.md` and `CHANGELOG.md`.
* `docs/sample-report.html` is a real report, linked from the site. Regenerate it when the report changes.
* Every pull request builds the site in strict mode, and merges to `main` publish it to GitHub Pages.

To update the docs dependencies, edit `docs/requirements.in` and regenerate the lock file:

```bash
pip-compile --generate-hashes --strip-extras docs/requirements.in -o docs/requirements.txt
```
