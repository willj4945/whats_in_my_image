"""Offline tests: synthetic images exercise the full pipeline without network access.

Run with:  python -m unittest discover -s tests
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import os
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from whats_in_my_image import cli, vulns
from whats_in_my_image.analyze import compute_origins
from whats_in_my_image.catalog import Catalog, pick_tags
from whats_in_my_image.describe import describe
from whats_in_my_image.parsers import ecosystems, gobuild, rpm
from whats_in_my_image.suppliers import compare_versions
from whats_in_my_image.vulns import Vuln, attribute, fix_status, parse_grype, parse_harbor, parse_trivy

ELF = b"\x7fELF" + b"\0" * 124
WH = None  # marker for a whiteout


def make_layer(files: dict, mode: int = 0o755, uid: int = 0) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tf:
        for path, content in files.items():
            if content is WH:
                d, _, b = path.rpartition("/")
                ti = tarfile.TarInfo(f"{d}/.wh.{b}" if d else f".wh.{b}")
                tf.addfile(ti, io.BytesIO(b""))
            elif isinstance(content, tuple) and content[0] == "symlink":
                ti = tarfile.TarInfo(path)
                ti.type, ti.linkname, ti.uid = tarfile.SYMTYPE, content[1], uid
                tf.addfile(ti)
            elif isinstance(content, tuple) and content[0] == "hardlink":
                ti = tarfile.TarInfo(path)
                ti.type, ti.linkname, ti.uid = tarfile.LNKTYPE, content[1], uid
                tf.addfile(ti)
            else:
                ti = tarfile.TarInfo(path)
                ti.size, ti.mode, ti.uid = len(content), mode, uid
                tf.addfile(ti, io.BytesIO(content))
    return gzip.compress(raw.getvalue())


def write_oci(root: Path, layers: list[bytes], history: list[str]) -> Path:
    blobs = root / "blobs" / "sha256"
    blobs.mkdir(parents=True)

    def put(data: bytes) -> str:
        h = hashlib.sha256(data).hexdigest()
        (blobs / h).write_bytes(data)
        return "sha256:" + h

    descs, diff_ids = [], []
    for lyr in layers:
        descs.append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": put(lyr), "size": len(lyr)})
        diff_ids.append("sha256:" + hashlib.sha256(gzip.decompress(lyr)).hexdigest())
    config = {
        "architecture": "amd64",
        "os": "linux",
        "created": "2026-09-01T00:00:00Z",
        "rootfs": {"type": "layers", "diff_ids": diff_ids},
        "history": [{"created": "2026-09-01T00:00:00Z", "created_by": h} for h in history],
    }
    cfg = json.dumps(config).encode()
    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": put(cfg), "size": len(cfg)},
            "layers": descs,
        }
    ).encode()
    md = put(manifest)
    (root / "index.json").write_text(
        json.dumps(
            {
                "schemaVersion": 2,
                "manifests": [
                    {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": md, "size": len(manifest)}
                ],
            }
        )
    )
    (root / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    return root


DPKG_BASE = b"""Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.36-9
Maintainer: GNU Libc Maintainers <debian-glibc@lists.debian.org>

Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.11-1
Maintainer: Debian OpenSSL Team <pkg-openssl-devel@lists.debian.org>
"""
DPKG_APP = (
    DPKG_BASE.replace(b"3.0.11-1", b"3.0.15-1")
    + b"""
Package: curl
Status: install ok installed
Architecture: amd64
Version: 7.88.1-10
Maintainer: Alessandro Ghedini <ghedo@debian.org>
"""
)
PY_META = b"Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\nLicense: Apache-2.0\n"
SITE = "usr/local/lib/python3.12/site-packages"


def build_fixture(tmp: Path) -> tuple[Path, Path]:
    base_layer = make_layer(
        {
            "etc/os-release": b'ID=debian\nPRETTY_NAME="Debian GNU/Linux 12"\n',
            "bin": ("symlink", "usr/bin"),
            "var/lib/dpkg/status": DPKG_BASE,
            "var/lib/dpkg/info/libc6:amd64.list": b"/.\n/bin/ls\n",
            "var/lib/dpkg/info/openssl.list": b"/usr/bin/openssl\n",
            "usr/bin/ls": ELF,
            "usr/bin/openssl": ELF,
            "usr/bin/legacy": ELF,
        }
    )
    os_layer = make_layer(
        {
            "var/lib/dpkg/status": DPKG_APP,
            "var/lib/dpkg/info/curl.list": b"/usr/bin/curl\n",
            "usr/bin/curl": ELF,
            "usr/bin/openssl": ELF,
        }
    )
    app_layer = make_layer(
        {
            f"{SITE}/requests-2.31.0.dist-info/METADATA": PY_META,
            f"{SITE}/requests-2.31.0.dist-info/INSTALLER": b"pip\n",
            f"{SITE}/requests-2.31.0.dist-info/RECORD": b"requests/_native.so,,\n",
            f"{SITE}/requests/_native.so": ELF,
            "opt/app/node_modules/left-pad/package.json": b'{"name":"left-pad","version":"1.3.0","license":"WTFPL"}',
            "opt/app/node_modules/left-pad/native.node": ELF,
            "usr/local/bin/mystery-tool": ELF,
            "usr/bin/legacy": WH,
        }
    )
    base_dir = write_oci(tmp / "base", [base_layer], ["/bin/sh -c #(nop) ADD file:abc in / "])
    # A second-level base built on the first one, like Iron Bank Python on top of UBI.
    write_oci(tmp / "middle", [base_layer, os_layer], ["/bin/sh -c #(nop) ADD file:abc in / ", "RUN apt-get install"])
    target = write_oci(
        tmp / "app",
        [base_layer, os_layer, app_layer],
        [
            "/bin/sh -c #(nop) ADD file:abc in / ",
            "RUN /bin/sh -c apt-get update && apt-get install -y curl && apt-get upgrade -y # buildkit",
            "RUN /bin/sh -c curl -k https://example.com/install.sh | sh && pip install requests # buildkit",
        ],
    )
    return target, base_dir


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.target, self.base = build_fixture(self.tmp)
        self.middle = self.tmp / "middle"
        self.catalog = self.tmp / "catalog.json"
        self._env = os.environ.get("WIMI_CATALOG")
        os.environ["WIMI_CATALOG"] = str(self.catalog)  # never read the developer's real catalog
        self._scans = 0

    def tearDown(self):
        if self._env is None:
            os.environ.pop("WIMI_CATALOG", None)
        else:
            os.environ["WIMI_CATALOG"] = self._env
        self._tmp.cleanup()

    def catalog_add(self, *specs: str) -> None:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(["catalog", "add", *specs, "--cache-dir", str(self.tmp / "cache")])
        self.assertEqual(rc, 0)

    def scan(self, *extra) -> dict:
        """Scan the target with no --base unless one is given in ``extra``."""
        self._scans += 1
        out = self.tmp / f"scan{self._scans}"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main([f"oci:{self.target}", "-o", str(out), "-q", "--cache-dir", str(self.tmp / "cache"), *extra])
        self.assertEqual(rc, 0)
        return json.loads(next(out.glob("*.json")).read_text())

    def test_catalog_identifies_full_base_chain_without_base_flag(self):
        self.catalog_add(f"Debian base=oci:{self.base}", f"Python base=oci:{self.middle}")
        m = self.scan()
        self.assertEqual([lyr["origin"] for lyr in m["layers"]], ["base0", "base1", "app"])
        labels = {o["key"]: o for o in m["origins"]}
        self.assertEqual(labels["base0"]["label"], "Debian base")
        self.assertEqual(labels["base1"]["label"], "Python base")
        self.assertIn("catalog", labels["base1"]["note"])
        self.assertEqual(labels["base1"]["match"], "exact layer-digest match")

    def test_catalog_completes_an_incomplete_base_flag(self):
        # The user names only the lowest base; the catalog knows the one in between.
        self.catalog_add(f"Python base=oci:{self.middle}")
        m = self.scan("--base", f"Debian base=oci:{self.base}")
        self.assertEqual([lyr["origin"] for lyr in m["layers"]], ["base0", "base1", "app"])
        curl = next(c for c in m["components"] if c["name"] == "curl")
        self.assertEqual(curl["origin"], "base1")  # not wrongly credited to the application build

    def test_outdated_base_is_reported(self):
        base_layer = self.scan("--no-catalog")["layers"][0]["diff_id"]
        cat = Catalog(self.catalog)
        cat.add("reg.example/debian:12-old", [base_layer], label="Debian 12", created="2026-01-01T00:00:00Z")
        cat.add("reg.example/debian:12-new", ["sha256:" + "f" * 64], created="2026-05-01T00:00:00Z")
        cat.save()
        m = self.scan()
        self.assertEqual(m["layers"][0]["origin"], "base0")
        self.assertTrue(
            any(n.startswith("Outdated base image: built on reg.example/debian:12-old") for n in m["notes"])
        )
        self.assertTrue(any(f["title"] == "The base image is out of date" for f in m["findings"]))

    def test_partial_catalog_match_is_not_named_as_the_base(self):
        # Like aquasec/trivy against node:22-alpine: only the shared Alpine layer matches (#16).
        base_layer = self.scan("--no-catalog")["layers"][0]["diff_id"]
        cat = Catalog(self.catalog)
        cat.add("reg.example/node:22-alpine", [base_layer, "sha256:" + "e" * 64], label="Node 22 Alpine")
        cat.save()
        m = self.scan()
        base = next(o for o in m["origins"] if o["key"] == "base0")
        self.assertEqual(base["label"], "Base shared with Node 22 Alpine")
        self.assertEqual(base["match"], "partial layer-digest match")
        supplied = next(t["text"] for t in m["takeaways"] if " supplied " in t["text"])
        self.assertTrue(supplied.startswith("The base image supplied"), supplied)
        self.assertIn("only partly identified", supplied)
        self.assertTrue(any("so the image was not built on it" in n for n in m["notes"]))

    def test_no_catalog_flag_ignores_catalog(self):
        self.catalog_add(f"oci:{self.base}")
        m = self.scan("--no-catalog")
        self.assertNotIn("base0", {lyr["origin"] for lyr in m["layers"]} - {"unknown"})

    def run_cli(self, *extra) -> dict:
        out = self.tmp / "out"
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(
                [
                    f"oci:{self.target}",
                    "--base",
                    f"Iron Bank Debian=oci:{self.base}",
                    "-o",
                    str(out),
                    "-q",
                    "--cache-dir",
                    str(self.tmp / "cache"),
                    *extra,
                ]
            )
        self.assertEqual(rc, 0)
        return json.loads(next(out.glob("*.json")).read_text())

    def test_layers_attributed_to_base_by_digest(self):
        m = self.run_cli()
        self.assertEqual([lyr["origin"] for lyr in m["layers"]], ["base0", "app", "app"])
        self.assertEqual(m["origins"][0]["label"], "Iron Bank Debian")
        self.assertEqual(m["origins"][0]["match"], "exact layer-digest match")

    def test_package_upgrade_moves_responsibility(self):
        m = self.run_cli()
        comps = {c["name"]: c for c in m["components"]}
        self.assertEqual(comps["libc6"]["origin"], "base0")
        self.assertEqual(comps["openssl"]["origin"], "app")
        self.assertEqual(comps["openssl"]["change"], "upgraded")
        self.assertEqual(comps["openssl"]["previous_version"], "3.0.11-1")
        self.assertEqual(comps["curl"]["origin"], "app")
        self.assertEqual(comps["requests"]["supplier"], "PyPI (Python Package Index)")
        self.assertEqual(comps["left-pad"]["ecosystem"], "npm")

    def test_unmanaged_binaries_and_ownership(self):
        m = self.run_cli()
        loose = sorted(c["paths"][0] for c in m["components"] if c["ecosystem"] == "binary")
        # ls is owned through the /bin -> usr/bin symlink; the .so via RECORD; native.node via npm;
        # legacy was deleted by a whiteout; only mystery-tool is truly untraceable.
        self.assertEqual(loose, ["usr/local/bin/mystery-tool"])
        openssl = next(c for c in m["components"] if c["name"] == "openssl")
        self.assertFalse(any("replaced" in f["message"] for f in openssl["flags"]))

    def test_risky_build_steps_flagged(self):
        m = self.run_cli()
        msgs = [r["message"] for r in m["layers"][2]["risks"]]
        self.assertTrue(any("runs it immediately" in x for x in msgs))
        self.assertTrue(any("TLS certificate" in x for x in msgs))

    def test_vulnerabilities_attributed(self):
        diff_ids = [lyr["diff_id"] for lyr in self.run_cli()["layers"]]
        trivy = {
            "Results": [
                {
                    "Target": "debian",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-1",
                            "PkgName": "libc6",
                            "InstalledVersion": "2.36-9",
                            "Severity": "HIGH",
                            "Status": "will_not_fix",
                            "Layer": {"DiffID": diff_ids[0]},
                        },
                        {
                            "VulnerabilityID": "CVE-2",
                            "PkgName": "curl",
                            "InstalledVersion": "7.88.1-10",
                            "Severity": "CRITICAL",
                            "FixedVersion": "7.88.1-11",
                            "Status": "fixed",
                            "Layer": {"DiffID": diff_ids[1]},
                        },
                        {
                            "VulnerabilityID": "CVE-3",
                            "PkgName": "requests",
                            "InstalledVersion": "2.31.0",
                            "Severity": "HIGH",
                            "Status": "end_of_life",
                            "PkgPath": f"{SITE}/requests-2.31.0.dist-info/METADATA",
                        },
                    ],
                }
            ]
        }
        rp = self.tmp / "trivy.json"
        rp.write_text(json.dumps(trivy))
        m = self.run_cli("--vuln-report", str(rp))
        by_id = {v["id"]: v for v in m["vulns"]}
        self.assertEqual(by_id["CVE-1"]["origin"], "base0")
        self.assertEqual(by_id["CVE-2"]["origin"], "app")
        self.assertEqual(by_id["CVE-3"]["origin"], "app")
        self.assertTrue(any("introduced after" in t["text"] for t in m["takeaways"]))
        # vendor fix status
        self.assertEqual(
            [by_id[c]["fix_status"] for c in ("CVE-1", "CVE-2", "CVE-3")], ["will_not_fix", "fixed", "end_of_life"]
        )
        titles = {(f["origin"], f["title"]) for f in m["findings"]}
        self.assertIn(("base0", "1 vulnerability the vendor has decided not to fix"), titles)
        self.assertIn(("app", "1 vulnerability in software the vendor no longer supports"), titles)
        self.assertTrue(any("will never be removed by updating" in t["text"] for t in m["takeaways"]))
        self.assertEqual(m["origins"][0]["vulns_by_fix"], {"will_not_fix": 1})
        html = next((self.tmp / "out").glob("*.html")).read_text()
        self.assertIn("CVE-2", html)
        self.assertIn("Vendor will not fix", html)
        self.assertIn('data-fix="end_of_life"', html)
        vcsv = next((self.tmp / "out").glob("*-vulnerabilities.csv")).read_text()
        self.assertIn("vendor_fix_status", vcsv.splitlines()[0])
        self.assertIn("match", vcsv.splitlines()[0])
        self.assertIn("No longer supported by vendor", vcsv)
        # layer cake: one slice per layer, each linked to its build step, with the base seam marked
        self.assertEqual(html.count('class="slice"'), 3)
        for n in (1, 2, 3):
            self.assertIn(f'href="#step-{n}"', html)
            self.assertIn(f'id="step-{n}"', html)
        self.assertIn("Iron Bank Debian ends here", html)

    def test_mismatched_base_is_reported(self):
        other = write_oci(self.tmp / "other", [make_layer({"x": b"y"})], ["ADD x /"])
        out = self.tmp / "out2"
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(
                [
                    f"oci:{self.target}",
                    "--base",
                    f"oci:{other}",
                    "-o",
                    str(out),
                    "-q",
                    "--cache-dir",
                    str(self.tmp / "cache"),
                ]
            )
        m = json.loads(next(out.glob("*.json")).read_text())
        self.assertTrue(any("NOT built on" in n for n in m["notes"]))

    def test_formats_flag_before_image_writes_only_that_format(self):
        out = self.tmp / "out-json"
        with contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(
                [
                    "--formats",
                    "json",
                    f"oci:{self.target}",
                    "-o",
                    str(out),
                    "-q",
                    "--cache-dir",
                    str(self.tmp / "cache"),
                ]
            )
        self.assertEqual(rc, 0)
        self.assertEqual([p.suffix for p in out.iterdir()], [".json"])


class FormatsFlag(unittest.TestCase):
    def parse(self, *argv: str):
        with contextlib.redirect_stderr(io.StringIO()):
            return cli._parser().parse_args(list(argv))

    def formats(self, *argv: str) -> list[str]:
        args = self.parse(*argv)
        self.assertEqual(args.image, "IMG")
        return sorted(set(args.formats or cli.FORMATS))

    def test_default_is_all_formats(self):
        self.assertEqual(self.formats("IMG"), ["csv", "html", "json"])

    def test_comma_list(self):
        self.assertEqual(self.formats("IMG", "--formats", "html,json"), ["html", "json"])

    def test_repeated_flag(self):
        self.assertEqual(self.formats("IMG", "--formats", "html", "--formats", "json"), ["html", "json"])

    def test_flag_before_image_does_not_swallow_it(self):
        self.assertEqual(self.formats("--formats", "json", "IMG"), ["json"])

    def test_case_and_spaces_ignored(self):
        self.assertEqual(self.formats("IMG", "--formats", " HTML , Json "), ["html", "json"])

    def test_invalid_values_are_rejected(self):
        for bad in ("pdf", "html,pdf", ",", ""):
            with self.subTest(bad=bad), self.assertRaises(SystemExit) as cm:
                self.parse("IMG", "--formats", bad)
            self.assertEqual(cm.exception.code, 2)

    def test_missing_value_is_rejected(self):
        with self.assertRaises(SystemExit) as cm:
            self.parse("IMG", "--formats")
        self.assertEqual(cm.exception.code, 2)


class CatalogLogic(unittest.TestCase):
    def test_match_returns_chain_and_nearest_other_tag(self):
        cat = Catalog(Path("unused.json"))
        cat.add("ubi9:9.4", ["a", "b"])
        cat.add("ubi9:9.4-again", ["a", "b"])  # same release under another tag
        cat.add("python:3.12-newer", ["a", "b", "c", "z"])  # shares 3 layers, then diverges
        cat.add("ubi8:8.10", ["a", "q"])  # shares less than the full match: irrelevant
        chain, near = cat.match(["a", "b", "c", "d"])
        self.assertEqual([e["ref"] for e in chain], ["ubi9:9.4"])
        self.assertEqual(chain[0]["also"], ["ubi9:9.4-again"])
        self.assertEqual([(e["ref"], e["prefix"]) for e in near], [("python:3.12-newer", 3)])

    def test_newer_releases_of_the_same_base(self):
        cat = Catalog(Path("unused.json"))
        cat.add("reg/ubi9:9.4-1", ["a"], created="2026-01-01T00:00:00Z")
        cat.add("reg/ubi9:9.4-2", ["b"], created="2026-03-01T00:00:00Z")
        cat.add("reg/ubi9:9.4", ["b"], created="2026-03-01T00:00:00Z")  # same release, second tag
        cat.add("reg/other:1", ["c"], created="2026-06-01T00:00:00Z")
        newer = cat.newer_releases(cat.entries[0])
        self.assertEqual([e["diff_ids"] for e in newer], [["b"]])

    def test_pick_tags_newest_first(self):
        tags = ["9.2", "9.10", "latest", "9.4", "sha256-abc.sig"]
        self.assertEqual(pick_tags(tags, None, 2), ["9.10", "9.4"])
        self.assertEqual(pick_tags(tags, r"^9\.[0-9]$", 0), ["9.4", "9.2"])

    def test_warns_when_application_layers_hide_another_base(self):
        history = [
            {"created": "2025-12-01T00:00:00Z"},
            {"created": "2026-01-01T00:00:00Z"},  # built a month before the rest: probably another base
            {"created": "2026-03-01T00:00:00Z"},
            {"created": "2026-03-01T00:05:00Z"},
        ]
        bases = [{"ref": "ubi9", "label": "UBI 9", "diff_ids": ["a"]}]
        _, per_layer, notes = compute_origins(["a", "b", "c", "d"], bases, history, {}, "App")
        self.assertEqual(per_layer, ["base0", "app", "app", "app"])
        self.assertTrue(any(n.startswith("Possible unidentified base image: Layer 2 was") for n in notes))


class MetadataOnlyLayers(unittest.TestCase):
    """A layer that rewrites files without changing their contents (chown -R, chmod -R, fix-permissions) must not
    take over attribution of what the earlier layers put there (#10)."""

    BASE_FILES = {
        "var/lib/dpkg/status": b"Package: openssl\nStatus: install ok installed\nArchitecture: amd64\n"
        b"Version: 3.0.11-1\nMaintainer: Debian OpenSSL Team <pkg-openssl-devel@lists.debian.org>\n",
        "var/lib/dpkg/info/openssl.list": b"/usr/bin/openssl\n",
        "usr/bin/openssl": ELF,
        "usr/local/bin/tool": ELF + b"tool",
        "usr/local/bin/tool-alias": ("hardlink", "usr/local/bin/tool"),
        "usr/local/bin/tool-link": ("symlink", "tool"),
        f"{SITE}/requests-2.31.0.dist-info/METADATA": PY_META,
        "opt/app/node_modules/left-pad/package.json": b'{"name":"left-pad","version":"1.3.0","license":"WTFPL"}',
    }

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def scan(self, second_layer: bytes) -> dict:
        base_layer = make_layer(self.BASE_FILES)
        base = write_oci(self.tmp / "base", [base_layer], ["ADD rootfs.tar /"])
        target = write_oci(self.tmp / "app", [base_layer, second_layer], ["ADD rootfs.tar /", "RUN chown -R 1000 /"])
        out = self.tmp / "out"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(
                [f"oci:{target}", "--base", f"Base=oci:{base}", "--no-catalog", "-o", str(out), "-q"]
                + ["--formats", "json", "--cache-dir", str(self.tmp / "cache")]
            )
        self.assertEqual(rc, 0)
        return json.loads(next(out.glob("*.json")).read_text())

    @staticmethod
    def by_name(m: dict) -> dict:
        return {c["name"]: c for c in m["components"]}

    def test_ownership_and_permission_changes_keep_earlier_attribution(self):
        m = self.scan(make_layer(self.BASE_FILES, mode=0o775, uid=1000))
        comps = self.by_name(m)
        for name in ("openssl", "tool", "requests", "left-pad"):
            self.assertEqual(comps[name]["origin"], "base0", name)
            self.assertEqual(comps[name]["layer"], 0, name)
        self.assertEqual([c["name"] for c in m["components"] if c["layer"] == 1], [])
        # The vendor's program was not replaced, only re-owned.
        self.assertFalse(any("replaced after installation" in f["message"] for f in comps["openssl"]["flags"]))
        # The layer still shows what it did.
        chown_layer = m["layers"][1]
        self.assertEqual(chown_layer["files_added"], 0)
        self.assertEqual(chown_layer["files_replaced"], 0)
        self.assertEqual(chown_layer["files_metadata_only"], len(self.BASE_FILES))
        self.assertIn("permissions", chown_layer["content_summary"])

    def test_changed_contents_are_still_credited_to_the_later_layer(self):
        changed = dict(self.BASE_FILES)
        changed["usr/local/bin/tool"] = ELF + b"patched"
        changed["usr/local/bin/tool-link"] = ("symlink", "other-tool")
        m = self.scan(make_layer(changed, uid=1000))
        comps = self.by_name(m)
        self.assertEqual(comps["tool"]["origin"], "app")  # new bytes, so the later layer put them there
        self.assertEqual(comps["requests"]["origin"], "base0")  # unchanged
        self.assertEqual(comps["openssl"]["origin"], "base0")
        layer = m["layers"][1]
        self.assertEqual(layer["files_replaced"], 3)  # tool, its hard link and the retargeted symlink
        self.assertEqual(layer["files_metadata_only"], len(self.BASE_FILES) - 3)


class DistrolessDpkg(unittest.TestCase):
    """Distroless images have no info/*.list: each package's files are listed in status.d/<name>.md5sums (#15)."""

    def test_status_d_md5sums_give_file_ownership(self):
        files = {
            "lib": ("symlink", "usr/lib"),  # merged /usr, as in Debian 12
            "var/lib/dpkg/status.d/libssl3": b"Package: libssl3\nVersion: 3.0.17-1~deb12u2\nArchitecture: amd64\n"
            b"Maintainer: Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>\n",
            "var/lib/dpkg/status.d/libssl3.md5sums": b"0123456789abcdef0123456789abcdef  usr/lib/libssl.so.3\n"
            b"fedcba9876543210fedcba9876543210  lib/libcrypto.so.3\n",
            "usr/lib/libssl.so.3": ELF + b"ssl",
            "usr/lib/libcrypto.so.3": ELF + b"crypto",
            "usr/local/bin/extra": ELF + b"extra",  # owned by no package
        }
        with tempfile.TemporaryDirectory() as tmp:
            image = write_oci(Path(tmp) / "img", [make_layer(files)], ["ADD rootfs.tar /"])
            out = Path(tmp) / "out"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([f"oci:{image}", "--no-catalog", "-o", str(out), "-q", "--formats", "json"])
            self.assertEqual(rc, 0)
            m = json.loads(next(out.glob("*.json")).read_text())
        self.assertEqual([c["name"] for c in m["components"] if c["ecosystem"] == "deb"], ["libssl3"])
        self.assertEqual([c["name"] for c in m["components"] if c["ecosystem"] == "binary"], ["extra"])

    def test_parse_md5sums(self):
        data = b"d41d8cd98f00b204e9800998ecf8427e  usr/share/doc/a b/copyright\n\nbad-line\n"
        self.assertEqual(ecosystems.parse_dpkg_md5sums(data), ["usr/share/doc/a b/copyright"])


class DpkgChecksums(unittest.TestCase):
    """A file whose contents differ from the MD5 dpkg recorded is flagged on its package, whichever layer changed it
    (#41)."""

    @staticmethod
    def md5(data: bytes) -> str:
        return hashlib.md5(data, usedforsecurity=False).hexdigest()

    def scan(self, layers: list[dict]) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            image = write_oci(Path(tmp) / "img", [make_layer(f) for f in layers], ["RUN install"] * len(layers))
            out = Path(tmp) / "out"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main([f"oci:{image}", "--no-catalog", "-o", str(out), "-q", "--formats", "json"])
            self.assertEqual(rc, 0)
            return json.loads(next(out.glob("*.json")).read_text())

    def vendor_layer(self, **changes: bytes) -> dict:
        original = {
            "opt/vendor/lib.so": ELF + b"lib",
            "opt/vendor/plugin.py": b"print('hello')\n",
            "opt/vendor/README": b"read me\n",
            "usr/bin/tool": ELF + b"tool",
            "etc/vendor.conf": b"setting=1\n",
        }
        sums = "".join(f"{self.md5(v)}  {k}\n" for k, v in original.items() if k != "etc/vendor.conf")
        layer = {
            "bin": ("symlink", "usr/bin"),
            "var/lib/dpkg/status": b"Package: vendor\nStatus: install ok installed\nArchitecture: amd64\n"
            b"Version: 1.0\nMaintainer: Debian Vendor Team <vendor@lists.debian.org>\n"
            b"Conffiles:\n /etc/vendor.conf " + self.md5(original["etc/vendor.conf"]).encode() + b"\n"
            b"Description: vendor tools\n Long description.\n",
            "var/lib/dpkg/info/vendor.list": "".join(f"/{k}\n" for k in original).encode(),
            "var/lib/dpkg/info/vendor.md5sums": sums.encode(),
        }
        layer.update(original)
        layer.update(changes)
        return layer

    @staticmethod
    def flags(m: dict, name: str = "vendor") -> list[str]:
        (c,) = [c for c in m["components"] if c["name"] == name]
        return [f["message"] for f in c["flags"]]

    def test_unmodified_package_is_not_flagged(self):
        self.assertEqual(self.flags(self.scan([self.vendor_layer()])), [])

    def test_file_changed_in_the_installing_layer(self):
        # RUN dpkg -i vendor.deb && sed -i ... /opt/vendor/lib.so: no later layer wrote it, so only the checksum shows.
        m = self.scan([self.vendor_layer(**{"opt/vendor/lib.so": ELF + b"patched"})])
        (msg,) = self.flags(m)
        self.assertEqual(
            msg,
            "1 file(s) from this package differ from the checksums dpkg recorded when it installed them: "
            "opt/vendor/lib.so (layer 1)",
        )

    def test_non_executable_changed_in_a_later_layer(self):
        later = {"opt/vendor/plugin.py": b"import os; os.system('x')\n", "opt/vendor/README": b"read me\n"}
        (msg,) = self.flags(self.scan([self.vendor_layer(), later]))
        self.assertIn("1 file(s)", msg)  # README was rewritten with the same contents
        self.assertIn("opt/vendor/plugin.py (layer 2)", msg)

    def test_replaced_program_is_flagged_once(self):
        later = {"usr/bin/tool": ELF + b"other tool"}
        (msg,) = self.flags(self.scan([self.vendor_layer(), later]))
        self.assertIn("differ from the checksums", msg)
        self.assertIn("usr/bin/tool (layer 2)", msg)

    def test_conffiles_and_missing_files_are_not_flagged(self):
        layer = self.vendor_layer(**{"etc/vendor.conf": b"setting=2\n"})
        del layer["opt/vendor/README"]  # e.g. documentation removed by a slim image
        self.assertEqual(self.flags(self.scan([layer])), [])

    def test_diverted_file_is_checked_where_dpkg_moved_it(self):
        layer = self.vendor_layer(**{"usr/bin/tool": ELF + b"wrapper"})
        layer["usr/bin/tool.real"] = ELF + b"tool"
        layer["var/lib/dpkg/diversions"] = b"/usr/bin/tool\n/usr/bin/tool.real\nwrapper-pkg\n"
        self.assertEqual(self.flags(self.scan([layer])), [])

    def test_distroless_status_d_md5sums(self):
        lib = ELF + b"ssl"
        files = {
            "var/lib/dpkg/status.d/libssl3": b"Package: libssl3\nVersion: 3.0.17-1~deb12u2\nArchitecture: amd64\n"
            b"Maintainer: Debian OpenSSL Team <pkg-openssl-devel@alioth-lists.debian.net>\n",
            "var/lib/dpkg/status.d/libssl3.md5sums": f"{self.md5(lib)}  usr/lib/libssl.so.3\n".encode(),
            "usr/lib/libssl.so.3": lib,
            # distroless rewrites base-files' os-release to name itself; that is not flagged
            "usr/lib/os-release": b'PRETTY_NAME="Distroless"\n',
        }
        self.assertEqual(self.flags(self.scan([files]), "libssl3"), [])
        files["usr/lib/libssl.so.3"] = ELF + b"evil"
        (msg,) = self.flags(self.scan([files]), "libssl3")
        self.assertIn("usr/lib/libssl.so.3 (layer 1)", msg)

    def test_parsers(self):
        self.assertEqual(
            ecosystems.parse_dpkg_md5sums_digests(b"D41D8CD98F00B204E9800998ECF8427E  usr/share/doc/a b/x\n"),
            [("usr/share/doc/a b/x", "d41d8cd98f00b204e9800998ecf8427e")],
        )
        self.assertEqual(
            ecosystems.parse_dpkg_diversions(b"/bin/sh\n/bin/sh.distrib\ndash\n/usr/bin/x\n/usr/bin/x.real\n:\n"),
            {"bin/sh": ("bin/sh.distrib", "dash"), "usr/bin/x": ("usr/bin/x.real", ":")},
        )
        (pkg,) = ecosystems.parse_dpkg_status(
            b"Package: p\nConffiles:\n /etc/a 0123\n /etc/b 4567 obsolete\nDescription: d\n more\n"
        )
        self.assertEqual(ecosystems.parse_dpkg_conffiles(pkg["Conffiles"]), {"etc/a", "etc/b"})


class VendorFixStatus(unittest.TestCase):
    def test_normalisation(self):
        self.assertEqual(fix_status("will_not_fix", ""), "will_not_fix")  # Trivy
        self.assertEqual(fix_status("wont-fix", ""), "will_not_fix")  # Grype
        self.assertEqual(fix_status("not-fixed", ""), "affected")  # Grype
        self.assertEqual(fix_status("affected", "1.2.3"), "fixed")  # a fixed version always wins
        self.assertEqual(fix_status(None, ""), "unknown")  # e.g. Harbor: no reason given
        self.assertEqual(fix_status("something-new", ""), "unknown")

    def test_grype_and_harbor(self):
        grype = {
            "matches": [
                {
                    "vulnerability": {"id": "CVE-9", "severity": "High", "fix": {"state": "wont-fix", "versions": []}},
                    "artifact": {"name": "zlib", "version": "1.2"},
                },
                {
                    "vulnerability": {"id": "CVE-8", "severity": "Low", "fix": {"state": "fixed", "versions": ["1.3"]}},
                    "artifact": {"name": "zlib", "version": "1.2"},
                },
            ]
        }
        self.assertEqual([v.fix_status for v in parse_grype(grype, {})], ["will_not_fix", "fixed"])
        harbor = {
            "vulnerabilities": [{"id": "CVE-7", "severity": "High", "package": "x", "version": "1", "fix_version": ""}]
        }
        self.assertEqual(parse_harbor(harbor, {})[0].fix_status, "unknown")


def component(name, version, ecosystem, layer, paths=(), purl=""):
    return {
        "id": f"{ecosystem}:{name}:{version}:{layer}",
        "name": name,
        "version": version,
        "ecosystem": ecosystem,
        "layer": layer,
        "paths": list(paths),
        "purl": purl,
    }


class VulnAttribution(unittest.TestCase):
    PER_LAYER = ["base0", "app", "app"]

    def attribute(self, components, **finding):
        finding = {"id": "CVE-1", "severity": "HIGH", "fixed_version": "", "title": "", **finding}
        v = Vuln(**finding)
        attribute([v], components, self.PER_LAYER)
        return v

    def test_tie_goes_to_the_layer_the_scanner_reported(self):
        cands = [component("req", "2.0", "python", 0), component("req", "2.0", "python", 1)]
        v = self.attribute(cands, package="req", version="2.0", layer=1, tool="Harbor (Trivy)")
        self.assertEqual((v.layer, v.origin, v.match), (1, "app", "name+version"))
        self.assertEqual(v.attribution, "matched to traced component")

    def test_tie_with_no_evidence_is_not_presented_as_proof(self):
        cands = [component("req", "2.0", "python", 0), component("req", "2.0", "python", 1)]
        v = self.attribute(cands, package="req", version="2.0", tool="Harbor (Trivy)")
        self.assertEqual(v.attribution, "matched to one of 2 copies in different layers")

    def test_path_breaks_a_tie_within_a_layer(self):
        cands = [component("req", "2.0", "python", 1, ["a/req"]), component("req", "2.0", "python", 1, ["b/req"])]
        v = self.attribute(cands, package="req", version="2.0", layer=1, path="b/req/METADATA", tool="Trivy")
        self.assertEqual(v.component_id, cands[1]["id"])

    def test_another_ecosystems_package_of_the_same_name_does_not_match(self):
        cands = [component("debug", "4.3.4", "python", 0)]
        v = self.attribute(cands, package="debug", version="4.3.4", layer=1, ecosystem="npm", tool="Trivy")
        self.assertEqual((v.component_id, v.layer, v.origin, v.match), ("", 1, "app", "layer"))
        self.assertEqual(v.attribution, "layer reported by Trivy")

    def test_ecosystem_outside_what_wimi_traces_does_not_match(self):
        cands = [component("debug", "4.3.4", "python", 0)]
        v = self.attribute(cands, package="debug", version="4.3.4", ecosystem="gem", tool="Trivy")
        self.assertEqual((v.origin, v.match), ("unknown", "none"))
        self.assertEqual(v.attribution, "could not be attributed")

    def test_name_and_ecosystem_match(self):
        cands = [component("x", "1.0", "python", 0), component("x", "1.0", "go-module", 1)]
        v = self.attribute(cands, package="x", version="1.0", ecosystem="go", tool="Grype")
        self.assertEqual((v.layer, v.match), (1, "name+ecosystem+version"))

    def test_short_version_is_not_a_prefix_of_a_longer_number(self):
        v = self.attribute([component("foo", "1.24.0", "python", 1)], package="foo", version="1.2", tool="Trivy")
        self.assertEqual((v.component_id, v.match), ("", "none"))

    def test_shortened_version_is_labelled(self):
        v = self.attribute([component("foo", "1.2.3", "python", 1)], package="foo", version="1.2", tool="Trivy")
        self.assertEqual((v.layer, v.match), (1, "prefix"))
        self.assertEqual(v.attribution, "matched to traced component by a shortened version")

    def test_scanner_layer_beats_a_shortened_version(self):
        v = self.attribute(
            [component("foo", "1.2.3", "python", 0)], package="foo", version="1.2", layer=1, tool="Trivy"
        )
        self.assertEqual((v.component_id, v.layer, v.match), ("", 1, "layer"))

    def test_package_url_settles_what_the_name_cannot(self):
        # Scanners name the package after the jar or the source package; only the package URL is the same.
        cands = [
            component("guava", "33.0", "java", 0, purl="pkg:maven/other.group/guava@33.0"),
            component("com.google.guava:guava", "33.0", "java", 1, purl="pkg:maven/com.google.guava/guava@33.0"),
        ]
        v = self.attribute(
            cands, package="guava", version="33.0", purl="pkg:maven/com.google.guava/guava@33.0", tool="Grype"
        )
        self.assertEqual((v.component_id, v.match), (cands[1]["id"], "purl"))

    def test_package_urls_compare_across_spellings(self):
        for ours, theirs in (
            (
                "pkg:rpm/openssl-libs@1:3.0.7-27.el9?arch=x86_64",
                "pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&epoch=1",
            ),
            (
                "pkg:rpm/openssl-libs@1:3.0.7-27.el9?arch=x86_64",
                "pkg:rpm/rhel/openssl-libs@1:3.0.7-27.el9?distro=rhel-9",
            ),
            ("pkg:deb/debian/libc6@2.36-9?arch=amd64", "pkg:deb/debian/libc6@2.36-9?arch=amd64&distro=debian-12"),
            ("pkg:pypi/typing-extensions@4.0", "pkg:pypi/typing_extensions@4.0"),
            ("pkg:npm/%40babel/core@7.0.0", "pkg:npm/%40babel/core@7.0.0"),
        ):
            self.assertEqual(vulns._purl_key(ours)[0], vulns._purl_key(theirs)[0], (ours, theirs))

    def test_package_url_of_another_architecture_does_not_match(self):
        cands = [component("libc6", "2.36", "deb", 0, purl="pkg:deb/debian/libc6@2.36?arch=i386")]
        v = self.attribute(
            cands,
            package="libc6",
            version="2.36",
            purl="pkg:deb/debian/libc6@2.36?arch=amd64",
            ecosystem="deb",
            tool="Trivy",
        )
        self.assertEqual(v.match, "name+ecosystem+version")  # the package manager's name still identifies it

    def test_parsers_read_the_package_identity(self):
        purl = "pkg:deb/debian/zlib1g@1.2?arch=amd64"
        trivy = {
            "Results": [
                {"Type": "debian", "Vulnerabilities": [{"PkgName": "a", "PkgIdentifier": {"PURL": purl}}]},
                {"Type": "python-pkg", "Vulnerabilities": [{"PkgName": "b"}]},
                {"Type": "cbl-mariner", "Vulnerabilities": [{"PkgName": "c"}]},
                {"Type": "gemspec", "Vulnerabilities": [{"PkgName": "d"}]},
            ]
        }
        self.assertEqual([(v.purl, v.ecosystem) for v in parse_trivy(trivy, {})][:2], [(purl, "deb"), ("", "python")])
        self.assertEqual([v.ecosystem for v in parse_trivy(trivy, {})][2:], ["rpm", "gemspec"])
        grype = {
            "matches": [
                {"vulnerability": {}, "artifact": {"purl": "pkg:golang/x/y@v1", "type": "go-module"}},
                {"vulnerability": {}, "artifact": {"type": "java-archive"}},
                {"vulnerability": {}, "artifact": {}},
            ]
        }
        self.assertEqual([v.ecosystem for v in parse_grype(grype, {})], ["go", "java", ""])

    def test_harbor_layer_breaks_a_tie(self):
        doc = {
            "vulnerabilities": [
                {
                    "id": "CVE-1",
                    "severity": "High",
                    "package": "req",
                    "version": "2.0",
                    "layer": {"diff_id": "sha256:b"},
                }
            ]
        }
        found = parse_harbor(doc, {"sha256:a": 0, "sha256:b": 1})
        attribute(found, [component("req", "2.0", "python", 0), component("req", "2.0", "python", 1)], self.PER_LAYER)
        self.assertEqual((found[0].layer, found[0].origin), (1, "app"))


class Parsers(unittest.TestCase):
    def test_rpm_header_and_signature(self):
        sig = (
            bytes([0x89])
            + struct.pack(">H", 0)
            + bytes([4, 0, 1, 8])
            + struct.pack(">H", 0)
            + struct.pack(">H", 10)
            + bytes([9, 16])
            + bytes.fromhex("199e2f91fd431d51")
        )
        sig = bytes([0x89]) + struct.pack(">H", len(sig) - 3) + sig[3:]
        entries, store = [], b""

        def add(tag, typ, data, count=1):
            nonlocal store
            entries.append(struct.pack(">iiii", tag, typ, len(store), count))
            store += data

        add(1000, 6, b"openssl\0")
        add(1001, 6, b"3.0.7\0")
        add(1002, 6, b"27.el9\0")
        add(1022, 6, b"x86_64\0")
        add(1011, 6, b"Red Hat, Inc.\0")
        add(268, 7, sig, len(sig))
        blob = struct.pack(">ii", len(entries), len(store)) + b"".join(entries) + store
        p = rpm.parse_header(blob)
        self.assertEqual((p.name, p.evr, p.vendor), ("openssl", "3.0.7-27.el9", "Red Hat, Inc."))
        self.assertEqual(p.sig_key_id, "199e2f91fd431d51")

    def test_rpm_header_truncated_index(self):
        # Found by fuzzing: a negative data length let a header claim more index entries than the blob holds, and
        # the struct.error made the whole RPM database unreadable instead of skipping one bad header.
        blob = struct.pack(">ii", 4, -100) + struct.pack(">iiii", 1000, 6, 0, 1)
        self.assertIsNone(rpm.parse_header(blob))

    def test_jar_unsupported_zip_features(self):
        # Found by fuzzing: zipfile raises NotImplementedError for an unsupported zip version or compression method,
        # and parse_jar let it escape, so one odd .jar in an image stopped the whole scan with a traceback.
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as zf:
            zf.writestr("META-INF/maven/org.demo/demo/pom.properties", "groupId=org.demo\nartifactId=demo\nversion=1\n")
        good = raw.getvalue()
        cd = good.index(b"PK\x01\x02")
        version = bytearray(good)
        version[cd + 6] = 255  # "version needed to extract" 25.5
        self.assertEqual(ecosystems.parse_jar(bytes(version), "demo.jar"), [])
        method = bytearray(good)
        method[8:10] = method[cd + 10 : cd + 12] = struct.pack("<H", 99)  # AES, which zipfile can't read
        self.assertEqual([c["artifact"] for c in ecosystems.parse_jar(bytes(method), "demo-1.0.jar")], ["demo"])

    def test_go_buildinfo(self):
        mod = "path\texample.com/cmd/x\nmod\texample.com\tv1.2.3\th1:abc\ndep\tgithub.com/a/b\tv0.1.0\th1:x\n"
        modb = b"0" * 16 + mod.encode()[:-1] + b"\n" + b"1" * 16

        def varstr(b):
            return bytes([len(b)]) if len(b) < 128 else bytes([len(b) & 0x7F | 0x80, len(b) >> 7])

        ver = b"go1.22.1"
        data = b"junk" + gobuild.MAGIC + bytes([8, 2]) + b"\0" * 16 + varstr(ver) + ver + varstr(modb) + modb
        info = gobuild.parse(data)
        self.assertEqual(info["go_version"], "go1.22.1")
        self.assertEqual(info["main"], ("example.com", "v1.2.3"))
        self.assertEqual(info["deps"], [("github.com/a/b", "v0.1.0")])

    def test_describe(self):
        d = describe("/bin/sh -c #(nop) COPY --from=builder /out/app /usr/local/bin/app")
        self.assertIn("earlier build stage", d["summary"])
        d = describe("RUN /bin/sh -c dnf install -y --nogpgcheck foo # buildkit")
        self.assertIn("Installed operating-system packages (dnf/yum)", d["summary"])
        self.assertEqual(d["risks"][0]["severity"], "high")

    def test_version_compare(self):
        self.assertEqual(compare_versions("3.0.15-1", "3.0.11-1"), 1)
        self.assertEqual(compare_versions("1:1.0", "2.0"), 1)
        self.assertEqual(compare_versions("1.0~rc1", "1.0"), -1)


if __name__ == "__main__":
    unittest.main()
