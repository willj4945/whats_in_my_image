"""Fuzz the whole analysis of an image: layer tars, whiteouts, package databases, programs and build history.

Each input becomes a small synthetic image. Most of its files sit at the paths wimi reads package metadata from, so
the fuzzer reaches the dpkg, apk, RPM, Python, npm, Java and Go parsers through the same code path a real image takes.
Any exception that escapes is a crash: wimi reads untrusted images and must report a bad one, not fall over.

Run locally (Python 3.12 to 3.14):  python fuzz/fuzz_image.py -max_total_time=60
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile

import atheris

with atheris.instrument_imports():
    from whats_in_my_image.analyze import Analyzer, compute_origins
    from whats_in_my_image.sources import Image, Layer, SourceError
    from whats_in_my_image.walker import Walker

# Paths whose contents wimi parses, plus a few ordinary ones for symlinks, whiteouts and opaque directories to act on.
PATHS = [
    "etc/os-release",
    "usr/lib/os-release",
    "etc/alpine-release",
    "var/lib/dpkg/status",
    "var/lib/dpkg/status.d/base",
    "var/lib/dpkg/info/base.list",
    "var/lib/dpkg/info/base.md5sums",
    "var/lib/dpkg/diversions",
    "lib/apk/db/installed",
    "var/lib/rpm/Packages",
    "var/lib/rpm/rpmdb.sqlite",
    "var/lib/rpm/rpmdb.sqlite-wal",
    "usr/lib/sysimage/rpm/rpmdb.sqlite",
    "var/lib/dnf/history.sqlite",
    "usr/lib/python3/site-packages/demo-1.0.dist-info/METADATA",
    "usr/lib/python3/site-packages/demo-1.0.dist-info/RECORD",
    "usr/lib/python3/site-packages/demo.egg-info",
    "app/node_modules/demo/package.json",
    "app/node_modules/@scope/demo/package.json",
    "app/lib/demo.jar",
    "usr/bin/demo",
    "usr/bin",
    "bin",
    "usr/lib",
    "lib",
    "app",
    "",
]
ELF_HEADER = b"\x7fELF" + b"\x00" * 60
GO_MAGIC = b"\xff Go buildinf:"


def _tar(fdp: atheris.FuzzedDataProvider) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for _ in range(fdp.ConsumeIntInRange(0, 8)):
            path = fdp.PickValueInList(PATHS) if fdp.ConsumeBool() else fdp.ConsumeUnicodeNoSurrogates(24)
            kind = fdp.ConsumeIntInRange(0, 5)
            if kind == 1:  # whiteout of one file, or an opaque directory
                d, _, b = path.rpartition("/")
                name = ".wh..wh..opq" if fdp.ConsumeBool() else f".wh.{b}"
                info = tarfile.TarInfo(f"{d}/{name}" if d else name)
                tf.addfile(info, io.BytesIO(b""))
                continue
            info = tarfile.TarInfo(path or ".")
            info.mode = fdp.ConsumeIntInRange(0, 0o7777)
            if kind in (2, 3):
                info.type = tarfile.SYMTYPE if kind == 2 else tarfile.LNKTYPE
                info.linkname = fdp.PickValueInList(PATHS) if fdp.ConsumeBool() else fdp.ConsumeUnicodeNoSurrogates(24)
                tf.addfile(info)
            elif kind == 4:
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                data = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 4096))
                if path == "usr/bin/demo" and fdp.ConsumeBool():
                    data = ELF_HEADER + GO_MAGIC + data
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def _layer(index: int, data: bytes) -> Layer:
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    return Layer(index, digest, digest, len(data), "application/vnd.oci.image.layer.v1.tar", lambda: io.BytesIO(data))


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    layers, history = [], []
    for i in range(fdp.ConsumeIntInRange(1, 3)):
        # Mostly well-formed tars with fuzzed contents; sometimes raw bytes, to exercise the tar reader itself.
        blob = _tar(fdp) if fdp.ConsumeProbability() < 0.9 else fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 2048))
        layers.append(_layer(i, blob))
        history.append({"created_by": fdp.ConsumeUnicodeNoSurrogates(200)})
    config = {"rootfs": {"diff_ids": [lyr.diff_id for lyr in layers]}, "history": history, "config": {"Labels": {}}}
    image = Image("fuzz", "fuzz", json.dumps(config).encode(), layers)

    walker = Walker()
    try:
        walker.scan(image, log=lambda _msg: None)
    except SourceError:
        return  # a clean "can't read this image" error, which the CLI reports with exit code 2
    layer_history, _ = image.layer_history()
    origins, per_layer, _ = compute_origins(image.diff_ids, [], layer_history, image.labels, "app")
    Analyzer(image, walker, origins, per_layer).run()


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
