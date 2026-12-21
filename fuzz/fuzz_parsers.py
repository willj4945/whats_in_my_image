"""Fuzz each metadata parser on its own, with raw bytes: os-release, dpkg, apk, Python, npm, Java archives, Go build
info and RPM headers and databases.

The first byte picks the parser. Any exception that escapes is a crash, except where the caller in analyze.py catches
it on purpose (the RPM and dnf databases): those report "could not read the database" instead, so for them only hangs
and running out of memory count.

Run locally (Python 3.12 to 3.14):  python fuzz/fuzz_parsers.py -max_total_time=60
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from whats_in_my_image.parsers import ecosystems, gobuild, rpm


def _rpm_database(data: bytes) -> None:
    try:
        rpm.read_bdb(data)
    except Exception:  # mirrors Analyzer._rpm, which reports a corrupt database and carries on
        pass


TARGETS = [
    ecosystems.parse_os_release,
    ecosystems.parse_dpkg_status,
    ecosystems.parse_dpkg_list,
    ecosystems.parse_dpkg_md5sums_digests,
    ecosystems.parse_dpkg_diversions,
    lambda d: ecosystems.parse_dpkg_conffiles(d.decode("utf-8", "replace")),
    ecosystems.parse_apk_installed,
    ecosystems.parse_python_metadata,
    ecosystems.parse_record,
    ecosystems.parse_package_json,
    lambda d: ecosystems.parse_jar(d, "fuzz.jar"),
    lambda d: gobuild.parse(gobuild.MAGIC + d),
    rpm.parse_header,
    rpm.pgp_issuer_key_id,
    _rpm_database,
]


def TestOneInput(data: bytes) -> None:
    if not data:
        return
    TARGETS[data[0] % len(TARGETS)](data[1:])


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
