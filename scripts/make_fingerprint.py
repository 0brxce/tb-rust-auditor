#!/usr/bin/env python3
"""Create the stable Rust Auditor v2 fingerprint for one source candidate."""

from __future__ import annotations

import argparse
import json
import sys

from validate_run import canonical_fingerprint_basis, fingerprint_for_basis, valid_relative_path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository-identity", required=True)
    parser.add_argument("--baseline-digest", required=True)
    parser.add_argument("--primary-path", required=True)
    parser.add_argument("--primary-start-line", type=int, required=True)
    parser.add_argument("--defect-class", required=True)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args()
    if not valid_relative_path(args.primary_path) or args.primary_start_line < 1:
        parser.error("primary path must be repository-relative and line must be positive")
    basis = canonical_fingerprint_basis({
        "repository_identity": args.repository_identity,
        "baseline_digest": args.baseline_digest,
        "primary_path": args.primary_path,
        "primary_start_line": args.primary_start_line,
        "defect_class": args.defect_class,
    })
    if not basis["repository_identity"] or not basis["defect_class"]:
        parser.error("repository identity and defect class must normalize to non-empty values")
    fingerprint = fingerprint_for_basis(basis)
    if args.as_json:
        print(json.dumps({"fingerprint": fingerprint, "fingerprint_basis": basis}, sort_keys=True))
    else:
        print(fingerprint)
    return 0


if __name__ == "__main__":
    sys.exit(main())
