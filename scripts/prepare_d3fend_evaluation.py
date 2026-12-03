#!/usr/bin/env python3
"""Prepare reviewed D3FEND examples for the Librarian golden-data harness."""

import argparse
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

CRE_ID = re.compile(r"\b\d{3}-\d{3}\b")
D3_ID = re.compile(r"D3-[A-Z0-9]+")


def _index(items: Any, label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(items, list) or not items:
        raise ValueError(f"{label} must be a nonempty list")
    result: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError(f"{label} must contain objects with string ids")
        key = item["id"]
        if not D3_ID.fullmatch(key) or key in result:
            raise ValueError(f"invalid or duplicate {label} id: {key}")
        result[key] = item
    return result


def prepare_dataset(
    manifest: Any, reviews: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Return golden rows only when every source has an independent review."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be an object")
    version = manifest.get("version")
    if not isinstance(version, str) or not version.strip():
        raise ValueError("manifest version is required")
    sources = _index(manifest.get("techniques"), "techniques")
    reviewed = _index(reviews, "reviews")
    if sources.keys() != reviewed.keys():
        raise ValueError("reviews must cover exactly the manifest technique ids")

    rows: list[dict[str, Any]] = []
    for technique_id, source in sources.items():
        review = reviewed[technique_id]
        name = source.get("name")
        url = source.get("url")
        reviewer = review.get("reviewer")
        evidence = review.get("evidence")
        source_text = review.get("text")
        ids = review.get("cre_ids")
        if not all(
            isinstance(s, str) and s.strip()
            for s in (name, url, reviewer, evidence, source_text)
        ):
            raise ValueError(
                f"{technique_id}: name, URL, source text, reviewer and evidence are required"
            )
        parsed = urlparse(url)
        if (
            parsed.scheme != "https"
            or parsed.netloc != "d3fend.mitre.org"
            or not parsed.path.startswith("/technique/")
        ):
            raise ValueError(f"{technique_id}: expected a MITRE D3FEND technique URL")
        if CRE_ID.search(source_text) or CRE_ID.search(name):
            raise ValueError(f"{technique_id}: input contains a CRE id")
        decision = review.get("decision", "linked")
        reason = review.get("reason_code")
        if decision not in ("linked", "review"):
            raise ValueError(f"{technique_id}: invalid decision")
        if not isinstance(ids, list) or any(
            not isinstance(i, str) or not CRE_ID.fullmatch(i) for i in ids
        ):
            raise ValueError(f"{technique_id}: invalid CRE ids")
        if decision == "linked" and (not ids or reason is not None):
            raise ValueError(
                f"{technique_id}: linked outcome requires CRE ids and no reason"
            )
        if decision == "review" and (
            ids
            or reason
            not in (
                "NO_CANDIDATES",
                "BELOW_THRESHOLD",
                "ADVERSARIAL_FLAG",
                "UPDATE_AMBIGUOUS",
            )
        ):
            raise ValueError(
                f"{technique_id}: review outcome requires a reason and no CRE ids"
            )
        if len(set(ids)) != len(ids):
            raise ValueError(f"{technique_id}: duplicate CRE ids")
        rows.append(
            {
                "id": f"gold:d3fend:{technique_id}",
                "schema_version": "0.1.0",
                "slice": "positive" if decision == "linked" else "hard_negative",
                "input": {
                    "text": source_text,
                    "title_hint": name,
                    "source_standard": "OTHER",
                },
                "expected": {
                    "decision": decision,
                    "cre_ids": ids,
                    **({"reason_code": reason} if reason else {}),
                },
                "provenance": {
                    "standard_version": version,
                    "section_path": technique_id,
                    "ground_truth_source": f"{url}; reviewer: {reviewer}; evidence: {evidence}",
                },
            }
        )
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--reviews", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        reviews = json.loads(args.reviews.read_text(encoding="utf-8"))
        rows = prepare_dataset(manifest, reviews)
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(rows, output, indent=2, ensure_ascii=False)
            output.write("\n")
    except (OSError, ValueError, TypeError) as exc:
        parser.exit(2, f"error: {exc}\n")


if __name__ == "__main__":
    main()
