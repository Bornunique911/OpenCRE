import unittest
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from scripts.prepare_d3fend_evaluation import prepare_dataset
from application.utils.librarian.schemas import GoldenDatasetRow


class TestD3fendEvaluation(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest: dict[str, Any] = {
            "version": "1.6.0",
            "techniques": [
                {
                    "id": "D3-AL",
                    "name": "Account Locking",
                    "url": "https://d3fend.mitre.org/technique/d3f%3AAccountLocking/",
                }
            ],
        }
        self.reviews: list[dict[str, Any]] = [
            {
                "id": "D3-AL",
                "reviewer": "reviewer",
                "evidence": "Independent source and review",
                "text": "Temporarily disable a user account.",
                "cre_ids": ["123-456"],
            }
        ]

    def test_reviewed_source_produces_harness_row(self) -> None:
        rows = prepare_dataset(self.manifest, self.reviews)
        row = GoldenDatasetRow.model_validate(rows[0])
        self.assertEqual(row.expected.cre_ids, ["123-456"])
        self.assertEqual(row.input.source_standard, "OTHER")
        self.assertNotIn("123-456", row.input.text)

    def test_unreviewed_and_extra_records_rejected(self) -> None:
        with self.assertRaises(ValueError):
            prepare_dataset(self.manifest, [])
        with self.assertRaises(ValueError):
            prepare_dataset(
                self.manifest, self.reviews + [dict(self.reviews[0], id="D3-X")]
            )

    def test_untrusted_labels_or_leakage_rejected(self) -> None:
        changes: dict[str, Any]
        for changes in (
            {"reviewer": ""},
            {"evidence": ""},
            {"cre_ids": []},
            {"text": "See CRE 123-456"},
            {"cre_ids": ["not-an-id"]},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                prepare_dataset(self.manifest, [dict(self.reviews[0], **changes)])

    def test_duplicate_ids_rejected(self) -> None:
        with self.assertRaises(ValueError):
            prepare_dataset(self.manifest, self.reviews * 2)
        manifest = dict(self.manifest, techniques=self.manifest["techniques"] * 2)
        with self.assertRaises(ValueError):
            prepare_dataset(manifest, self.reviews)

    def test_review_outcome_without_match(self) -> None:
        review = dict(
            self.reviews[0], decision="review", reason_code="NO_CANDIDATES", cre_ids=[]
        )
        row = GoldenDatasetRow.model_validate(
            prepare_dataset(self.manifest, [review])[0]
        )
        self.assertEqual(row.expected.decision, "review")
        self.assertEqual(row.expected.reason_code, "NO_CANDIDATES")

    def test_invalid_manifest_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            prepare_dataset([], self.reviews)

    def test_cli_rejects_unreviewed_data_without_writing_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            manifest = base / "manifest.json"
            reviews = base / "reviews.json"
            output = base / "result.json"
            manifest.write_text(json.dumps(self.manifest), encoding="utf-8")
            reviews.write_text("[]", encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable,
                    "scripts/prepare_d3fend_evaluation.py",
                    "--manifest",
                    str(manifest),
                    "--reviews",
                    str(reviews),
                    "--output",
                    str(output),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(output.exists())

    def test_cli_writes_valid_dataset_without_overwriting(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            manifest = base / "manifest.json"
            reviews = base / "reviews.json"
            output = base / "gold.json"
            manifest.write_text(json.dumps(self.manifest), encoding="utf-8")
            reviews.write_text(json.dumps(self.reviews), encoding="utf-8")
            command = [
                sys.executable,
                "scripts/prepare_d3fend_evaluation.py",
                "--manifest",
                str(manifest),
                "--reviews",
                str(reviews),
                "--output",
                str(output),
            ]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            contents = output.read_text(encoding="utf-8")
            GoldenDatasetRow.model_validate(json.loads(contents)[0])
            again = subprocess.run(command, capture_output=True, text=True)
            self.assertNotEqual(again.returncode, 0)
            self.assertEqual(output.read_text(encoding="utf-8"), contents)

    def test_committed_manifest_is_valid(self) -> None:
        path = Path(
            "application/tests/librarian/fixtures/d3fend_evaluation_sources.json"
        )
        manifest = json.loads(path.read_text(encoding="utf-8"))
        reviews = [
            dict(self.reviews[0], id=entry["id"]) for entry in manifest["techniques"]
        ]
        self.assertEqual(len(prepare_dataset(manifest, reviews)), len(reviews))
