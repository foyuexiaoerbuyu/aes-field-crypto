"""encrypt_fields.py 鐨勮縼绉婚€昏緫鑷祴锛歱ython test_encrypt_fields.py"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aes_field_crypto import FieldCipher, generate_key, index_hash  # noqa: E402
from encrypt_fields import migrate_table  # noqa: E402


def make_rows(n=10, start=1):
    return [
        {
            "id": i,
            "phone": f"1380000{i:04d}",
            "id_card": None if i % 5 == 0 else f"13010219900101{i:04d}",
            "phone_hash": None,
        }
        for i in range(start, start + n)
    ]


class FakeDB:
    def __init__(self, rows, page=3):
        self.rows = rows
        self.page = page
        self.updates = []

    def fetch(self, last_key, size):
        rows = [r for r in self.rows if last_key is None or r["id"] > last_key]
        return rows[: min(size, self.page)]

    def update(self, rows):
        self.updates.extend(rows)


class TestMigrate(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.cipher = FieldCipher(self.key)
        self.hash_key = b"hash-secret"

    def test_encrypt_all_and_stats(self):
        db = FakeDB(make_rows(10))
        stats = migrate_table(
            fetch_batch=db.fetch,
            update_batch=db.update,
            cipher=self.cipher,
            fields=["phone", "id_card"],
            key_column="id",
            batch_size=3,
        )
        self.assertEqual(stats["total"], 10)
        self.assertEqual(stats["encrypted"], 10)
        self.assertEqual(stats["empty"], 2)  # i % 5 == 0 鐨勪袱琛?id_card 涓虹┖
        self.assertEqual(len(db.updates), 10)
        for r in db.updates:
            if r["phone"]:
                self.assertTrue(r["phone"].startswith("AG1:"))
                self.assertEqual(self.cipher.decrypt(r["phone"]), f"1380000{r['id']:04d}")

    def test_skip_already_encrypted(self):
        rows = make_rows(4)
        rows[1]["phone"] = self.cipher.encrypt(rows[1]["phone"])
        db = FakeDB(rows)
        stats = migrate_table(
            fetch_batch=db.fetch,
            update_batch=db.update,
            cipher=self.cipher,
            fields=["phone"],
            key_column="id",
            batch_size=3,
        )
        self.assertEqual(stats["already"], 1)
        self.assertEqual(stats["encrypted"], 3)
        self.assertEqual(len(db.updates), 3)

    def test_hash_fields(self):
        db = FakeDB(make_rows(4))
        stats = migrate_table(
            fetch_batch=db.fetch,
            update_batch=db.update,
            cipher=self.cipher,
            fields=["phone"],
            key_column="id",
            hash_fields={"phone": "phone_hash"},
            hash_key=self.hash_key,
        )
        expect = index_hash("13800000001", self.hash_key, namespace="phone")
        self.assertEqual(db.updates[0]["phone_hash"], expect)

    def test_idempotent(self):
        db = FakeDB(make_rows(3))
        migrate_table(
            fetch_batch=db.fetch, update_batch=db.update, cipher=self.cipher,
            fields=["phone"], key_column="id",
        )
        encrypted = {r["id"]: r["phone"] for r in db.updates}
        again = []
        second = FakeDB([{"id": k, "phone": v} for k, v in encrypted.items()])
        stats = migrate_table(
            fetch_batch=second.fetch, update_batch=second.update, cipher=self.cipher,
            fields=["phone"], key_column="id",
        )
        self.assertEqual(stats["already"], 3)
        self.assertEqual(second.updates, [])

    def test_limit(self):
        db = FakeDB(make_rows(10))
        stats = migrate_table(
            fetch_batch=db.fetch, update_batch=db.update, cipher=self.cipher,
            fields=["phone"], key_column="id", limit=5, batch_size=3,
        )
        self.assertEqual(stats["total"], 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)

