"""自测：python test_crypto.py -v"""

import base64
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aes_field_crypto.crypto import (  # noqa: E402
    DecryptError,
    FieldCipher,
    InvalidKeyError,
    generate_key,
    key_from_text,
    key_to_text,
)
from aes_field_crypto.mysql_helper import MySQLFieldCrypto  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self.key = generate_key()
        self.cipher = FieldCipher(self.key)


class TestRoundTrip(Base):
    def test_ascii(self):
        p = "13800000000"
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(p)), p)

    def test_chinese(self):
        p = "张三 / 河北省石家庄市长安区"
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(p)), p)

    def test_emoji(self):
        p = "🔒 加密测试 ✅"
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(p)), p)

    def test_long_text(self):
        p = "身份证号" * 2000
        self.assertEqual(self.cipher.decrypt(self.cipher.encrypt(p)), p)

    def test_prefix_and_shape(self):
        c = self.cipher.encrypt("hello")
        self.assertTrue(c.startswith("AG1:"))
        raw = base64.b64decode(c[4:])
        self.assertEqual(len(raw), 12 + len("hello".encode()) + 16)

    def test_empty_and_none(self):
        self.assertEqual(self.cipher.encrypt(""), "")
        self.assertEqual(self.cipher.decrypt(""), "")
        self.assertIsNone(self.cipher.encrypt(None))
        self.assertIsNone(self.cipher.decrypt(None))

    def test_newline_tolerance(self):
        c = self.cipher.encrypt("复制粘贴会带换行")
        wrapped = "\n".join(c[i:i + 40] for i in range(0, len(c), 40))
        self.assertEqual(self.cipher.decrypt(wrapped), "复制粘贴会带换行")


class TestRandomness(Base):
    def test_same_plaintext_differs(self):
        a = self.cipher.encrypt("13800000000")
        b = self.cipher.encrypt("13800000000")
        self.assertNotEqual(a, b)
        self.assertEqual(self.cipher.decrypt(a), self.cipher.decrypt(b))


class TestFailures(unittest.TestCase):
    def setUp(self):
        self.key = generate_key()
        self.cipher = FieldCipher(self.key)

    def test_wrong_key(self):
        c = self.cipher.encrypt("secret")
        other = FieldCipher(generate_key())
        with self.assertRaises(DecryptError):
            other.decrypt(c)
        self.assertIsNone(other.try_decrypt(c))

    def test_tampered(self):
        c = self.cipher.encrypt("secret")
        b64 = c[4:]
        pos = len(b64) // 2
        flipped = "A" if b64[pos] != "A" else "B"
        bad = c[:4] + b64[:pos] + flipped + b64[pos + 1:]
        with self.assertRaises(DecryptError):
            self.cipher.decrypt(bad)

    def test_truncated(self):
        c = self.cipher.encrypt("secret")
        with self.assertRaises(DecryptError):
            self.cipher.decrypt(c[:20])

    def test_not_base64(self):
        with self.assertRaises(DecryptError):
            self.cipher.decrypt("这不是密文")

    def test_aad_binding(self):
        p = FieldCipher(self.key, aad="user_info.phone")
        other = FieldCipher(self.key, aad="user_info.id_card")
        c = p.encrypt("13800000000")
        with self.assertRaises(DecryptError):
            other.decrypt(c)
        self.assertEqual(p.decrypt(c), "13800000000")


class TestKeyHandling(Base):
    def test_key_text_roundtrip(self):
        for fmt in ("base64", "hex"):
            text = key_to_text(self.key, fmt)
            self.assertEqual(key_from_text(text), self.key)

    def test_raw_32_chars(self):
        raw = "0123456789abcdef0123456789abcdef"
        cipher = FieldCipher(raw)
        self.assertEqual(cipher.decrypt(cipher.encrypt("ok")), "ok")

    def test_lenient_parse_whitespace(self):
        text = key_to_text(self.key)
        spaced = " " + text[:10] + " \n" + text[10:] + " "
        self.assertEqual(key_from_text(spaced), self.key)

    def test_bad_key(self):
        with self.assertRaises(InvalidKeyError):
            FieldCipher("tooshort")
        with self.assertRaises(InvalidKeyError):
            FieldCipher(generate_key()[:16])


class TestDetect(Base):
    def test_is_encrypted(self):
        self.assertTrue(self.cipher.is_encrypted(self.cipher.encrypt("x")))
        self.assertFalse(self.cipher.is_encrypted("13800000000"))
        self.assertFalse(self.cipher.is_encrypted(""))
        self.assertFalse(self.cipher.is_encrypted("张三"))


class TestLegacyNoPrefix(Base):
    def test_legacy_ciphertext(self):
        """老数据没有 AG1: 前缀也要能解。"""
        c = self.cipher.encrypt("legacy")
        self.assertEqual(self.cipher.decrypt(c[4:]), "legacy")


class TestMySQLHelper(Base):
    def test_fields_only(self):
        fc = MySQLFieldCrypto(self.cipher, fields={"phone", "id_card"})
        row = {"id": 1, "username": "zhangsan", "phone": "13800000000", "id_card": "130102199001011234"}
        enc = fc.encrypt_record(row)
        self.assertEqual(enc["username"], "zhangsan")
        self.assertTrue(enc["phone"].startswith("AG1:"))
        dec = fc.decrypt_record(enc)
        self.assertEqual(dec["phone"], row["phone"])
        self.assertEqual(dec["id_card"], row["id_card"])

    def test_idempotent_encrypt(self):
        fc = MySQLFieldCrypto(self.cipher, fields={"phone"})
        enc1 = fc.encrypt_record({"phone": "13800000000"})
        enc2 = fc.encrypt_record(enc1)
        self.assertEqual(enc1["phone"], enc2["phone"])

    def test_null_and_empty_untouched(self):
        fc = MySQLFieldCrypto(self.cipher, fields={"phone"})
        row = fc.encrypt_record({"phone": None})
        self.assertIsNone(row["phone"])
        self.assertEqual(fc.decrypt_record(row)["phone"], None)


class TestReadOnlyGuard(unittest.TestCase):
    def test_reject_write(self):
        from aes_field_crypto.mysql_helper import assert_read_only
        for sql in ("UPDATE t SET a=1", "DELETE FROM t", "INSERT INTO t VALUES (1)",
                    "DROP TABLE t", "select 1; delete from t"):
            with self.assertRaises(ValueError):
                assert_read_only(sql)

    def test_allow_select(self):
        from aes_field_crypto.mysql_helper import assert_read_only
        self.assertEqual(assert_read_only("select * from t;"), "select * from t")


if __name__ == "__main__":
    unittest.main(verbosity=2)
