"""AES-256-GCM 字段加解密工具包（MySQL 场景）。"""

from .crypto import (
    DEFAULT_PREFIX,
    CryptoError,
    DecryptError,
    FieldCipher,
    InvalidKeyError,
    generate_key,
    key_from_text,
    key_to_text,
)
from .key_store import create_key_file, default_key_path, load_key, save_key
from .mysql_helper import MySQLFieldCrypto, SAMPLE_DDL, assert_read_only, fetch_rows
from .hash_index import index_hash

__version__ = "1.0.0"

__all__ = [
    "FieldCipher",
    "CryptoError",
    "InvalidKeyError",
    "DecryptError",
    "DEFAULT_PREFIX",
    "generate_key",
    "key_to_text",
    "key_from_text",
    "load_key",
    "save_key",
    "create_key_file",
    "default_key_path",
    "MySQLFieldCrypto",
    "fetch_rows",
    "assert_read_only",
    "SAMPLE_DDL",
    "index_hash",
    "__version__",
]
