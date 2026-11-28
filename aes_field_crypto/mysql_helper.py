"""
MySQL 侧适配：按字段加解密 + 只读查询（供图形工具取密文）。

注意：这里不直接提供"批量改写库中数据"的函数。
加密存量数据属于高风险写操作，请在你的迁移脚本里显式调用 encrypt_record() 逐行处理。
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, Optional, Sequence

from .crypto import CryptoError, FieldCipher


class MySQLFieldCrypto:
    """
    把"某个表里哪几个字段加密"这件事集中管起来，业务层就只剩 dict 进、dict 出。

    用法：
        fc = MySQLFieldCrypto(cipher, fields={"phone", "id_card"})
        row = fc.encrypt_record({"id": 1, "phone": "13800000000"})
        row = fc.decrypt_record(row)      # {'id': 1, 'phone': '13800000000'}
    """

    def __init__(self, cipher: FieldCipher, fields: Iterable[str]) -> None:
        self.cipher = cipher
        self.fields = set(fields)

    def encrypt_record(self, row: Dict[str, Any]) -> Dict[str, Any]:
        out = dict(row)
        for f in self.fields:
            v = out.get(f)
            if v is None or v == "":
                continue
            if not isinstance(v, str):
                v = str(v)
            if self.cipher.is_encrypted(v):     # 已经是密文，避免二次加密
                out[f] = v
                continue
            out[f] = self.cipher.encrypt(v)
        return out

    def decrypt_record(self, row: Dict[str, Any], *, strict: bool = False) -> Dict[str, Any]:
        out = dict(row)
        for f in self.fields:
            v = out.get(f)
            if v is None or v == "":
                continue
            try:
                out[f] = self.cipher.decrypt(v)
            except CryptoError:
                if strict:
                    raise
                # 非严格模式下保留原文，方便排查历史脏数据
        return out

    encrypt_rows = lambda self, rows: [self.encrypt_record(r) for r in rows]   # noqa: E731
    decrypt_rows = lambda self, rows: [self.decrypt_record(r) for r in rows]   # noqa: E731


# ---------------------------------------------------------------- 只读查询
_ALLOWED_STMT = {"SELECT", "SHOW", "DESC", "DESCRIBE", "EXPLAIN"}


def assert_read_only(sql: str) -> str:
    """只允许只读语句，避免图形工具被误当成改库工具。"""
    s = sql.strip()
    if not s:
        raise ValueError("SQL 不能为空")
    first = s.split(None, 1)[0].upper()
    if first not in _ALLOWED_STMT:
        raise ValueError(f"仅支持只读查询（{', '.join(sorted(_ALLOWED_STMT))}），当前为 {first}")
    if ";" in s.rstrip(";").replace(";;", ""):
        # 允许多条只读语句时再放开，这里保守处理：只跑第一条之外的直接拒绝
        raise ValueError("一次只能执行一条语句")
    return s.rstrip(";").rstrip()


def fetch_rows(
    *,
    host: str,
    port: int = 3306,
    user: str,
    password: str,
    database: str,
    sql: str,
    limit: int = 50,
    use_ssl: bool = False,
    timeout: int = 10,
) -> tuple[list[str], list[dict]]:
    """执行只读 SQL，返回 (列名, 行数据列表)。pymysql 为可选项，缺失时给出提示。"""
    try:
        import pymysql
        import pymysql.cursors
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("需要先安装 pymysql：pip install pymysql") from e

    sql = assert_read_only(sql)
    limit = max(1, min(int(limit), 1000))

    conn = pymysql.connect(
        host=host,
        port=int(port),
        user=user,
        password=password,
        database=database,
        charset="utf8mb4",
        connect_timeout=timeout,
        read_timeout=timeout,
        ssl={"ssl": {}} if use_ssl else None,
        cursorclass=pymysql.cursors.DictCursor,
    )
    try:
        with conn.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchmany(limit)
        columns = list(rows[0].keys()) if rows else (list(cur.description and [d[0] for d in cur.description]) or [])
    finally:
        conn.close()
    return columns, rows


# ---------------------------------------------------------------- 建表示例 SQL
SAMPLE_DDL = """
CREATE TABLE user_info (
    id          BIGINT       PRIMARY KEY AUTO_INCREMENT,
    username    VARCHAR(64)  NOT NULL,
    phone       VARCHAR(255) NULL COMMENT '加密字段：AG1:base64(iv+ct+tag)',
    id_card     VARCHAR(255) NULL COMMENT '加密字段',
    phone_hash  CHAR(64)     NULL COMMENT '索引字段：HMAC-SHA256(phone)，用于等值查询',
    create_time DATETIME     DEFAULT CURRENT_TIMESTAMP,
    KEY idx_phone_hash (phone_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
"""

__all__ = ["MySQLFieldCrypto", "assert_read_only", "fetch_rows", "SAMPLE_DDL"]
