"""
业务侧接入示例（MySQL + pymysql）。

默认是"演练模式"：只打印将要执行的 SQL 和加密结果，不连库、不写库。
确认无误后加 --run 才真正读写数据库：

    set DB_HOST=127.0.0.1
    set DB_USER=app_user
    set DB_PWD=xxxx
    set DB_NAME=demo
    set AES_FIELD_KEY=<base64密钥>

    python example_usage.py          演练
    python example_usage.py --run    真正执行
"""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aes_field_crypto import (
    FieldCipher,
    MySQLFieldCrypto,
    generate_key,
    index_hash,
    key_to_text,
    load_key,
)

FIELDS = {"phone", "id_card"}          # 需要加密的字段
HASH_FIELDS = {"phone": "phone_hash"}  # 需要可检索的字段 -> 哈希列

INSERT_SQL = """
INSERT INTO user_info (username, phone, phone_hash, id_card)
VALUES (%(username)s, %(phone)s, %(phone_hash)s, %(id_card)s)
"""

SELECT_SQL = """
SELECT id, username, phone, phone_hash, id_card
FROM user_info
WHERE phone_hash = %(h)s
"""


def build_cipher() -> FieldCipher:
    env = os.environ.get("AES_FIELD_KEY")
    if env:
        return FieldCipher(env)
    try:
        return FieldCipher(load_key())
    except Exception:
        key = generate_key()
        print("未配置密钥，本次使用临时密钥（仅演示，重跑后数据将无法解密）：")
        print(key_to_text(key))
        return FieldCipher(key)


def params_for_conn() -> dict:
    return dict(
        host=os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(os.environ.get("DB_PORT", "3306")),
        user=os.environ.get("DB_USER", "root"),
        password=os.environ.get("DB_PWD", ""),
        database=os.environ.get("DB_NAME", "demo"),
        charset="utf8mb4",
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="store_true", help="真正连接并读写数据库")
    args = ap.parse_args()

    cipher = build_cipher()
    fc = MySQLFieldCrypto(cipher, fields=FIELDS)
    hash_key = b"change-me-index-key"   # 生产请单独配置并保密

    plain_row = {"username": "zhangsan", "phone": "13800000000", "id_card": "130102199001011234"}
    enc_row = fc.encrypt_record(plain_row)
    enc_row["phone_hash"] = index_hash(plain_row["phone"], hash_key, namespace="user_info.phone")

    print("=" * 60)
    print("写库参数（密文入库）：")
    for k, v in enc_row.items():
        print(f"  {k:12} = {v}")

    print("-" * 60)
    print("按手机号查询（用哈希等值匹配，不用密文）：")
    h = index_hash("13800000000", hash_key, namespace="user_info.phone")
    print("  phone_hash =", h)

    if not args.run:
        print("-" * 60)
        print("当前为演练模式，未连接数据库。加 --run 执行真实读写。")
        print("=" * 60)
        return

    import pymysql

    conn = pymysql.connect(cursorclass=pymysql.cursors.DictCursor, **params_for_conn())
    try:
        with conn.cursor() as cur:
            cur.execute(INSERT_SQL, {**enc_row, "phone_hash": h})
            conn.commit()
            print("插入成功，id =", cur.lastrowid)

            cur.execute(SELECT_SQL, {"h": h})
            rows = cur.fetchall()
        for row in rows:
            dec = fc.decrypt_record(row)
            print("查到并解密：", dec)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
