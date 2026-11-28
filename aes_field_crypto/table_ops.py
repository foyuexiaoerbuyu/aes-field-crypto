"""
表级别的批量加解密操作（给图形界面用）。

约定：只处理单列主键的表，按主键翻页；加密跳过已加密值，解密跳过非密文值。
"""

from __future__ import annotations

import csv
import datetime as dt
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

from .crypto import CryptoError, FieldCipher

TEXT_TYPES = {"varchar", "char", "tinytext", "text", "mediumtext", "longtext"}

class MigrateError(RuntimeError):
    """批量加解密失败（已回滚，数据没被改坏）。"""


def connect(host: str, port: int, user: str, password: str, database: str, timeout: int = 10):
    try:
        import pymysql
        import pymysql.cursors
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("需要先安装 pymysql：pip install pymysql") from e
    return pymysql.connect(
        host=host, port=int(port), user=user, password=password, database=database,
        charset="utf8mb4", connect_timeout=timeout, read_timeout=300, write_timeout=300,
        # 用自动提交：否则长连接会一直停留在同一个 REPEATABLE READ 快照里，
        # 别处改了数据、界面这边还显示旧状态（字段"已加密"回显会不准）
        cursorclass=pymysql.cursors.DictCursor, autocommit=True,
    )


def list_tables(conn) -> List[dict]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT TABLE_NAME AS name, TABLE_ROWS AS rows_, TABLE_COMMENT AS comment "
            "FROM information_schema.TABLES "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' "
            "ORDER BY TABLE_NAME"
        )
        return cur.fetchall()


def table_fields(conn, table: str) -> List[dict]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT COLUMN_NAME AS name, DATA_TYPE AS data_type, COLUMN_TYPE AS column_type, "
            "CHARACTER_MAXIMUM_LENGTH AS char_len, NUMERIC_PRECISION AS num_precision, "
            "COLUMN_KEY AS col_key, IS_NULLABLE AS nullable, COLUMN_COMMENT AS comment "
            "FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s ORDER BY ORDINAL_POSITION",
            (table,),
        )
        return cur.fetchall()


def primary_keys(conn, table: str) -> List[str]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT COLUMN_NAME AS name FROM information_schema.KEY_COLUMN_USAGE "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND CONSTRAINT_NAME = 'PRIMARY' "
            "ORDER BY ORDINAL_POSITION",
            (table,),
        )
        return [r["name"] for r in cur.fetchall()]


def count_rows(conn, table: str) -> int:
    with conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) AS c FROM `{table}`")
        return cur.fetchone()["c"]


def show_create(conn, table: str) -> str:
    with conn.cursor() as cur:
        cur.execute(f"SHOW CREATE TABLE `{table}`")
        row = cur.fetchone()
        return row.get("Create Table") or next(iter(row.values()))


def sample_rows(conn, table: str, columns: Sequence[str], pk: Optional[str], limit: int = 100) -> List[dict]:
    cols = ", ".join(f"`{c}`" for c in columns)
    sql = f"SELECT {cols} FROM `{table}`" + (f" ORDER BY `{pk}`" if pk else "") + " LIMIT %s"
    with conn.cursor() as cur:
        cur.execute(sql, (limit,))
        return cur.fetchall()


def field_status(cipher: FieldCipher, values: Sequence) -> str:
    """根据抽样值判断字段状态。"""
    non_empty = [str(v) for v in values if v not in (None, "")]
    if not non_empty:
        return "无数据"
    enc = sum(1 for v in non_empty if cipher.is_encrypted(v))
    if enc == len(non_empty):
        return "已加密"
    if enc == 0:
        return "未加密"
    return f"部分加密 {enc}/{len(non_empty)}"


def migrate(
    conn,
    table: str,
    fields: Sequence[str],
    cipher: FieldCipher,
    pk: str,
    *,
    mode: str = "encrypt",
    batch_size: int = 500,
    limit: Optional[int] = None,
    backup_path: Optional[Path] = None,
    progress: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, int]:
    """批量加密 / 解密。返回统计。"""
    assert mode in ("encrypt", "decrypt")
    stats = {"total": 0, "changed": 0, "skipped": 0, "failed": 0}
    sets = ", ".join(f"`{f}` = %s" for f in fields)
    update_sql = f"UPDATE `{table}` SET {sets} WHERE `{pk}` = %s"
    select_sql = "SELECT " + ", ".join(f"`{c}`" for c in [pk, *fields]) + f" FROM `{table}`"
    last = None

    backup_fh = None
    writer = None
    if backup_path:
        Path(backup_path).parent.mkdir(parents=True, exist_ok=True)

    def ensure_backup():
        """真的要有改动才建备份文件，避免“什么都没做”也留下一个空 CSV。"""
        nonlocal backup_fh, writer
        if backup_path and writer is None:
            backup_fh = open(backup_path, "w", newline="", encoding="utf-8-sig")
            writer = csv.writer(backup_fh)
            writer.writerow([pk, *fields])
        return writer

    prev_auto = True
    try:
        prev_auto = conn.get_autocommit()
        conn.autocommit(False)   # 整批一个事务，出错回滚，不留半加密数据
        while True:
            size = batch_size
            if limit is not None:
                size = min(batch_size, limit - stats["total"])
                if size <= 0:
                    break
            sql = select_sql + (" WHERE `%s` > %%s" % pk if last is not None else "") + f" ORDER BY `{pk}` LIMIT %s"
            params = (last, size) if last is not None else (size,)
            with conn.cursor() as cur:
                cur.execute(sql, params)
                rows = cur.fetchall()
            if not rows:
                break
            payload = []
            for row in rows:
                stats["total"] += 1
                originals = {f: row.get(f) for f in fields}
                changed = False
                for f in fields:
                    v = row.get(f)
                    if v is None or v == "":
                        stats["skipped"] += 1
                        continue
                    s = str(v)
                    if mode == "encrypt":
                        if cipher.is_encrypted(s):
                            stats["skipped"] += 1
                            continue
                        action = cipher.encrypt
                    else:
                        if not cipher.is_encrypted(s):
                            stats["skipped"] += 1
                            continue
                        action = cipher.decrypt
                    try:
                        row[f] = action(s)
                    except CryptoError:
                        stats["failed"] += 1
                        continue
                    changed = True
                if changed:
                    stats["changed"] += 1
                    payload.append(tuple(row[f] for f in fields) + (row[pk],))
                    if ensure_backup():
                        if mode == "encrypt":
                            out = [row[pk]] + [cipher.encrypt(str(originals[f])) if originals[f] not in (None, "") else originals[f] for f in fields]
                        else:
                            out = [row[pk]] + [originals[f] for f in fields]
                        writer.writerow(out)
            if payload:
                try:
                    with conn.cursor() as cur:
                        cur.executemany(update_sql, payload)
                    conn.commit()
                except Exception as e:  # noqa: BLE001
                    conn.rollback()
                    msg = str(e)
                    if "1406" in msg or "Data too long" in msg:
                        raise MigrateError(
                            f"字段长度不够：{msg}\n"
                            f"本批 {len(payload)} 行已回滚，库里数据没有被改坏。\n"
                            f"请先给字段加宽（界面会提示一键加宽），再重新执行。"
                        ) from e
                    raise MigrateError(f"写库失败：{msg}（本批已回滚）") from e
            last = rows[-1][pk]
            if progress:
                progress(stats["total"], stats["changed"])
            if limit is not None and stats["total"] >= limit:
                break
            if len(rows) < size:
                break
    finally:
        if backup_fh:
            backup_fh.close()
        try:
            conn.autocommit(prev_auto)
        except Exception:  # noqa: BLE001
            pass
    return stats


def default_backup_path(table: str, backup_dir: str | Path = "backups") -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    return Path(backup_dir) / f"{table}_{stamp}.csv"


# ---------------------------------------------------------------- 字段长度体检
# 密文 = "AG1:" + base64(iv12 + 密文 + tag16) => 4 + 4*ceil((明文字节数 + 28)/3)
CIPHER_OVERHEAD = 28
CIPHER_PREFIX = 4

TEXT_CAPACITY = {
    "tinytext": 255,
    "text": 65535,
    "mediumtext": 16777215,
    "longtext": 4294967295,
}


def cipher_len(plain_bytes: int) -> int:
    """明文占 N 字节时，密文占多少个字符。"""
    return CIPHER_PREFIX + 4 * -(-(plain_bytes + CIPHER_OVERHEAD) // 3)


def column_info(conn, table: str, field: str) -> dict:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT COLUMN_TYPE AS column_type, DATA_TYPE AS data_type, "
            "CHARACTER_MAXIMUM_LENGTH AS char_len, IS_NULLABLE AS nullable, "
            "COLUMN_DEFAULT AS default_, COLUMN_COMMENT AS comment, "
            "CHARACTER_SET_NAME AS charset, COLLATION_NAME AS collation, EXTRA AS extra "
            "FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s AND COLUMN_NAME = %s",
            (table, field),
        )
        return cur.fetchone() or {}


def max_plain_bytes(conn, table: str, field: str) -> int:
    """最长明文的字节数（已经是密文的值不算，避免误判、白加宽）。"""
    with conn.cursor() as cur:
        cur.execute(
            f"SELECT MAX(CASE WHEN `{field}` IS NULL OR `{field}` LIKE 'AG1:%' THEN NULL "
            f"ELSE LENGTH(`{field}`) END) AS m FROM `{table}`"
        )
        row = cur.fetchone()
        return int(row["m"] or 0)


def capacity(info: dict) -> int:
    dtype = (info.get("data_type") or "").lower()
    if dtype in TEXT_CAPACITY:
        return TEXT_CAPACITY[dtype]
    return int(info.get("char_len") or 0)


def plan_widen(conn, table: str, field: str, need: int) -> tuple[str, str]:
    """返回 (新类型, 说明)。字符串列按需加长，text 系列按需升级。"""
    info = column_info(conn, table, field)
    dtype = (info.get("data_type") or "").lower()
    cur_cap = capacity(info)
    if dtype in ("varchar", "char"):
        new_len = max(need + 8, cur_cap + 8)
        new_len = -(-new_len // 64) * 64        # 取整到 64，好看也好扩
        return f"VARCHAR({new_len})", f"VARCHAR({cur_cap}) → VARCHAR({new_len})"
    order = ["tinytext", "text", "mediumtext", "longtext"]
    idx = order.index(dtype) if dtype in order else 0
    while idx < len(order) - 1 and TEXT_CAPACITY[order[idx]] < need:
        idx += 1
    return order[idx].upper(), f"{dtype.upper()} → {order[idx].upper()}"


def widen_sql(conn, table: str, field: str, need: int) -> tuple[str, str]:
    info = column_info(conn, table, field)
    new_type, desc = plan_widen(conn, table, field, need)
    null = "NULL" if (info.get("nullable") or "YES") == "YES" else "NOT NULL"
    parts = [f"MODIFY COLUMN `{field}` {new_type}", null]
    default = info.get("default_")
    if default is not None:
        if str(default).upper() in ("CURRENT_TIMESTAMP",) or str(default).startswith("CURRENT_TIMESTAMP"):
            parts.append(f"DEFAULT {default}")
        else:
            parts.append("DEFAULT %s" % "'" + str(default).replace("'", "''") + "'")
    if info.get("comment"):
        parts.append("COMMENT '%s'" % str(info["comment"]).replace("'", "''"))
    sql = f"ALTER TABLE `{table}` " + " ".join(parts)
    return sql, desc


def check_lengths(conn, table: str, fields: Sequence[str], cipher: FieldCipher) -> List[dict]:
    """加密前体检：算每个字段最长的明文加密后要多长、当前列放不放得下。"""
    result = []
    for f in fields:
        info = column_info(conn, table, f)
        need = cipher_len(max_plain_bytes(conn, table, f))
        result.append({
            "field": f,
            "need": need,
            "capacity": capacity(info),
            "data_type": (info.get("data_type") or "").lower(),
            "ok": need <= capacity(info),
        })
    return result


def widen_table(conn, table: str, fields: Sequence[str], checks: Sequence[dict]) -> List[str]:
    """按体检结果加宽字段，返回执行的 SQL。"""
    done = []
    for chk in checks:
        if chk["ok"]:
            continue
        sql, _desc = widen_sql(conn, table, chk["field"], chk["need"])
        with conn.cursor() as cur:
            cur.execute(sql)
        conn.commit()
        done.append(sql)
    return done
