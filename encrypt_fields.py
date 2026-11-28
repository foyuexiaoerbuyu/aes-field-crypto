"""
按配置加密 MySQL 指定表的指定字段（存量数据迁移 + 校验 + 回滚）。

命令：
  python encrypt_fields.py preview -c field_config.json
  python encrypt_fields.py run     -c field_config.json --limit 100          # 演练，不写库
  python encrypt_fields.py run     -c field_config.json --execute --backup-dir backups
  python encrypt_fields.py verify  -c field_config.json
  python encrypt_fields.py restore -c field_config.json --backup backups/user_info_20261128_101500.csv --execute

默认只演练不写库，必须显式加 --execute 才会真的 UPDATE。
连接信息依次取命令行参数 / 环境变量 DB_HOST DB_PORT DB_USER DB_PWD DB_NAME。
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aes_field_crypto import FieldCipher, index_hash, key_from_text, load_key  # noqa: E402
from aes_field_crypto.crypto import DecryptError  # noqa: E402

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$")


def qi(name: str) -> str:
    """校验并引用表名 / 字段名，避免拼 SQL 时被注入。"""
    if not IDENT_RE.match(name):
        raise ValueError(f"非法标识符：{name}")
    return "`" + name.replace(".", "`.`") + "`"


def load_config(path: str) -> dict:
    cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(cfg.get("tables"), list) or not cfg["tables"]:
        raise ValueError("配置里 tables 不能为空")
    cfg.setdefault("key_column", "id")
    cfg.setdefault("batch_size", 500)
    cfg.setdefault("backup_dir", "backups")
    for t in cfg["tables"]:
        if not t.get("table") or not t.get("fields"):
            raise ValueError("每张表必须配置 table 和 fields")
        t.setdefault("where", "")
        t.setdefault("hash_fields", {})
    return cfg


# ---------------------------------------------------------------- 迁移核心（可注入，便于测试）
def migrate_table(
    *,
    fetch_batch: Callable[[object, int], List[dict]],
    update_batch: Callable[[List[dict]], None],
    cipher: FieldCipher,
    fields: Sequence[str],
    key_column: str,
    batch_size: int = 500,
    limit: Optional[int] = None,
    hash_fields: Optional[Dict[str, str]] = None,
    hash_key: Optional[bytes] = None,
    on_progress: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, int]:
    """
    fetch_batch(last_key, size) -> rows；update_batch(rows) 真正写库。
    返回统计：total / encrypted / already / empty / failed
    """
    stats = {"total": 0, "encrypted": 0, "already": 0, "empty": 0, "failed": 0}
    last_key = None
    while True:
        size = batch_size
        if limit is not None:
            size = min(batch_size, limit - stats["total"])
            if size <= 0:
                break
        rows = fetch_batch(last_key, size)
        if not rows:
            break
        to_update: List[dict] = []
        for row in rows:
            stats["total"] += 1
            key = row.get(key_column)
            changed = False
            for f in fields:
                v = row.get(f)
                if v is None or v == "":
                    stats["empty"] += 1
                    continue
                if isinstance(v, bytes):
                    v = v.decode("utf-8", "ignore")
                v = str(v)
                if cipher.is_encrypted(v):
                    stats["already"] += 1
                    continue
                try:
                    row[f] = cipher.encrypt(v)
                except Exception:
                    stats["failed"] += 1
                    continue
                changed = True
            if hash_fields and hash_key:
                for src, dst in hash_fields.items():
                    src_val = row.get(src)
                    if src_val in (None, ""):
                        continue
                    if isinstance(src_val, str) and not src_val.startswith("AG1:"):
                        row[dst] = index_hash(src_val, hash_key, namespace=src)
                    elif isinstance(src_val, str):
                        row[dst] = index_hash(cipher.decrypt(src_val), hash_key, namespace=src)
            if changed:
                stats["encrypted"] += 1
                to_update.append(row)
        if to_update:
            update_batch(to_update)
        last_key = rows[-1].get(key_column)
        if on_progress:
            on_progress(stats["total"], stats["encrypted"])
        if len(rows) < size:
            break
    return stats


# ---------------------------------------------------------------- 数据库连接
def connect(args):
    try:
        import pymysql
    except ImportError:
        sys.exit("需要 pymysql：python -m pip install pymysql")

    params = dict(
        host=args.host or os.environ.get("DB_HOST", "127.0.0.1"),
        port=int(args.port or os.environ.get("DB_PORT", "3306")),
        user=args.user or os.environ.get("DB_USER", "root"),
        password=args.password if args.password is not None else os.environ.get("DB_PWD", ""),
        database=args.dbname or os.environ.get("DB_NAME", ""),
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=10,
        read_timeout=120,
        write_timeout=120,
    )
    if not params["database"]:
        sys.exit("请用 --dbname 或环境变量 DB_NAME 指定库名")
    return pymysql.connect(**params)


def column_limits(conn, table: str) -> Dict[str, int]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT COLUMN_NAME, CHARACTER_MAXIMUM_LENGTH FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s",
            (table,),
        )
        return {r["COLUMN_NAME"]: r["CHARACTER_MAXIMUM_LENGTH"] for r in cur.fetchall()}


def make_fetcher(conn, table: str, fields: Sequence[str], key_col: str, where: str, hash_fields: Dict[str, str]):
    cols = [key_col] + list(fields)
    if hash_fields:
        cols += [v for v in hash_fields.values() if v not in cols]
    col_sql = ", ".join(qi(c) for c in cols)
    base = f"SELECT {col_sql} FROM {qi(table)}"
    conds = []
    if where and where.strip():
        conds.append(f"({where.strip()})")
    conds.append(f"{qi(key_col)} > %s")

    def fetch_batch(last_key, size):
        sql = base + " WHERE " + " AND ".join(conds) + f" ORDER BY {qi(key_col)} LIMIT %s"
        with conn.cursor() as cur:
            cur.execute(sql, (0 if last_key is None else last_key, size))
            return cur.fetchall()

    return fetch_batch


def make_updater(conn, table: str, fields: Sequence[str], key_col: str, hash_fields: Dict[str, str]):
    sets = [qi(f) + " = %s" for f in fields]
    if hash_fields:
        sets += [qi(v) + " = %s" for v in hash_fields.values()]
    params = list(fields) + list(hash_fields.values())
    sql = f"UPDATE {qi(table)} SET " + ", ".join(sets) + f" WHERE {qi(key_col)} = %s"

    def update_batch(rows: List[dict]):
        data = [tuple(r.get(p) for p in params) + (r.get(key_col),) for r in rows]
        with conn.cursor() as cur:
            cur.executemany(sql, data)
        conn.commit()

    return update_batch


# ---------------------------------------------------------------- 备份 / 回滚
class Backup:
    """备份内容仍是密文（用同一把密钥加密），拿到备份文件也无法直接看到明文。"""

    def __init__(self, path: Path, cipher: FieldCipher, key_col: str, fields: Sequence[str]) -> None:
        self.path = path
        self.cipher = cipher
        self.key_col = key_col
        self.fields = list(fields)
        self._fh = None
        self._writer = None

    def open(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "w", newline="", encoding="utf-8-sig")
        self._writer = csv.writer(self._fh)
        self._writer.writerow([self.key_col] + self.fields)
        return self

    def write(self, rows: Iterable[dict]):
        for r in rows:
            self._writer.writerow([r.get(self.key_col)] + [r.get(f) for f in self.fields])

    def close(self):
        if self._fh:
            self._fh.close()

    def __enter__(self):
        return self.open()

    def __exit__(self, *exc):
        self.close()


def backup_path(backup_dir: str | Path, table: str) -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    return Path(backup_dir) / f"{table}_{stamp}.csv"


# ---------------------------------------------------------------- 各命令
def cmd_preview(args, cfg, cipher):
    conn = connect(args)
    try:
        for t in cfg["tables"]:
            table, fields = t["table"], t["fields"]
            limits = column_limits(conn, table)
            where = t["where"].strip()
            where_sql = f" WHERE {where}" if where else ""
            with conn.cursor() as cur:
                cur.execute(f"SELECT COUNT(*) AS c FROM {qi(table)}{where_sql}")
                total = cur.fetchone()["c"]
                enc_conds = [f"({qi(f)} IS NOT NULL AND {qi(f)} <> '' AND {qi(f)} LIKE 'AG1:%')" for f in fields]
                cur.execute(
                    f"SELECT COUNT(*) AS c FROM {qi(table)}{where_sql}"
                    + (" WHERE " if not where else " AND ") + " AND ".join(enc_conds)
                )
                enc = cur.fetchone()["c"]
                col_sql = ", ".join(qi(c) for c in [cfg["key_column"], *fields])
                cur.execute(f"SELECT {col_sql} FROM {qi(table)}{where_sql} ORDER BY {qi(cfg['key_column'])} LIMIT 3")
                samples = cur.fetchall()

            print(f"\n== {table} ==")
            print(f"  行数 {total:,}，已加密 {enc:,}，待加密 {total - enc:,}")
            for f in fields:
                limit = limits.get(f)
                if limit is None:
                    print(f"  ! 字段 {f} 不存在或不是字符类型")
                elif limit < 200:
                    print(f"  ! 字段 {f} 长度只有 {limit}，密文约需 4+4*ceil((12+len+16)/3)，建议 VARCHAR(255)+")
            for s in samples:
                line = f"  示例 {s.get(cfg['key_column'])}:"
                for f in fields:
                    v = s.get(f)
                    if isinstance(v, str) and cipher.is_encrypted(v):
                        line += f" {f}=[已加密]"
                    else:
                        est = len(cipher.encrypt("x" * len(str(v or "")))) if v else 0
                        line += f" {f}={v!r}（加密后约 {est} 字符）"
                print(line)
    finally:
        conn.close()


def cmd_run(args, cfg, cipher):
    conn = connect(args)
    hash_key = None
    needs_hash = any(t["hash_fields"] for t in cfg["tables"])
    if needs_hash:
        env = cfg.get("hash_key_env", "INDEX_HASH_KEY")
        val = os.environ.get(env)
        if not val:
            sys.exit(f"配置了 hash_fields，需要设置环境变量 {env}（哈希密钥）")
        hash_key = val.encode("utf-8")

    total_all = {"total": 0, "encrypted": 0, "already": 0, "empty": 0, "failed": 0}
    try:
        for t in cfg["tables"]:
            table, fields = t["table"], t["fields"]
            hash_fields = t["hash_fields"]
            bs = int(t.get("batch_size", cfg["batch_size"]))
            fetch = make_fetcher(conn, table, fields, cfg["key_column"], t["where"], hash_fields)
            bpath = backup_path(args.backup_dir or cfg["backup_dir"], table)
            backup = Backup(bpath, cipher, cfg["key_column"], fields)
            updater = make_updater(conn, table, fields, cfg["key_column"], hash_fields)

            print(f"\n== {table} == 字段 {fields}" + ("" if args.execute else "（演练：不写库）"))
            if args.execute:
                backup.open()
                print(f"  原值备份（密文形式）：{bpath}")

            last_progress = [0]

            def progress(n, e):
                if n - last_progress[0] >= 5000 or args.execute is False:
                    last_progress[0] = n
                    print(f"\r  已扫描 {n:,} 行，已加密 {e:,} 行", end="", flush=True)

            def batched_update(rows, _paper=backup, _mode=args.execute):
                if _mode:
                    _paper.write([{cfg["key_column"]: r.get(cfg["key_column"]),
                                   **{f: r.get(f) for f in fields}} for r in rows])
                    updater(rows)

            try:
                stats = migrate_table(
                    fetch_batch=fetch,
                    update_batch=batched_update,
                    cipher=cipher,
                    fields=fields,
                    key_column=cfg["key_column"],
                    batch_size=bs,
                    limit=args.limit,
                    hash_fields=hash_fields,
                    hash_key=hash_key,
                    on_progress=progress,
                )
            except KeyboardInterrupt:
                print("\n已中断。已提交的批次已写入库，重新执行会跳过已加密行。")
                return
            finally:
                if args.execute:
                    backup.close()

            print()
            for k, v in stats.items():
                total_all[k] += v
            print(f"  完成：扫描 {stats['total']:,}，加密 {stats['encrypted']:,}，"
                  f"跳过(已加密) {stats['already']:,}，空值 {stats['empty']:,}，失败 {stats['failed']:,}")
            if args.execute and stats["encrypted"]:
                print(f"  备份：{bpath}")
    finally:
        conn.close()

    if not args.execute:
        print("\n以上为演练结果，未修改任何数据。确认无误后加 --execute 执行。")


def cmd_verify(args, cfg, cipher):
    conn = connect(args)
    bad = 0
    try:
        for t in cfg["tables"]:
            table, fields = t["table"], t["fields"]
            where = t["where"].strip()
            print(f"\n== {table} ==")
            for f in fields:
                plain_cond = f"({qi(f)} IS NOT NULL AND {qi(f)} <> '' AND {qi(f)} NOT LIKE 'AG1:%')"
                where_sql = f" WHERE {where} AND {plain_cond}" if where else f" WHERE {plain_cond}"
                with conn.cursor() as cur:
                    cur.execute(f"SELECT COUNT(*) AS c FROM {qi(table)}{where_sql}")
                    left = cur.fetchone()["c"]
                print(f"  {f}: 仍未加密 {left:,} 行")
                bad += left
            # 抽样解密验证
            with conn.cursor() as cur:
                cur.execute(f"SELECT * FROM {qi(table)} ORDER BY {qi(cfg['key_column'])} LIMIT 2")
                for row in cur.fetchall():
                    for f in fields:
                        v = row.get(f)
                        if isinstance(v, str) and v.startswith("AG1:"):
                            try:
                                print(f"  抽样 {row.get(cfg['key_column'])}.{f} -> {cipher.decrypt(v)!r}")
                            except DecryptError as e:
                                print(f"  抽样 {row.get(cfg['key_column'])}.{f} 解密失败：{e}")
                                bad += 1
    finally:
        conn.close()
    print("\n校验结束：" + ("全部字段已加密且可解密" if bad == 0 else f"仍有 {bad} 处需要处理"))


def cmd_restore(args, cfg, cipher):
    path = Path(args.backup)
    if not path.exists():
        sys.exit(f"备份文件不存在：{path}")
    table = args.table
    tcfg = next((t for t in cfg["tables"] if t["table"] == table), None)
    if not tcfg:
        sys.exit(f"配置里没有表 {table}")
    fields = tcfg["fields"]
    key_col = cfg["key_column"]
    if not args.execute:
        print(f"演练：将从 {path} 读取并解密，回写 {table} 的 {fields}（未执行）。加 --execute 生效。")
        return

    conn = connect(args)
    sets = ", ".join(f"{qi(f)} = %s" for f in fields)
    sql = f"UPDATE {qi(table)} SET {sets} WHERE {qi(key_col)} = %s"
    done = fail = 0
    try:
        with open(path, encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            batch = []
            for row in reader:
                params = []
                ok = True
                for f in fields:
                    v = row.get(f)
                    if v is None or v == "":
                        params.append(v)
                        continue
                    try:
                        params.append(cipher.decrypt(v))
                    except DecryptError:
                        ok = False
                        break
                if not ok:
                    fail += 1
                    continue
                batch.append(tuple(params) + (row.get(key_col),))
                if len(batch) >= 500:
                    with conn.cursor() as cur:
                        cur.executemany(sql, batch)
                    conn.commit()
                    done += len(batch)
                    batch = []
                    print(f"\r  已回滚 {done:,} 行", end="", flush=True)
            if batch:
                with conn.cursor() as cur:
                    cur.executemany(sql, batch)
                conn.commit()
                done += len(batch)
    finally:
        conn.close()
    print(f"\n回滚完成：成功 {done:,} 行，失败 {fail:,} 行")


# ---------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="按配置加密 MySQL 指定表字段")
    p.add_argument("command", choices=["preview", "run", "verify", "restore"])
    p.add_argument("-c", "--config", default="field_config.json")
    p.add_argument("--host")
    p.add_argument("--port")
    p.add_argument("--user")
    p.add_argument("--password")
    p.add_argument("--dbname")
    p.add_argument("--limit", type=int, help="本次最多处理多少行（试跑用）")
    p.add_argument("--execute", action="store_true", help="真正执行写库")
    p.add_argument("--backup-dir", help="备份目录")
    p.add_argument("--backup", help="restore 用的备份文件")
    p.add_argument("--table", help="restore 的目标表")
    p.add_argument("--key", help="密钥 base64/hex；默认读环境变量或密钥文件")
    return p


def main() -> None:
    args = build_parser().parse_args()
    cfg = load_config(args.config)
    if args.command == "restore" and (not args.backup or not args.table):
        sys.exit("restore 需要 --backup 和 --table")
    key_text = args.key or os.environ.get("AES_FIELD_KEY")
    key = key_from_text(key_text) if key_text else load_key()
    cipher = FieldCipher(key)

    {"preview": cmd_preview, "run": cmd_run, "verify": cmd_verify, "restore": cmd_restore}[args.command](
        args, cfg, cipher
    )


if __name__ == "__main__":
    main()
