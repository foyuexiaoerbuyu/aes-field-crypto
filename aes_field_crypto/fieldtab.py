"""
「表字段加密」页签：左表右字段，勾选字段批量加密 / 解密。

功能对应：
- 顶部搜索框过滤表名
- 左树右键：加密 / 解密 / 复制表结构 / 复制建表语句
- 右表字段：复选框列回显"该字段是否已经加密"，可多选
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

from . import table_ops
from .crypto import CryptoError, FieldCipher

CHECKED = "☑"
UNCHECKED = "☐"
SUPPORTED = table_ops.TEXT_TYPES


class FieldEncryptTab(ttk.Frame):
    def __init__(self, parent, app) -> None:
        super().__init__(parent, padding=10)
        self.app = app
        self._conn = None
        self._tables: list[dict] = []
        self._fields: list[dict] = []
        self._pk: str | None = None
        self._table: str | None = None
        self._checked: dict[tuple[str, str], bool] = {}  # 只记用户手动改过的：True/False；没记过=回显态
        self._status: dict[tuple[str, str], str] = {}
        self._queue: queue.Queue = queue.Queue()
        self._db_lock = threading.Lock()
        self._loading = False
        self._loading_table: str | None = None
        self._load_seq = 0
        self._pending: tuple[str, str] | None = None
        self._build()
        self.after(100, self._poll)

    # ------------------------------------------------------------ 界面
    def _build(self) -> None:
        self._build_connbar()
        pane = ttk.Panedwindow(self, orient="horizontal")
        pane.pack(fill="both", expand=True, pady=(8, 0))
        pane.add(self._build_left(pane), weight=2)
        pane.add(self._build_right(pane), weight=3)

    def _build_connbar(self) -> None:
        bar = ttk.LabelFrame(self, text="数据库连接", padding=(10, 6))
        bar.pack(fill="x")
        self.host = tk.StringVar(value="127.0.0.1")
        self.port = tk.StringVar(value="3306")
        self.user = tk.StringVar(value="root")
        self.pwd = tk.StringVar()
        self.dbname = tk.StringVar()

        def cell(c, label, var, width=14, show=None):
            ttk.Label(bar, text=label).grid(row=0, column=c * 2, sticky="e", padx=(0, 4))
            ttk.Entry(bar, textvariable=var, width=width, show=show).grid(row=0, column=c * 2 + 1, padx=(0, 12))

        cell(0, "主机", self.host, 14)
        cell(1, "端口", self.port, 7)
        cell(2, "用户", self.user, 10)
        cell(3, "密码", self.pwd, 12, show="*")
        cell(4, "库名", self.dbname, 14)
        ttk.Button(bar, text="连接", style="Accent.TButton", command=self._connect).grid(row=0, column=10, padx=4)
        ttk.Button(bar, text="刷新表", command=self._load_tables).grid(row=0, column=11, padx=4)
        self.conn_state = ttk.Label(bar, text="未连接", style="Warn.TLabel")
        self.conn_state.grid(row=0, column=12, padx=(8, 0))

    def _build_left(self, parent) -> ttk.Frame:
        left = ttk.Frame(parent, padding=(0, 0, 8, 0))

        search = ttk.Frame(left)
        search.pack(fill="x", pady=(0, 6))
        ttk.Label(search, text="搜索表").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._render_tables())
        ttk.Entry(search, textvariable=self.search_var).pack(side="left", fill="x", expand=True, padx=(6, 0))

        box = ttk.Frame(left)
        box.pack(fill="both", expand=True)
        self.table_tree = ttk.Treeview(box, columns=("name", "rows"), show="headings", height=18)
        self.table_tree.heading("name", text="表名")
        self.table_tree.heading("rows", text="约行数")
        self.table_tree.column("name", width=230, anchor="w")
        self.table_tree.column("rows", width=80, anchor="e", stretch=False)
        ys = ttk.Scrollbar(box, orient="vertical", command=self.table_tree.yview)
        self.table_tree.configure(yscrollcommand=ys.set)
        self.table_tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        box.grid_rowconfigure(0, weight=1)
        box.grid_columnconfigure(0, weight=1)

        self.table_tree.bind("<<TreeviewSelect>>", lambda e: self._on_table_select())
        self.table_tree.bind("<Button-3>", self._on_table_right_click)
        self._menu = tk.Menu(self, tearoff=0)
        self._menu.add_command(label="加密该表勾选字段", command=lambda: self._prepare("encrypt"))
        self._menu.add_command(label="解密该表勾选字段", command=lambda: self._prepare("decrypt"))
        self._menu.add_separator()
        self._menu.add_command(label="复制表结构", command=self._copy_structure)
        self._menu.add_command(label="复制建表语句", command=self._copy_create)
        self._menu.add_separator()
        self._menu.add_command(label="刷新该表字段状态", command=self._on_table_select)

        ttk.Label(left, text="右键表名：加密 / 解密 / 复制表结构 / 复制建表语句",
                  foreground="#777").pack(anchor="w", pady=(6, 0))
        return left

    def _build_right(self, parent) -> ttk.Frame:
        right = ttk.Frame(parent)
        head = ttk.Frame(right)
        head.pack(fill="x")
        self.table_title = ttk.Label(head, text="未选择表", style="Title.TLabel")
        self.table_title.pack(side="left")
        self.pk_label = ttk.Label(head, text="", foreground="#666")
        self.pk_label.pack(side="left", padx=10)

        tools = ttk.Frame(right)
        tools.pack(fill="x", pady=(6, 0))
        ttk.Button(tools, text="加密勾选字段", style="Accent.TButton",
                   command=lambda: self._prepare("encrypt")).pack(side="left")
        ttk.Button(tools, text="解密勾选字段",
                   command=lambda: self._prepare("decrypt")).pack(side="left", padx=6)
        ttk.Button(tools, text="全选可加密", command=self._check_all).pack(side="left")
        ttk.Button(tools, text="清空勾选", command=self._uncheck_all).pack(side="left", padx=6)
        ttk.Button(tools, text="刷新状态", command=self._on_table_select).pack(side="left")
        self.backup_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(tools, text="操作前备份（密文CSV）", variable=self.backup_var).pack(side="left", padx=12)

        box = ttk.Frame(right)
        box.pack(fill="both", expand=True, pady=(6, 0))
        cols = ("enc", "name", "type", "size", "pk", "nullable", "comment", "status")
        self.field_tree = ttk.Treeview(box, columns=cols, show="headings", height=16, selectmode="browse")
        heads = {"enc": ("加密", 48), "name": ("字段", 150), "type": ("类型", 90), "size": ("长度", 64),
                 "pk": ("主键", 50), "nullable": ("可空", 50), "comment": ("注释", 200), "status": ("状态", 110)}
        for c, (t, w) in heads.items():
            self.field_tree.heading(c, text=t)
            self.field_tree.column(c, width=w, anchor="w" if c in ("name", "type", "comment") else "center",
                                   stretch=c in ("comment",))
        ys = ttk.Scrollbar(box, orient="vertical", command=self.field_tree.yview)
        xs = ttk.Scrollbar(box, orient="horizontal", command=self.field_tree.xview)
        self.field_tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.field_tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        box.grid_rowconfigure(0, weight=1)
        box.grid_columnconfigure(0, weight=1)

        self.field_tree.tag_configure("enc", background="#e8f5e9")
        self.field_tree.tag_configure("partial", background="#fff8e1")
        self.field_tree.tag_configure("na", background="#f2f2f2", foreground="#999")
        self.field_tree.bind("<Button-1>", self._on_field_click)
        self.field_tree.bind("<space>", lambda e: self._toggle_selected())

        bottom = ttk.Frame(right)
        bottom.pack(fill="x", pady=(6, 0))
        self.summary = ttk.Label(bottom, text="勾选 0 个字段", foreground="#555")
        self.summary.pack(side="left")
        self.progress = ttk.Progressbar(bottom, mode="determinate", length=220)
        self.progress.pack(side="right", padx=6)
        return right

    # ------------------------------------------------------------ 线程与状态
    def _poll(self) -> None:
        try:
            while True:
                kind, extra = self._queue.get_nowait()
                if kind == "ok":
                    cb, res = extra
                    cb(res)
                elif kind == "err":
                    cb, err = extra
                    if isinstance(err, table_ops.MigrateError):
                        messagebox.showerror("执行失败（已回滚，数据未改坏）", str(err))
                        self._on_table_select()
                    else:
                        messagebox.showerror("出错了", str(err))
                elif kind == "progress":
                    done, changed, total = extra
                    self.progress.configure(maximum=max(total, 1), value=done)
                    self.app._set_status(f"处理中 {done}/{total}，已修改 {changed} 行")
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _async(self, fn, cb) -> None:
        def worker():
            try:
                # 同一连接不能被两个线程同时用，所有数据库动作串行化
                with self._db_lock:
                    result = fn()
                self._queue.put(("ok", (cb, result)))
            except Exception as e:  # noqa: BLE001
                self._queue.put(("err", (cb, e)))

        threading.Thread(target=worker, daemon=True).start()

    def _set_conn_state(self, text: str, ok: bool) -> None:
        self.conn_state.configure(text=text, style="Ok.TLabel" if ok else "Warn.TLabel")

    def _connect(self) -> None:
        if not self.dbname.get().strip():
            messagebox.showwarning("缺少库名", "请先填写库名")
            return
        self._set_conn_state("连接中…", False)
        # tkinter 变量只能在主线程读，先取好参数再进线程
        params = dict(
            host=self.host.get().strip() or "127.0.0.1",
            port=self.port.get().strip() or "3306",
            user=self.user.get().strip(),
            password=self.pwd.get(),
            database=self.dbname.get().strip(),
        )

        def task():
            if self._conn:
                try:
                    self._conn.close()
                except Exception:
                    pass
            conn = table_ops.connect(params["host"], params["port"], params["user"],
                                     params["password"], params["database"])
            with conn.cursor() as cur:
                cur.execute("SELECT VERSION() AS v")
                version = cur.fetchone()["v"]
            return conn, version

        self._async(task, self._after_connect)

    def _after_connect(self, res) -> None:
        self._conn, version = res
        self._set_conn_state(f"已连接 MySQL {version}", True)
        self._load_tables()

    def _load_tables(self) -> None:
        if not self._conn:
            messagebox.showinfo("提示", "请先连接数据库")
            return

        def task():
            return table_ops.list_tables(self._conn)

        self._async(task, self._after_tables)

    def _after_tables(self, tables) -> None:
        self._tables = tables
        self._render_tables()
        self.app._set_status(f"共 {len(tables)} 张表")

    def _render_tables(self) -> None:
        kw = self.search_var.get().strip().lower()
        self.table_tree.delete(*self.table_tree.get_children())
        for t in self._tables:
            name = t["name"]
            if kw and kw not in name.lower():
                continue
            rows = t.get("rows_")
            self.table_tree.insert("", "end", iid=name, values=(name, f"{rows:,}" if isinstance(rows, int) else "-"))
        if self._table and self.table_tree.exists(self._table):
            self.table_tree.selection_set(self._table)

    def _on_table_right_click(self, event) -> None:
        iid = self.table_tree.identify_row(event.y)
        if iid:
            self.table_tree.selection_set(iid)
            self.table_tree.focus(iid)
        if self._conn:
            self._menu.post(event.x_root, event.y_root)

    def _current_table(self) -> str | None:
        sel = self.table_tree.selection()
        return sel[0] if sel else None

    def _on_table_select(self) -> None:
        table = self._current_table()
        if not table:
            return
        if not self._conn:
            return
        if self._loading and self._loading_table == table:
            self._table = table
            return
        self._loading = True
        self._loading_table = table
        self._table = table
        self.table_title.configure(text=f"表：{table}")
        self.app._set_status(f"正在读取 {table} 的字段…")

        cipher = self.app._cipher

        def task():
            try:
                fields = table_ops.table_fields(self._conn, table)
                pks = table_ops.primary_keys(self._conn, table)
                text_cols = [f["name"] for f in fields if f["data_type"] in SUPPORTED]
                samples = table_ops.sample_rows(self._conn, table, text_cols, pks[0] if len(pks) == 1 else None) if text_cols else []
                status = {}
                for f in fields:
                    if f["data_type"] in SUPPORTED and cipher is not None:
                        status[f["name"]] = table_ops.field_status(cipher, [r.get(f["name"]) for r in samples])
                    elif f["data_type"] in SUPPORTED:
                        status[f["name"]] = "未知（未加载密钥）"
                    else:
                        status[f["name"]] = "不支持"
                return fields, pks, status
            except Exception:
                self._loading = False
                raise

        self._async(task, lambda res: self._after_fields(table, res))

    def _after_fields(self, table: str, res) -> None:
        self._loading = False
        self._load_seq += 1
        fields, pks, status = res
        self._fields = fields
        self._pk = pks[0] if len(pks) == 1 else None
        pk_text = f"主键：{pks[0]}" if len(pks) == 1 else (f"主键：{'、'.join(pks)}（联合主键，暂不支持批量写）" if pks else "无主键，暂不支持批量写")
        self.pk_label.configure(text=pk_text)

        self.field_tree.delete(*self.field_tree.get_children())
        for f in fields:
            name = f["name"]
            st = status.get(name, "不支持")
            self._status[(table, name)] = st
            is_checked = self._is_checked(table, name, st)
            support = f["data_type"] in SUPPORTED
            size = f.get("char_len") or f.get("num_precision") or ""
            values = (
                CHECKED if is_checked else UNCHECKED,
                name,
                f["data_type"],
                size,
                "是" if f.get("col_key") == "PRI" else "",
                "是" if f.get("nullable") == "YES" else "否",
                f.get("comment") or "",
                st,
            )
            tag = ""
            if not support:
                tag = "na"
            elif st.startswith("部分加密"):
                tag = "partial"
            elif is_checked and st == "已加密":
                tag = "enc"
            self.field_tree.insert("", "end", iid=name, values=values, tags=(tag,) if tag else ())
        self._update_summary()
        checked = len(self._checked_fields(table))
        self.app._set_status(f"{table}：{len(fields)} 个字段，已勾选 {checked} 个")
        # 右键菜单先点、字段后加载完的情况：加载完自动接着执行
        if self._pending and self._pending[1] == table:
            mode = self._pending[0]
            self._pending = None
            self.after(10, lambda: self._prepare(mode))

    # ------------------------------------------------------------ 交互
    def _on_field_click(self, event):
        region = self.field_tree.identify("region", event.x, event.y)
        if region != "cell":
            return
        col = self.field_tree.identify_column(event.x)
        row = self.field_tree.identify_row(event.y)
        if col == "#1" and row:
            self._toggle(row)
            return "break"

    def _is_checked(self, table: str, name: str, status: str | None = None) -> bool:
        """复选框状态：用户手动改过就听用户的，没改过就按“是否已加密”回显。"""
        manual = self._checked.get((table, name))
        if manual is not None:
            return manual
        st = status if status is not None else self._status.get((table, name), "")
        return st == "已加密"

    def _toggle_selected(self) -> None:
        for iid in self.field_tree.selection():
            self._toggle(iid)

    def _toggle(self, iid: str) -> None:
        if not self._table:
            return
        values = self.field_tree.item(iid, "values")
        name = values[1]
        dtype = values[2]
        if dtype not in SUPPORTED:
            self.app._set_status(f"{name} 是 {dtype} 类型，不支持加密（只能加密字符串列）")
            return
        cur = self._is_checked(self._table, name)
        self._checked[(self._table, name)] = not cur
        self.field_tree.set(iid, "enc", UNCHECKED if cur else CHECKED)
        st = self._status.get((self._table, name), "")
        tag = "enc" if (not cur and st == "已加密") else ("partial" if st.startswith("部分加密") else "")
        self.field_tree.item(iid, tags=(tag,) if tag else ())
        self._update_summary()
        checked = len(self._checked_fields(self._table))
        self.app._set_status(f"{self._table}：{len(self._fields)} 个字段，已勾选 {checked} 个")

    def _check_all(self) -> None:
        if not self._table:
            return
        for f in self._fields:
            name, dtype = f["name"], f["data_type"]
            if dtype not in SUPPORTED:
                continue
            if self._is_checked(self._table, name):
                continue
            self._checked[(self._table, name)] = True
            if self.field_tree.exists(name):
                self.field_tree.set(name, "enc", CHECKED)
        self._update_summary()

    def _uncheck_all(self) -> None:
        if not self._table:
            return
        for f in self._fields:
            self._checked[(self._table, f["name"])] = False
            if self.field_tree.exists(f["name"]):
                self.field_tree.set(f["name"], "enc", UNCHECKED)
                self.field_tree.item(f["name"], tags=())
        self._update_summary()

    def _checked_fields(self, table: str) -> list[str]:
        return [
            f["name"]
            for f in self._fields
            if f["data_type"] in SUPPORTED and self._is_checked(table, f["name"])
        ]

    def _update_summary(self) -> None:
        if not self._table:
            self.summary.configure(text="勾选 0 个字段")
            return
        names = self._checked_fields(self._table)
        self.summary.configure(text=f"勾选 {len(names)} 个字段" + (f"：{'、'.join(names)}" if names else ""))

    # ------------------------------------------------------------ 批量操作
    def _prepare(self, mode: str) -> None:
        table = self._current_table() or self._table
        if not table:
            messagebox.showinfo("提示", "请先在左侧选择一张表")
            return
        if self._table != table:
            # 刚点右键切换了表，字段还在加载：记下来，加载完自动继续
            self._pending = (mode, table)
            self._on_table_select()
            self.app._set_status(f"正在加载 {table} 的字段，加载后自动继续…")
            return
        if not self._conn:
            messagebox.showinfo("提示", "请先连接数据库")
            return
        cipher = self.app._require_cipher()
        if not cipher:
            return
        fields = self._checked_fields(table)
        if not fields:
            messagebox.showinfo("提示", "请先在右侧勾选要处理的字段（点第一列的方框）")
            return
        if not self._pk:
            messagebox.showwarning("无法批量处理", "该表没有单列主键，无法按主键分批更新。请改用命令行工具或手工处理。")
            return

        self.app._set_status(f"统计 {table} 行数…")

        def task():
            return table_ops.count_rows(self._conn, table)

        self._async(task, lambda n: self._confirm(mode, table, fields, n))

    def _confirm(self, mode: str, table: str, fields: list[str], rows: int) -> None:
        action = "加密" if mode == "encrypt" else "解密"
        note = "（压缩包/备份文件里保存的仍是密文）" if mode == "encrypt" else ""
        msg = (f"表 {table} 共 {rows:,} 行\n"
               f"将对 {len(fields)} 个字段执行「{action}」：{'、'.join(fields)}\n\n"
               f"处理过程中会直接写库并提交，建议先在小表上试一次。\n确定执行吗？")
        if not messagebox.askyesno(f"确认{action}", msg):
            return

        backup = None
        if self.backup_var.get():
            backup = table_ops.default_backup_path(table)

        if mode == "encrypt":
            # 加密会让字段变长，先体检：放不下就先加宽，避免 1406 Data too long
            self.app._set_status(f"检查 {len(fields)} 个字段的长度是否够放密文…")
            self._async(
                lambda: table_ops.check_lengths(self._conn, table, fields, self.app._cipher),
                lambda checks: self._after_check(table, fields, rows, backup, checks),
            )
        else:
            self._start_migrate(mode, table, fields, rows, backup)

    def _after_check(self, table: str, fields: list[str], rows: int, backup, checks: list[dict]) -> None:
        bad = [c for c in checks if not c["ok"]]
        if not bad:
            self._start_migrate("encrypt", table, fields, rows, backup)
            return
        lines = "\n".join(
            f"  {c['field']}：明文加密后最长需要 {c['need']} 字符，当前列只能放 {c['capacity']} 字符"
            for c in bad
        )
        if not messagebox.askyesno(
            "字段长度不够",
            f"直接加密会报 1406 Data too long：\n{lines}\n\n"
            f"是否自动加宽这些字段（只改长度，不动数据）后继续加密？",
        ):
            self.app._set_status("已取消：字段长度不够，未做任何修改")
            return
        self.app._set_status("正在加宽字段…")
        self._async(
            lambda: table_ops.widen_table(self._conn, table, fields, checks),
            lambda sqls: self._after_widen(table, fields, rows, backup, sqls),
        )

    def _after_widen(self, table: str, fields: list[str], rows: int, backup, sqls: list[str]) -> None:
        self.app._set_status(f"字段已加宽（{len(sqls)} 条 ALTER 已执行），开始加密…")
        self._start_migrate("encrypt", table, fields, rows, backup)

    def _start_migrate(self, mode: str, table: str, fields: list[str], rows: int, backup) -> None:
        self.progress.configure(maximum=max(rows, 1), value=0)

        def task():
            total = rows
            return table_ops.migrate(
                self._conn, table, fields, self.app._cipher, self._pk,
                mode=mode, batch_size=500, backup_path=backup,
                progress=lambda done, changed: self._queue.put(("progress", (done, changed, total))),
            )

        self._async(task, lambda stats: self._after_migrate(mode, table, backup, stats))

    def _after_migrate(self, mode: str, table: str, backup: Path | None, stats: dict) -> None:
        action = "加密" if mode == "encrypt" else "解密"
        self.progress.configure(value=self.progress["maximum"])
        tail = f"\n备份：{backup}" if (backup and Path(backup).exists()) else ""
        if mode == "encrypt" and stats["changed"] == 0 and stats["skipped"] > 0:
            messagebox.showinfo("无需重复加密",
                                f"{stats['skipped']:,} 个值已经是密文（AG1: 开头），已自动跳过，没有二次加密。{tail}")
        else:
            messagebox.showinfo(f"{action}完成",
                                f"扫描 {stats['total']:,} 行，修改 {stats['changed']:,} 行，"
                                f"跳过 {stats['skipped']:,} 个值，失败 {stats['failed']:,} 个。{tail}")
        self.app._set_status(f"{action}完成：修改 {stats['changed']:,} 行")
        for key in [k for k in self._checked if k[0] == table]:
            del self._checked[key]
        for key in [k for k in self._status if k[0] == table]:
            del self._status[key]
        self._on_table_select()

    # ------------------------------------------------------------ 复制
    def _copy_structure(self) -> None:
        table = self._current_table()
        if not table or not self._conn:
            return

        def task():
            fields = table_ops.table_fields(self._conn, table)
            lines = ["字段\t类型\t长度\t主键\t可空\t注释"]
            for f in fields:
                lines.append("\t".join([
                    f["name"], f["column_type"] or f["data_type"],
                    str(f.get("char_len") or ""),
                    "是" if f.get("col_key") == "PRI" else "",
                    "是" if f.get("nullable") == "YES" else "否",
                    f.get("comment") or "",
                ]))
            return "\n".join(lines)

        self._async(task, lambda text: self._copy(text, f"{table} 表结构"))

    def _copy_create(self) -> None:
        table = self._current_table()
        if not table or not self._conn:
            return

        def task():
            return table_ops.show_create(self._conn, table)

        self._async(task, lambda text: self._copy(text, f"{table} 建表语句"))

    def _copy(self, text: str, what: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.app._set_status(f"已复制{what}到剪贴板")
