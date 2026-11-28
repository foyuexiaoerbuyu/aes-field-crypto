"""
图形化字段解密工作台（tkinter）。

功能：
1. 单条：密文 <-> 明文互转，自动识别输入类型
2. 批量：一行一条密文，批量解密成表格，可复制
3. 数据库：连 MySQL 只读查询，表格展示，双击某行查看解密后的字段值
4. 密钥：生成 / 校验 / 从文件或环境变量读取

安全约定：只读查询、不提供写库操作、日志不打印明文。
"""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .crypto import CryptoError, FieldCipher, InvalidKeyError, generate_key, key_from_text, key_to_text
from .fieldtab import FieldEncryptTab
from .key_store import ENV_KEY, default_key_path, load_key, save_key
from .mysql_helper import fetch_rows

APP_TITLE = "字段加密工作台 · AES-256-GCM"
FONT_NAME = "Microsoft YaHei UI"
MAX_BATCH = 5000


# ---------------------------------------------------------------- 小工具
def make_text(parent, height: int, **kw) -> tuple[tk.Text, ttk.Frame]:
    """返回 (Text 组件, 带滚动条的容器 Frame)。Frame 需要调用方自己 pack/grid。"""
    frame = ttk.Frame(parent)
    text = tk.Text(frame, height=height, wrap="word", undo=True,
                   font=(FONT_NAME, 10), relief="solid", borderwidth=1,
                   padx=8, pady=6, **kw)
    ys = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
    text.configure(yscrollcommand=ys.set)
    text.grid(row=0, column=0, sticky="nsew")
    ys.grid(row=0, column=1, sticky="ns")
    frame.grid_rowconfigure(0, weight=1)
    frame.grid_columnconfigure(0, weight=1)
    return text, frame


class DecryptApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self._cipher: FieldCipher | None = None
        self._db_queue: queue.Queue = queue.Queue()
        self._db_rows: list[dict] = []
        self._db_columns: list[str] = []

        root.title(APP_TITLE)
        root.geometry("1200x780")
        root.minsize(1000, 680)

        self._init_style()
        self._build_keybar()
        self._build_notebook()
        self._build_statusbar()

        self._autoload_key()

    # ------------------------------------------------------------ 样式
    def _init_style(self) -> None:
        style = ttk.Style()
        for name in ("vista", "winnative", "clam"):
            if name in style.theme_names():
                style.theme_use(name)
                break
        style.configure(".", font=(FONT_NAME, 10))
        style.configure("Title.TLabel", font=(FONT_NAME, 10, "bold"))
        style.configure("Ok.TLabel", foreground="#1a7f37", font=(FONT_NAME, 9))
        style.configure("Warn.TLabel", foreground="#b3261e", font=(FONT_NAME, 9))
        style.configure("Accent.TButton", font=(FONT_NAME, 10, "bold"))

    # ------------------------------------------------------------ 密钥栏
    def _build_keybar(self) -> None:
        bar = ttk.Frame(self.root, padding=(12, 10, 12, 6))
        bar.pack(fill="x")

        ttk.Label(bar, text="密钥", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        self.key_var = tk.StringVar()
        self.key_var.trace_add("write", lambda *_: self._on_key_change())
        entry = ttk.Entry(bar, textvariable=self.key_var, width=52, show="*")
        entry.grid(row=0, column=1, sticky="ew", padx=(8, 6))

        ttk.Button(bar, text="从文件读取", command=self._pick_key_file, width=12).grid(row=0, column=2, padx=2)
        ttk.Button(bar, text="用环境变量", command=self._load_env_key, width=12).grid(row=0, column=3, padx=2)
        ttk.Button(bar, text="生成新密钥", command=self._gen_key, width=12).grid(row=0, column=4, padx=2)

        self.key_state = ttk.Label(bar, text="密钥未加载", style="Warn.TLabel")
        self.key_state.grid(row=1, column=1, sticky="w", pady=(4, 0))

        self.mask_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="隐藏密钥", variable=self.mask_var,
                        command=lambda: entry.configure(show="*" if self.mask_var.get() else "")
                        ).grid(row=1, column=2, columnspan=2, sticky="w", pady=(4, 0))

        bar.grid_columnconfigure(1, weight=1)

    def _on_key_change(self) -> None:
        text = self.key_var.get().strip()
        if not text:
            self._cipher = None
            self.key_state.configure(text="密钥未加载", style="Warn.TLabel")
            return
        try:
            self._cipher = FieldCipher(text)
        except InvalidKeyError as e:
            self._cipher = None
            self.key_state.configure(text=f"密钥无效：{e}", style="Warn.TLabel")
        else:
            self.key_state.configure(text="密钥已加载（AES-256-GCM，32 字节）", style="Ok.TLabel")

    def _autoload_key(self) -> None:
        try:
            key = load_key()
        except InvalidKeyError:
            self._set_status(f"未自动找到密钥，可手动粘贴或用环境变量 {ENV_KEY}")
            return
        self.key_var.set(key_to_text(key))
        self._set_status(f"已自动加载密钥：{default_key_path()}")

    def _load_env_key(self) -> None:
        val = os.environ.get(ENV_KEY)
        if not val:
            messagebox.showinfo("提示", f"环境变量 {ENV_KEY} 未设置。\n可先执行：setx {ENV_KEY} <base64密钥>")
            return
        self.key_var.set(val)
        self._set_status("已从环境变量加载密钥")

    def _pick_key_file(self) -> None:
        path = filedialog.askopenfilename(title="选择密钥文件",
                                          filetypes=[("密钥文件", "*.b64 *.key *.txt"), ("全部文件", "*.*")])
        if not path:
            return
        try:
            content = open(path, encoding="utf-8").read().strip()
            self.key_var.set(content)
            self._set_status(f"已从文件加载密钥：{path}")
        except OSError as e:
            messagebox.showerror("读取失败", str(e))

    def _gen_key(self) -> None:
        if not messagebox.askyesno(
            "生成新密钥",
            "新密钥与旧密钥不兼容：用它加密的数据无法用旧密钥解密。\n\n确定生成一个新密钥吗？",
        ):
            return
        key = generate_key()
        b64 = key_to_text(key)
        self.key_var.set(b64)
        if messagebox.askyesno("保存密钥", f"是否把新密钥保存到默认位置？\n{default_key_path()}"):
            try:
                path = save_key(key)
            except OSError as e:
                messagebox.showerror("保存失败", str(e))
            else:
                self._set_status(f"新密钥已保存：{path}")
        else:
            self._set_status("新密钥未保存，请自行复制到安全位置")

    # ------------------------------------------------------------ 主区域
    def _build_notebook(self) -> None:
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=12, pady=(4, 0))
        self._build_tab_single(self.nb)
        self._build_tab_batch(self.nb)
        self._build_tab_db(self.nb)
        self.field_tab = FieldEncryptTab(self.nb, self)
        self.nb.add(self.field_tab, text="  表字段加密  ")
        self._build_tab_help(self.nb)

    def _build_statusbar(self) -> None:
        bar = ttk.Frame(self.root, padding=(12, 4))
        bar.pack(fill="x")
        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(bar, textvariable=self.status_var, style="Ok.TLabel").pack(side="left")
        ttk.Label(bar, text="内部工具 · 仅在本机使用", foreground="#888").pack(side="right")

    def _set_status(self, msg: str) -> None:
        self.status_var.set(msg)

    # ------------------------------------------------------------ Tab1 单条
    def _build_tab_single(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="  单条转换  ")

        top = ttk.Frame(tab)
        top.pack(fill="x")
        ttk.Label(top, text="模式").pack(side="left")
        self.mode_var = tk.StringVar(value="自动识别")
        ttk.Combobox(top, textvariable=self.mode_var, width=12, state="readonly",
                     values=["自动识别", "解密", "加密（测试用）"]).pack(side="left", padx=6)
        ttk.Label(top, text="自动识别：AG1: 开头按密文解，否则按明文加密",
                  foreground="#666").pack(side="left", padx=8)

        body = ttk.Frame(tab)
        body.pack(fill="both", expand=True, pady=(8, 0))
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(1, weight=3)
        body.grid_rowconfigure(4, weight=4)

        ttk.Label(body, text="输入", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        self.single_in, f1 = make_text(body, 6)
        f1.grid(row=1, column=0, sticky="nsew", pady=(4, 8))

        bar = ttk.Frame(body)
        bar.grid(row=2, column=0, sticky="ew")
        ttk.Button(bar, text="转换（Ctrl+Enter）", style="Accent.TButton",
                   command=self._do_single).pack(side="left")
        ttk.Button(bar, text="复制结果", command=self._copy_single_out).pack(side="left", padx=6)
        ttk.Button(bar, text="清空", command=self._clear_single).pack(side="left")

        out_head = ttk.Frame(body)
        out_head.grid(row=3, column=0, sticky="w", pady=(8, 0))
        ttk.Label(out_head, text="结果", style="Title.TLabel").pack(side="left")
        ttk.Label(out_head, text="（失败原因会显示在这里）", foreground="#666").pack(side="left", padx=6)
        self.single_out, f2 = make_text(body, 8)
        f2.grid(row=4, column=0, sticky="nsew", pady=(4, 0))

        for w in (self.single_in,):
            w.bind("<Control-Return>", lambda e: (self._do_single(), "break")[1])

    def _require_cipher(self) -> FieldCipher | None:
        if self._cipher is None:
            messagebox.showwarning("缺少密钥", "请先填入或加载 32 字节密钥（base64 / hex）。")
            return None
        return self._cipher

    def _do_single(self) -> None:
        cipher = self._require_cipher()
        if not cipher:
            return
        raw = self.single_in.get("1.0", "end").strip()
        self.single_out.delete("1.0", "end")
        if not raw:
            self._set_status("输入为空")
            return
        mode = self.mode_var.get()
        if mode == "自动识别":
            direction = "解密" if cipher.is_encrypted(raw) else "加密"
        elif mode == "解密":
            direction = "解密"
        else:
            direction = "加密"
        try:
            result = cipher.decrypt(raw) if direction == "解密" else cipher.encrypt(raw)
        except CryptoError as e:
            self.single_out.insert("1.0", f"【{direction}失败】{e}")
            self._set_status(f"{direction}失败")
            return
        self.single_out.insert("1.0", result or "")
        self._set_status(f"{direction}成功 · 输入 {len(raw)} 字符 → 输出 {len(result or '')} 字符")

    def _copy_single_out(self) -> None:
        text = self.single_out.get("1.0", "end").strip()
        if not text:
            self._set_status("没有可复制的内容")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._set_status("已复制结果到剪贴板")

    def _clear_single(self) -> None:
        self.single_in.delete("1.0", "end")
        self.single_out.delete("1.0", "end")
        self._set_status("已清空")

    # ------------------------------------------------------------ Tab2 批量
    def _build_tab_batch(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="  批量解密  ")

        ttk.Label(tab, text="每行一条密文（也可直接粘贴从数据库导出的一列）",
                  style="Title.TLabel").pack(anchor="w")
        self.batch_in, f = make_text(tab, 8)
        f.pack(fill="both", expand=False, pady=(6, 8))

        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        ttk.Button(bar, text="批量解密", style="Accent.TButton", command=self._do_batch).pack(side="left")
        ttk.Button(bar, text="复制选中明文", command=self._copy_batch_selected).pack(side="left", padx=6)
        ttk.Button(bar, text="导出结果 CSV", command=self._export_batch).pack(side="left", padx=2)
        ttk.Button(bar, text="清空", command=self._clear_batch).pack(side="left", padx=6)

        ttk.Label(tab, text="结果").pack(anchor="w", pady=(10, 2))
        table = ttk.Frame(tab)
        table.pack(fill="both", expand=True)
        self.batch_tree = ttk.Treeview(table, columns=("no", "plain", "note"), show="headings", height=10)
        self.batch_tree.heading("no", text="序号")
        self.batch_tree.heading("plain", text="明文")
        self.batch_tree.heading("note", text="说明")
        self.batch_tree.column("no", width=60, anchor="center", stretch=False)
        self.batch_tree.column("plain", width=560)
        self.batch_tree.column("note", width=260)
        ys = ttk.Scrollbar(table, orient="vertical", command=self.batch_tree.yview)
        self.batch_tree.configure(yscrollcommand=ys.set)
        self.batch_tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        table.grid_rowconfigure(0, weight=1)
        table.grid_columnconfigure(0, weight=1)
        self.batch_tree.bind("<Double-1>", lambda e: self._copy_batch_selected())

        # 结果表右键：复制选中行 / 全部选中 / 整表
        self.batch_menu = tk.Menu(self.root, tearoff=0)
        self.batch_menu.add_command(label="复制选中明文", command=self._copy_batch_selected)
        self.batch_menu.add_command(label="复制选中行（序号 + 明文）", command=lambda: self._copy_selected(with_no=True))
        self.batch_menu.add_command(label="复制所有选中行的明文", command=self._copy_selected_multi)
        self.batch_menu.add_separator()
        self.batch_menu.add_command(label="复制整个结果表", command=self._copy_batch_table)
        self.batch_tree.bind("<Button-3>", self._on_batch_right_click)
        self.batch_tree.bind("<Control-a>", lambda e: (self.batch_tree.selection_set(self.batch_tree.get_children()), "break")[1])

    def _do_batch(self) -> None:
        cipher = self._require_cipher()
        if not cipher:
            return
        lines = [ln.strip() for ln in self.batch_in.get("1.0", "end").splitlines()]
        lines = [ln for ln in lines if ln]
        if not lines:
            self._set_status("没有待解密的行")
            return
        if len(lines) > MAX_BATCH:
            messagebox.showwarning("行数过多", f"一次最多 {MAX_BATCH} 行，当前 {len(lines)} 行。")
            return

        self.batch_tree.delete(*self.batch_tree.get_children())
        ok = fail = 0
        for idx, line in enumerate(lines, 1):
            plain = cipher.try_decrypt(line)
            if plain is None:
                fail += 1
                self.batch_tree.insert("", "end", values=(idx, "", "解密失败：密钥不对或密文损坏"))
            else:
                ok += 1
                self.batch_tree.insert("", "end", values=(idx, plain, ""))
        self._set_status(f"批量解密完成：成功 {ok} 条，失败 {fail} 条")

    def _on_batch_right_click(self, event) -> None:
        iid = self.batch_tree.identify_row(event.y)
        if iid and iid not in self.batch_tree.selection():
            self.batch_tree.selection_set(iid)
        if not self.batch_tree.get_children():
            return
        try:
            self.batch_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.batch_menu.grab_release()

    def _copy_selected(self, with_no: bool = False) -> None:
        sel = self.batch_tree.selection()
        if not sel:
            self._set_status("请先选中一行")
            return
        values = self.batch_tree.item(sel[0], "values")
        plain = values[1] if len(values) > 1 else ""
        if not plain:
            self._set_status("该行没有明文可复制")
            return
        text = f"{values[0]}\t{plain}" if with_no else plain
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._set_status("已复制选中行" if with_no else "已复制该行明文")

    def _copy_selected_multi(self) -> None:
        sel = self.batch_tree.selection()
        if not sel:
            self._set_status("请先选中一行")
            return
        plains = [self.batch_tree.item(i, "values")[1] for i in sel]
        plains = [p for p in plains if p]
        if not plains:
            self._set_status("选中的行都没有明文可复制")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(plains))
        self._set_status(f"已复制 {len(plains)} 行明文")

    def _copy_batch_table(self) -> None:
        rows = [self.batch_tree.item(i, "values") for i in self.batch_tree.get_children()]
        if not rows:
            self._set_status("没有可复制的结果")
            return
        lines = ["序号\t明文\t说明"] + ["\t".join(str(v) for v in r) for r in rows]
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(lines))
        self._set_status(f"已复制整张结果表（{len(rows)} 行，制表符分隔，可直接粘进 Excel）")

    def _copy_batch_selected(self) -> None:
        sel = self.batch_tree.selection()
        if not sel:
            self._set_status("请先选中一行")
            return
        values = self.batch_tree.item(sel[0], "values")
        text = values[1] if len(values) > 1 else ""
        if not text:
            self._set_status("该行没有明文可复制")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._set_status("已复制该行明文")

    def _export_batch(self) -> None:
        rows = [self.batch_tree.item(i, "values") for i in self.batch_tree.get_children()]
        if not rows:
            self._set_status("没有可导出的结果")
            return
        path = filedialog.asksaveasfilename(title="导出 CSV", defaultextension=".csv",
                                            filetypes=[("CSV", "*.csv")],
                                            initialfile="decrypted.csv")
        if not path:
            return
        try:
            import csv
            with open(path, "w", newline="", encoding="utf-8-sig") as fh:
                w = csv.writer(fh)
                w.writerow(["序号", "明文", "说明"])
                w.writerows(rows)
        except OSError as e:
            messagebox.showerror("导出失败", str(e))
            return
        self._set_status(f"已导出 {len(rows)} 条到 {path}")
        messagebox.showwarning("安全提醒", "导出的 CSV 是明文数据，用完请及时删除。")

    def _clear_batch(self) -> None:
        self.batch_in.delete("1.0", "end")
        self.batch_tree.delete(*self.batch_tree.get_children())
        self._set_status("已清空")

    # ------------------------------------------------------------ Tab3 数据库
    def _build_tab_db(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="  MySQL 取密文  ")

        form = ttk.Frame(tab)
        form.pack(fill="x")
        self.db_host = tk.StringVar(value="127.0.0.1")
        self.db_port = tk.StringVar(value="3306")
        self.db_user = tk.StringVar(value="root")
        self.db_pwd = tk.StringVar()
        self.db_name = tk.StringVar()
        self.db_limit = tk.StringVar(value="50")
        self.db_ssl = tk.BooleanVar(value=False)

        def cell(r, c, label, var, width=16, show=None):
            ttk.Label(form, text=label).grid(row=r, column=c * 2, sticky="w", padx=(0, 4), pady=3)
            ttk.Entry(form, textvariable=var, width=width, show=show).grid(
                row=r, column=c * 2 + 1, sticky="w", padx=(0, 14), pady=3)

        cell(0, 0, "主机", self.db_host, width=14)
        cell(0, 1, "端口", self.db_port, width=6)
        cell(0, 2, "用户", self.db_user, width=10)
        cell(0, 3, "密码", self.db_pwd, width=13, show="*")
        cell(0, 4, "库名", self.db_name, width=14)
        cell(0, 5, "行数上限", self.db_limit, width=6)
        ttk.Checkbutton(form, text="启用 SSL", variable=self.db_ssl).grid(row=0, column=12, sticky="w", padx=(0, 0))

        ttk.Label(tab, text="查询 SQL（仅支持只读语句）", style="Title.TLabel").pack(anchor="w", pady=(8, 4))
        self.sql_in = tk.Text(tab, height=4, wrap="none", font=("Consolas", 10),
                              relief="solid", borderwidth=1, padx=8, pady=6)
        self.sql_in.pack(fill="x")
        self.sql_in.insert("1.0", "SELECT id, phone, id_card FROM user_info LIMIT 50")

        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=8)
        ttk.Button(bar, text="连接并查询", style="Accent.TButton",
                   command=self._run_db_query).pack(side="left")
        ttk.Button(bar, text="解密选中行", command=self._decrypt_selected_row).pack(side="left", padx=6)
        ttk.Button(bar, text="复制选中行明文", command=self._copy_decrypted_row).pack(side="left")
        ttk.Label(bar, text="双击表格行 = 查看解密结果", foreground="#666").pack(side="left", padx=12)

        pane = ttk.Panedwindow(tab, orient="vertical")
        pane.pack(fill="both", expand=True)

        tframe = ttk.Frame(pane)
        self.db_tree = ttk.Treeview(tframe, show="headings", height=8)
        ys = ttk.Scrollbar(tframe, orient="vertical", command=self.db_tree.yview)
        xs = ttk.Scrollbar(tframe, orient="horizontal", command=self.db_tree.xview)
        self.db_tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        self.db_tree.grid(row=0, column=0, sticky="nsew")
        ys.grid(row=0, column=1, sticky="ns")
        xs.grid(row=1, column=0, sticky="ew")
        tframe.grid_rowconfigure(0, weight=1)
        tframe.grid_columnconfigure(0, weight=1)
        self.db_tree.bind("<Double-1>", lambda e: self._decrypt_selected_row())

        oframe = ttk.Frame(pane)
        ttk.Label(oframe, text="选中行的解密结果", style="Title.TLabel").pack(anchor="w", pady=(4, 2))
        self.db_out, inner = make_text(oframe, 8)
        inner.pack(fill="both", expand=True)
        oframe.pack_propagate(True)

        pane.add(tframe, weight=1)
        pane.add(oframe, weight=1)

    def _conn_params(self) -> dict:
        if not self.db_name.get().strip():
            raise ValueError("请填写库名")
        if not self.db_user.get().strip():
            raise ValueError("请填写用户名")
        return dict(
            host=self.db_host.get().strip() or "127.0.0.1",
            port=int(self.db_port.get().strip() or 3306),
            user=self.db_user.get().strip(),
            password=self.db_pwd.get(),
            database=self.db_name.get().strip(),
            sql=self.sql_in.get("1.0", "end").strip(),
            limit=int(self.db_limit.get().strip() or 50),
            use_ssl=bool(self.db_ssl.get()),
        )

    def _run_db_query(self) -> None:
        try:
            params = self._conn_params()
        except ValueError as e:
            messagebox.showwarning("参数不完整", str(e))
            return
        self._set_status("正在查询…")
        self.db_out.delete("1.0", "end")

        def worker():
            try:
                cols, rows = fetch_rows(**params)
                self._db_queue.put(("ok", cols, rows))
            except Exception as e:  # noqa: BLE001
                self._db_queue.put(("err", str(e)))

        threading.Thread(target=worker, daemon=True).start()
        self.root.after(120, self._poll_db_queue)

    def _poll_db_queue(self) -> None:
        try:
            msg = self._db_queue.get_nowait()
        except queue.Empty:
            self.root.after(120, self._poll_db_queue)
            return
        if msg[0] == "err":
            self._set_status("查询失败")
            messagebox.showerror("查询失败", msg[1])
            return
        _, cols, rows = msg
        self._db_columns = cols
        self._db_rows = rows
        self._render_db_rows()
        self._set_status(f"查询成功：{len(rows)} 行 / {len(cols)} 列")

    def _render_db_rows(self) -> None:
        tree = self.db_tree
        tree.delete(*tree.get_children())
        cols = self._db_columns
        tree["columns"] = cols
        for c in cols:
            tree.heading(c, text=c)
            tree.column(c, width=180, anchor="w")
        for row in self._db_rows:
            tree.insert("", "end", values=[self._ellipsis(row.get(c)) for c in cols])

    @staticmethod
    def _ellipsis(value, limit: int = 60):
        s = "" if value is None else str(value)
        return s if len(s) <= limit else s[:limit] + "…"

    def _selected_row_index(self) -> int | None:
        sel = self.db_tree.selection()
        if not sel:
            return None
        child = sel[0]
        return self.db_tree.index(child)

    def _decrypt_row_text(self, row: dict) -> str:
        cipher = self._cipher
        out = []
        for k, v in row.items():
            if v is None:
                out.append(f"{k} = NULL")
                continue
            plain = cipher.try_decrypt(v) if (cipher and isinstance(v, str)) else None
            if plain is None:
                out.append(f"{k} = {v}")
            else:
                out.append(f"{k} = {plain}    ← 已解密")
        return "\n".join(out)

    def _decrypt_selected_row(self) -> None:
        idx = self._selected_row_index()
        if idx is None:
            messagebox.showinfo("提示", "请先在表格里选中一行")
            return
        if not self._cipher:
            self._require_cipher()
            return
        row = self._db_rows[idx]
        self.db_out.delete("1.0", "end")
        self.db_out.insert("1.0", self._decrypt_row_text(row))
        self._set_status(f"已解密第 {idx + 1} 行")

    def _copy_decrypted_row(self) -> None:
        text = self.db_out.get("1.0", "end").strip()
        if not text:
            self._set_status("请先解密一行")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self._set_status("已复制该行明文")

    # ------------------------------------------------------------ Tab4 帮助
    def _build_tab_help(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=12)
        nb.add(tab, text="  密钥与说明  ")

        box = ttk.LabelFrame(tab, text="当前密钥", padding=10)
        box.pack(fill="x")
        self.key_text = tk.Text(box, height=3, wrap="char", font=("Consolas", 10),
                                relief="solid", borderwidth=1, padx=8, pady=6)
        self.key_text.pack(fill="x")
        brow = ttk.Frame(box)
        brow.pack(fill="x", pady=(6, 0))
        ttk.Button(brow, text="把密钥栏内容写到这里", command=lambda: (
            self.key_text.delete("1.0", "end"),
            self.key_text.insert("1.0", self.key_var.get().strip()))).pack(side="left")
        ttk.Button(brow, text="复制", command=lambda: (
            self.root.clipboard_clear(),
            self.root.clipboard_append(self.key_text.get("1.0", "end").strip()),
            self._set_status("已复制密钥"))).pack(side="left", padx=6)
        ttk.Button(brow, text="保存到默认位置", command=self._save_current_key).pack(side="left")

        help_box = ttk.LabelFrame(tab, text="使用说明", padding=10)
        help_box.pack(fill="both", expand=True, pady=(10, 0))
        tips = (
            "1. 密钥：32 字节（AES-256）。可粘贴 base64 / hex，或用环境变量 AES_FIELD_KEY。\n"
            "2. 密文格式：AG1: + base64(iv + 密文 + 认证标签)，每条都不同，属正常现象。\n"
            "3. 同一明文两次加密结果不同，不要用密文做等值查询；需要检索时另存 HMAC 哈希列。\n"
            "4. 数据库页只读：SELECT / SHOW / DESC / EXPLAIN，不支持任何写库语句。\n"
            "5. 解密失败一般三种原因：密钥不对、密文被复制时截断、字段长度不够（建议 VARCHAR(255)+）。\n"
            "6. 本工具会显示明文，请勿在公共屏幕操作；导出的 CSV 用完删除。\n"
            "7. 生产环境不要把密钥写在代码或配置文件里，用 KMS / 环境变量注入。"
        )
        self.help_text = tk.Text(help_box, height=14, wrap="word", font=(FONT_NAME, 10),
                                 relief="flat", padx=6, pady=6, background="#ffffff")
        self.help_text.pack(fill="both", expand=True)
        self.help_text.insert("1.0", tips)
        self.help_text.configure(state="disabled")

    def _save_current_key(self) -> None:
        text = self.key_var.get().strip()
        if not text:
            messagebox.showwarning("提示", "密钥栏为空")
            return
        try:
            key_bytes = key_from_text(text)
        except InvalidKeyError as e:
            messagebox.showerror("密钥无效", str(e))
            return
        try:
            path = save_key(key_bytes)
        except OSError as e:
            messagebox.showerror("保存失败", str(e))
            return
        self._set_status(f"密钥已保存：{path}")
        messagebox.showwarning("安全提醒", "密钥文件已落盘，请确认该目录不在代码仓库 / 共享网盘内。")


# ---------------------------------------------------------------- 入口
def main() -> None:
    try:  # Windows 高 DPI，避免界面发虚
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    root = tk.Tk()
    DecryptApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
