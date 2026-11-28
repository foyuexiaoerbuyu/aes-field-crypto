# 字段加密工作台 · AES-256-GCM

> 给 MySQL 字段做透明加密：**业务代码加解密，图形界面查数据时解密查看**。零依赖单文件 exe，也能直接当 Python 包用。

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![AES](https://img.shields.io/badge/Crypto-AES--256--GCM-green)
![MySQL](https://img.shields.io/badge/MySQL-5.7%20%7C%208.0-orange)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## 它解决什么问题

手机号、身份证、地址、银行卡号这类字段按要求不能明文落库，但真实落地时会撞上三个麻烦：

1. 加密后**没法再查数据库看内容**，运维/开发排查数据全靠猜；
2. 历史数据是明文，**怎么安全地批量转成密文**，中途报错怎么办；
3. 字段长度不够、重复加密、密文没前缀分不清——都是常见坑。

这个项目把这三件事一起做了：AES-256-GCM 字段级加密 + 配置驱动的存量迁移命令行 + 一个能连库的桌面工具（单文件 exe，不用装 Python）。

## 界面

| 表字段加密：勾字段直接批量加密 / 解密 | MySQL 取密文：只读查询 + 双击解密 |
| --- | --- |
| ![](assets/表字段加密.png) | ![](assets/MySQL取密文.png) |
| **批量解密**：一行一条密文，右键复制结果 | **单条转换**：粘一条数据自动判断加/解密 |
| ![](assets/批量解密.png) | ![](assets/单条转换.png) |

## 主要功能

- **字段级加密**：只加密声明的列，其他列原样进出；密文带 `AG1:` 版本前缀，格式 `AG1:base64(iv‖密文‖tag)`，同一明文每次结果不同（随机 IV，防彩虹表）。
- **批量加密/解密**：界面左侧选表、右侧勾字段，即可对库里的列批量转换；左侧表右键支持加密、解密、复制表结构、复制建表语句。
- **加密状态回显**：每行第一列复选框跟着"是否已加密"自动打勾；部分加密的标黄、不支持的列标灰。
- **防二次加密**：加密只处理非密文值，已加密的自动跳过；解密只处理密文值。
- **长度体检 + 一键加宽**：加密前先算"这列最长明文加密后要多少字符"，不够就提示并自动 `ALTER TABLE ... MODIFY COLUMN`，避免 `1406 Data too long`。
- **每批 500 行一个事务**：中途出错整批回滚，不会留下半明文半密文的烂摊子。
- **存量迁移命令行**：`preview / run / verify / restore` 四步走，配置写在 JSON 里，支持 `where` 限定范围、哈希列（用于等值查询）。
- **可直接嵌入业务代码**：`FieldCipher` / `MySQLFieldCrypto` / `index_hash`，加解密只发生在你声明的那几个字段。

## 快速开始

**① 用现成的 exe（推荐给同事/运维）**

下载 `dist/字段加密工作台.exe`，双击，无需安装 Python。首次打开点「生成新密钥」，密钥保存在 `%USERPROFILE%\.aes_field_crypto\key.b64`。

> exe 里**不含密钥**；换机器解密同一批数据，要把同一个密钥文件带过去。密钥丢了数据就解不开，请离线单独备份。

**② 用源码**

```bash
git clone <this-repo>
cd <repo>
python -m pip install -r requirements.txt

python gen_key.py --save      # 生成并保存密钥
python run_gui.py             # 打开图形工具
python test_crypto.py -v      # 24 条单元测试
python test_encrypt_fields.py # 5 条迁移测试
```

**③ 嵌进业务代码**

```python
from aes_field_crypto import FieldCipher, MySQLFieldCrypto, load_key

cipher = FieldCipher(load_key())              # 生产改成 FieldCipher(os.environ["AES_FIELD_KEY"])
fc = MySQLFieldCrypto(cipher, fields={"phone", "id_card"})

params = fc.encrypt_record({"username": "zhangsan", "phone": "13800000000"})  # 写库前
row = fc.decrypt_record(cur.fetchone())                                      # 读库后
```

## 项目结构

```
├─ aes_field_crypto/            # 核心包（拷进你的项目就能用）
│  ├─ crypto.py                 # AES-256-GCM 加解密 + 密钥解析
│  ├─ key_store.py              # 密钥读取：环境变量 / 密钥文件
│  ├─ mysql_helper.py           # 按字段加解密 + 只读查询 + 建表示例
│  ├─ hash_index.py             # 可检索字段的 HMAC 哈希索引
│  ├─ table_ops.py              # 库表/字段读取、状态判断、按主键批量加解密
│  ├─ gui.py                    # tkinter 图形界面
│  ├─ fieldtab.py               # 图形界面里的「表字段加密」页签
│  └─ __init__.py
├─ run_gui.py                   # 启动图形工具
├─ gen_key.py                   # 命令行生成密钥
├─ example_usage.py             # 业务接入示例（默认演练，不写库）
├─ encrypt_fields.py            # 存量迁移命令行（配置驱动）
├─ field_config.example.json    # 迁移配置示例
├─ test_crypto.py               # 24 条单元测试
├─ test_encrypt_fields.py       # 5 条迁移测试
├─ build_exe.ps1                # 打包单文件 exe
├─ dist/字段加密工作台.exe        # 免安装构建产物
├─ requirements.txt
├─ LICENSE                      # MIT
└─ README.md
```

---

## 一、快速开始（命令细节）

图形工具启动后会自动读取默认位置或环境变量里的密钥，密钥栏变绿即可用。

---

## 二、密文长什么样

```
AG1:BASE64( iv(12字节) ‖ 密文 ‖ 认证标签(16字节) )
```

- 同一明文每次加密结果都不同（随机 IV），这是正常设计，便于防彩虹表。
- `AG1:` 是版本前缀，日后换算法 / 换密钥时靠它区分；老数据没有前缀也能解。
- 明文 11 位手机号约 **56 个字符**，字段建议 `VARCHAR(255)`，身份证、地址用 `VARCHAR(512)` 更稳。

---

## 三、业务代码怎么用（三步）

```python
from aes_field_crypto import FieldCipher, MySQLFieldCrypto, load_key

cipher = FieldCipher(load_key())                 # 生产改成 FieldCipher(os.environ["AES_FIELD_KEY"])
fc = MySQLFieldCrypto(cipher, fields={"phone", "id_card"})

# 写入：dict 明文 -> dict 密文
params = fc.encrypt_record({"username": "zhangsan", "phone": "13800000000", "id_card": "..."})
cur.execute("INSERT INTO user_info (username, phone, id_card) VALUES (%s, %s, %s)",
            (params["username"], params["phone"], params["id_card"]))

# 读取：dict 密文 -> dict 明文
cur.execute("SELECT id, phone, id_card FROM user_info WHERE id = %s", (1,))
row = fc.decrypt_record(cur.fetchone())
```

只加解密你声明的那几个字段，其他字段原样进出；已经加过密的字段不会被二次加密。

更完整的读写 + 检索示例见 `example_usage.py`（默认演练模式，加 `--run` 才连库）。

### 需要按手机号查询怎么办
AES-GCM 带随机 IV，**密文不能做等值查询、不能 like**。做法是再加一列哈希：

```python
from aes_field_crypto import index_hash

h = index_hash("13800000000", hash_key, namespace="user_info.phone")
# 入库时同时写 phone(密文) 和 phone_hash(哈希)，查询用 where phone_hash = h
```

`phone` 只用来展示/解密，`phone_hash` 只用来检索，两者职责分离。

---

## 四、表结构建议

```sql
CREATE TABLE user_info (
    id          BIGINT       PRIMARY KEY AUTO_INCREMENT,
    username    VARCHAR(64)  NOT NULL,
    phone       VARCHAR(255) NULL COMMENT '加密：AG1:base64',
    phone_hash  CHAR(64)     NULL COMMENT 'HMAC-SHA256，用于等值查询',
    id_card     VARCHAR(255) NULL COMMENT '加密',
    create_time DATETIME     DEFAULT CURRENT_TIMESTAMP,
    KEY idx_phone_hash (phone_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
```

**不要加密主键、外键、时间、金额等要参与查询排序的字段**，只加密真正的敏感内容。

---

## 五、图形工具五个页签

| 页签 | 用法 |
| --- | --- |
| 单条转换 | 粘贴一条数据，自动判断是密文就解、是明文就加（加密仅供联调测试） |
| 批量解密 | 一行一条密文，批量出表格；结果表支持右键复制：选中明文 / 选中行（序号+明文）/ 所有选中行 / 整张表（可多选，Ctrl+A 全选，双击也可直接复制） |
| MySQL 取密文 | 填连接信息 + 只读 SQL，表格展示，双击某行看该行所有字段的解密结果 |
| 表字段加密 | 连库后左侧选表、右侧勾字段，直接对库里的字段做批量加密 / 解密（见下节） |
| 密钥与说明 | 查看 / 复制 / 保存密钥，工具使用说明 |

数据库页是**硬性只读**：只放行 `SELECT / SHOW / DESC / DESCRIBE / EXPLAIN`，写库语句一律拒绝执行，避免工具被误当成改库工具。「表字段加密」是唯一会写库的页签，执行前有二次确认 + 可选备份。

### 「表字段加密」页签怎么用

![表字段加密](assets/界面预览.png)

1. 填主机 / 端口 / 用户 / 密码 / 库名，点「连接」，再点「刷新表」。
2. 左上是搜索框，输入关键字实时过滤表名；左侧列表显示表名和约行数。
3. 选中一张表，右侧列出全部字段：**加密勾选框、字段名、类型、长度、主键、可空、注释、状态**。
4. 在右侧勾选要处理的字段（点第一列方框或按空格键），一行一行勾，也可以「全选可加密」。
5. 点「加密勾选字段」或「解密勾选字段」，确认后按主键翻页批量写库；底部有进度条，状态栏会给出扫描 / 修改 / 跳过 / 失败的行数。

关于「状态」列和勾选框：

- `已加密` 的行，第一列方框会自动打勾（这是回显，告诉你这列库里已经是密文）；`未加密` 不打勾；`部分加密 10/30` 标黄、不打勾；`不支持` 标灰（int、datetime 等非字符串列不参与加解密）。
- 你手动改过勾选后，以你的选择为准（取消勾选后切到别的表再切回来，仍然是取消状态）。
- 左侧表右键菜单：**加密该表勾选字段 / 解密该表勾选字段 / 复制表结构 / 复制建表语句 / 刷新该表字段状态**。复制出来的是「字段 类型 长度 主键 可空 注释」的制表符表格和完整 `CREATE TABLE` 语句，可直接贴进文档。
- 勾了「操作前备份（密文 CSV）」的话，写库前会先把原值导出到 `backups/表名_时间.csv`；解密的备份是密文、加密的备份是明文，都请当敏感文件处理、用完删除。

两个已知限制：**批量写要求单列主键**（无主键或联合主键时按钮会提示无法批量处理）；只能处理字符串类型的列，数字和日期列加密后无法再参与计算和排序。

### 加密长度与重复加密（踩过的坑）

密文长度按 `4 + 4*ceil((明文字节 + 28)/3)` 估算：中文按 3 字节算，1 个汉字加密后约 4 个字符，加 28 字节固定开销。所以 `VARCHAR(200)` 放 87 个汉字的标题就会报 `1406 Data too long for column 'title'`。

现在的处理方式：

1. **点「加密勾选字段」前会自动体检**：先查每列最长明文的字节数、算出密文需要多少字符，和列当前长度比。不够时会弹窗列出「字段：需要 404 字符，当前只能放 200 字符」，问你要不要**自动加宽**（只执行 `ALTER TABLE ... MODIFY COLUMN` 改长度，不动数据，保留 NULL / 注释），点"是"就改完继续加密，点"否"就什么都不改。
2. **每批 500 行是一个事务**：中途出错会整批 `ROLLBACK`，不会留下"一半明文一半密文"的烂摊子，报错信息会写明是哪张表哪个字段、并提示先加宽。
3. **不会二次加密**：加密只处理非密文值（`AG1:` 开头的一律跳过，还会校验能否解密），解密只处理密文值。已经全加密的字段再点一次加密，会提示"20 个值已经是密文，已自动跳过，没有二次加密"，`changed = 0`。
4. 备份 CSV 只在**确实有数据被改动**时才生成，纯跳过的一次操作不会留下空文件。

加密前后的建议：手机号 `VARCHAR(255)`、身份证/地址 `VARCHAR(512)`、标题这类自由文本如果普遍较长，先按上面提示让工具自动加宽。

---

## 六、密钥怎么管

| 场景 | 做法 |
| --- | --- |
| 生产 | 环境变量 `AES_FIELD_KEY`（base64）或 KMS 注入，代码里不出现密钥 |
| 联调 / 本机 | `AES_FIELD_KEY_FILE` 指定路径，或默认 `%USERPROFILE%\.aes_field_crypto\key.b64` |
| 备份 | 密钥离线单独备份，**不与数据库备份放一起**；丢了数据就真的解不开了 |

```powershell
setx AES_FIELD_KEY "<base64密钥>"     # 设置后重新打开终端生效
```

---

## 七、打包成 exe（分发给同事，不给他们装环境）

```powershell
.\build_exe.ps1
```

产物 `dist\字段加密工作台.exe`（约 16 MB，单文件），双击即用，**目标机器不需要装 Python、也不用 pip install**：tkinter、cryptography、pymysql 都已打进 exe。

- exe 里**不含密钥**，第一次用点「生成新密钥」或「从文件读取」；密钥默认落在 `%USERPROFILE%\.aes_field_crypto\key.b64`。
- 换机器解密同一批数据，要把同一个密钥文件带过去；密钥丢了数据就解不开。
- 首次运行 Windows SmartScreen 可能提示"未识别的应用"，点"更多信息 → 仍要运行"；企业环境可用代码签名证书签一下。
- 想换图标：在 `build_exe.ps1` 里加 `--icon app.ico`。
- 注意 exe 是单文件自解压，启动时会有 1～2 秒解包，属正常现象。

---

## 八、常见报错对照

| 提示 | 原因 |
| --- | --- |
| 密钥无法识别 | 密钥不是 32 字节；应给 base64(44字符) / hex(64字符) / 原始32字节 |
| 解密失败：密钥不匹配或密文被篡改 | 密钥不对，或密文复制时截断、字段长度不够 |
| 密文长度不足 | 字段太短被截断，或只复制了半截密文 |
| 密文不是合法的 base64 | 粘贴进了别的内容，或混入了中文符号 |

---

## 九、把"我想加密的字段"加密到库里（存量迁移）

字段清单不改库结构、不加触发器，全部由 `field_config.json` 决定。把示例复制一份改名：

```json
{
  "key_column": "id",
  "batch_size": 500,
  "backup_dir": "backups",
  "hash_key_env": "INDEX_HASH_KEY",
  "tables": [
    { "table": "user_info", "fields": ["phone", "id_card"], "where": "", "hash_fields": { "phone": "phone_hash" } },
    { "table": "order_info", "fields": ["receiver_address", "receiver_phone"], "where": "create_time >= '2025-01-01'", "hash_fields": {} }
  ]
}
```

- `table` / `fields`：要加密哪张表哪几列，写多少张表都可以
- `where`：只处理部分数据（比如只加密近一年的单），留空就是全表
- `key_column`：翻页用的主键，必须是唯一且递增
- `hash_fields`：需要按手机号查的场景，把哈希写进 `phone_hash` 这类列

执行四步：

```powershell
# 1. 体检：行数、已加密数、字段长度够不够、样例密文长度（不写库）
python encrypt_fields.py preview -c field_config.json

# 2. 试跑 100 行（还是演练，不写库），看输出对不对
python encrypt_fields.py run -c field_config.json --limit 100

# 3. 正式执行：自动先备份原值（备份文件里也是密文），再分批 UPDATE
python encrypt_fields.py run -c field_config.json --execute

# 4. 校验：还剩多少未加密、抽样能否解密
python encrypt_fields.py verify -c field_config.json
```

写错了可以回滚：`python encrypt_fields.py restore -c field_config.json --table user_info --backup backups\user_info_20261128_101500.csv --execute`

几个硬性前提：

1. **字段长度先加宽**：`ALTER TABLE user_info MODIFY phone VARCHAR(255);`，11 位手机号密文约 56 字符。
2. **必须先停写或加锁**：迁移期间应用还在写明文，会出现半明文半密文。标准做法是停服 10 分钟，或先改应用为"写加密 + 读兼容两者"，再跑迁移。
3. **业务代码同步改**：`encrypt_record` 写库前、`decrypt_record` 读库后（见第三节），否则接口会把密文直接吐给前端。
4. `--execute` 之前默认只演练，看到统计数字确认无误再执行；中途 Ctrl+C 中断后重跑会自动跳过已加密行。

性能参考（本机实测，18 核 CPU，仅 AES-256-GCM 计算部分）：100 万行 × 2 个字段，加密约 **2 秒**、解密约 **2.3 秒**。真正耗时在数据库：100 万行通常 **几分钟到二十几分钟**，取决于 MySQL 写入能力，每批 500～2000 行、按主键翻页最稳。

---

## 十、几条底线（建议照做）

1. 密钥不进代码、不进 Git、不进日志；日志里只打印 `AG1:xxx…` 这种截断形式。
2. 解密界面只在自己电脑上用，别在投屏 / 远程共享时打开。
3. 导出的 CSV 是明文，用完立刻删除，别传微信/群文件。
4. 生产库给应用账号最小权限，工具用只读账号连库。
5. 需要更严的场景，给 `FieldCipher(aad="user_info.phone")` 加上绑定：密文被挪到别的字段就解不开。

---

## 十一、构建 exe

```powershell
python -m pip install pyinstaller
.\build_exe.ps1
```

产物 `dist\字段加密工作台.exe`（单文件，约 15 MB，`--onefile --windowed`）。

---

## 参与开发

```bash
python -m pip install -r requirements.txt
python test_crypto.py -v
python test_encrypt_fields.py
```

欢迎提 issue / PR。改动请保持"只加密声明的字段、密文带 `AG1:` 前缀、出错回滚"这三条不变式。

## 免责与合规

本项目只提供技术工具，请在你**有权处理的数据**上使用；采集、存储、使用个人信息需遵守所在地区的法律法规（如《个人信息保护法》《GDPR》），并做好密钥管理与访问控制。

## License

[MIT](LICENSE) © 2026 毛毛虫
