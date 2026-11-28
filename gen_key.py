"""
生成密钥的命令行小工具。

  python gen_key.py            只打印 base64 密钥
  python gen_key.py --save     生成并写入默认位置（%USERPROFILE%\\.aes_field_crypto\\key.b64）
  python gen_key.py --save -o D:\\secure\\key.b64
  python gen_key.py --hex      以 hex 形式输出
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aes_field_crypto.crypto import generate_key, key_to_text  # noqa: E402
from aes_field_crypto.key_store import default_key_path, save_key  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="生成 AES-256 字段加密密钥")
    ap.add_argument("--save", action="store_true", help="写入密钥文件")
    ap.add_argument("-o", "--output", help="密钥文件路径，默认 %s" % default_key_path())
    ap.add_argument("--hex", action="store_true", help="输出 hex 格式")
    args = ap.parse_args()

    key = generate_key()
    text = key_to_text(key, "hex" if args.hex else "base64")

    if args.save:
        path = save_key(key, args.output) if args.output else save_key(key)
        print(f"密钥已保存到：{path}")
        print("密钥内容（请离线备份，丢失后数据无法恢复）：")
    else:
        print("密钥（%s格式，共 %d 字节）：" % ("hex" if args.hex else "base64", len(key)))
    print(text)

    if not args.save:
        print("\n提示：生产环境请通过环境变量注入，不要写进代码或提交到仓库。")
        print("  Windows:  setx AES_FIELD_KEY " + text)
        print("  Linux  :  export AES_FIELD_KEY=" + text)


if __name__ == "__main__":
    main()
