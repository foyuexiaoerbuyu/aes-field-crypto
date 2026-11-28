"""
密钥管理：生产用环境变量，本地工具用密钥文件。

读取优先级：
1. 环境变量 AES_FIELD_KEY        —— 直接给 base64 / hex 密钥
2. 环境变量 AES_FIELD_KEY_FILE   —— 给出密钥文件路径
3. 默认密钥文件 %USERPROFILE%\\.aes_field_crypto\\key.b64
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from .crypto import KEY_LEN, InvalidKeyError, generate_key, key_from_text, key_to_text

ENV_KEY = "AES_FIELD_KEY"
ENV_KEY_FILE = "AES_FIELD_KEY_FILE"


def default_key_path() -> Path:
    return Path.home() / ".aes_field_crypto" / "key.b64"


def save_key(key: bytes, path: Path | str | None = None) -> Path:
    """保存密钥到文件（仅限本机开发/运维使用）。"""
    p = Path(path) if path else default_key_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    if len(key) != KEY_LEN:
        raise InvalidKeyError(f"密钥必须为 {KEY_LEN} 字节")
    p.write_text(key_to_text(key) + "\n", encoding="utf-8")
    # 尽量收紧权限（Windows 上是尽力而为，不是强隔离）
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def load_key(path: Path | str | None = None) -> bytes:
    """按优先级读取密钥。找不到或格式错误抛 InvalidKeyError。"""
    text = os.environ.get(ENV_KEY)
    if text:
        return key_from_text(text)

    key_file = os.environ.get(ENV_KEY_FILE)
    p = Path(key_file) if key_file else (Path(path) if path else default_key_path())
    if p.exists():
        content = p.read_text(encoding="utf-8").strip()
        if content:
            return key_from_text(content)
    raise InvalidKeyError(
        f"未找到密钥：可设置环境变量 {ENV_KEY}，或把密钥写入 {p}"
    )


def create_key_file(path: Path | str | None = None) -> tuple[bytes, Path]:
    """生成新密钥并落盘，返回 (密钥, 文件路径)。"""
    key = generate_key()
    return key, save_key(key, path)


def security_warning() -> str:
    if sys.platform.startswith("win"):
        return "密钥文件仅用于本机工具与联调，生产请改用环境变量 / 密钥管理服务（KMS）。"
    return "密钥文件请设置为 600 权限，生产请改用环境变量 / KMS。"


__all__ = [
    "ENV_KEY",
    "ENV_KEY_FILE",
    "default_key_path",
    "save_key",
    "load_key",
    "create_key_file",
    "security_warning",
]
