"""
AES-256-GCM 字段加密核心。

密文格式：  AG1:<base64( iv(12字节) + ciphertext + tag(16字节) )>

设计要点：
1. 每条记录使用随机 IV，相同明文每次加密结果都不同，防彩虹表。
2. 使用 GCM 认证模式，密文被篡改 / 密钥不对会直接报错，不会返回错误明文。
3. 密文带 AG1: 版本前缀，方便日后做密钥轮换、也方便程序区分"这条是不是密文"。
4. 兼容历史数据：没有 AG1: 前缀的纯 base64 密文也能解。
"""

from __future__ import annotations

import base64
import binascii
import hmac
import os
from typing import Optional, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DEFAULT_PREFIX = "AG1:"
IV_LEN = 12          # GCM 推荐的 nonce 长度
TAG_LEN = 16         # GCM 认证标签长度
KEY_LEN = 32         # AES-256 需要 32 字节密钥
MIN_RAW_LEN = IV_LEN + TAG_LEN

BytesLike = Union[bytes, bytearray, str]


# ---------------------------------------------------------------- 异常定义
class CryptoError(Exception):
    """加解密相关的统一异常基类。"""


class InvalidKeyError(CryptoError):
    """密钥格式或长度不合法。"""


class DecryptError(CryptoError):
    """解密失败：密钥不对、密文被篡改、密文损坏。"""


# ---------------------------------------------------------------- 密钥处理
def generate_key() -> bytes:
    """生成一个 32 字节的 AES-256 密钥。"""
    return os.urandom(KEY_LEN)


def key_to_text(key: bytes, fmt: str = "base64") -> str:
    """密钥转成可文本保存的形式：base64(默认) 或 hex。"""
    if isinstance(key, str):
        key = key_from_text(key)
    if len(key) != KEY_LEN:
        raise InvalidKeyError(f"密钥必须为 {KEY_LEN} 字节")
    if fmt == "hex":
        return key.hex()
    elif fmt == "base64":
        return base64.b64encode(key).decode("ascii")
    raise ValueError("fmt 只支持 base64 / hex")


def key_from_text(text: str) -> bytes:
    """
    把文本形式的密钥解析成 bytes，兼容三种写法：
    - base64（标准或 urlsafe，44 字符左右）
    - hex（64 个十六进制字符）
    - 正好 32 个非 ASCII 字符的原始密钥（老项目常见写法）
    """
    if not isinstance(text, str):
        raise InvalidKeyError("密钥必须是字符串或 bytes")
    t = "".join(text.split())
    if not t:
        raise InvalidKeyError("密钥为空")

    # 1) hex
    if len(t) == KEY_LEN * 2 and all(ch in "0123456789abcdefABCDEF" for ch in t):
        return bytes.fromhex(t)

    # 2) base64 / urlsafe base64
    b64 = t.replace("-", "+").replace("_", "/")
    b64 += "=" * (-len(b64) % 4)
    try:
        raw = base64.b64decode(b64, validate=True)
        if len(raw) == KEY_LEN:
            return raw
    except (binascii.Error, ValueError):
        pass

    # 3) 原始 32 字符密钥
    if len(t.encode("utf-8")) == KEY_LEN:
        return t.encode("utf-8")

    raise InvalidKeyError(
        f"密钥无法识别：长度 {len(t)}，应为 base64(44字符)/ hex(64字符)/ 原始32字节"
    )


# ---------------------------------------------------------------- 加解密主体
class FieldCipher:
    """
    字段加解密器。线程安全（无共享可变状态），可在业务代码和图形工具中共用同一套逻辑。

    用法：
        cipher = FieldCipher(key_bytes)
        s = cipher.encrypt("13800000000")   # 写库前
        p = cipher.decrypt(s)               # 读库后
    """

    def __init__(
        self,
        key: BytesLike,
        *,
        prefix: str = DEFAULT_PREFIX,
        aad: str = "",
        keep_empty: bool = True,
    ) -> None:
        """
        :param key:   32 字节密钥（bytes 或 base64/hex 文本）
        :param prefix: 密文前缀，用于版本标识
        :param aad:   附加认证数据。填上表名.字段名可以让密文"绑死"在某一个字段，
                      被挪到别的字段就无法解密，安全性更高（不填则保持完全兼容）。
        :param keep_empty: True 时 None/空串原样返回，不做加解密
        """
        raw_key = key_from_text(key) if isinstance(key, str) else bytes(key)
        if len(raw_key) != KEY_LEN:
            raise InvalidKeyError(f"密钥必须为 {KEY_LEN} 字节，当前 {len(raw_key)} 字节")
        self._key = raw_key
        self._aes = AESGCM(raw_key)
        self.prefix = prefix
        self.aad = aad.encode("utf-8") if aad else b""
        self.keep_empty = keep_empty

    # 便于判断两个 cipher 是否用同一把密钥（密钥轮换时用）
    def same_key(self, other: "FieldCipher") -> bool:
        return hmac.compare_digest(self._key, other._key)

    # ---------------- 加密
    def encrypt(self, value: Optional[Union[str, bytes]]) -> Optional[str]:
        """明文字符串 -> 密文字符串（可直接存入 MySQL 的 VARCHAR）。"""
        if value is None:
            if self.keep_empty:
                return None
            raise CryptoError("待加密的值为空")
        if isinstance(value, bytes):
            data = value
        else:
            data = value.encode("utf-8")
            if data == b"" and self.keep_empty:
                return value

        nonce = os.urandom(IV_LEN)
        ct = self._aes.encrypt(nonce, data, self.aad)      # 返回 ciphertext + tag
        raw = nonce + ct
        return self.prefix + base64.b64encode(raw).decode("ascii")

    # ---------------- 解密
    def decrypt(self, cipher_text: Optional[Union[str, bytes]]) -> Optional[str]:
        """密文字符串 -> 明文字符串。失败抛 DecryptError。"""
        if cipher_text is None:
            return None if self.keep_empty else self._raise_empty()
        text = cipher_text.decode("utf-8", "ignore") if isinstance(cipher_text, bytes) else cipher_text
        text = "".join(text.split())          # 去掉复制粘贴带来的空格换行
        if text == "":
            return "" if self.keep_empty else self._raise_empty()

        if self.prefix and text.startswith(self.prefix):
            text = text[len(self.prefix):]

        b64 = text.replace("-", "+").replace("_", "/")
        b64 += "=" * (-len(b64) % 4)
        try:
            raw = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError) as e:
            raise DecryptError(f"密文不是合法的 base64：{e}") from e

        if len(raw) < MIN_RAW_LEN:
            raise DecryptError(f"密文长度不足（{len(raw)} 字节），可能被截断或字段类型太短")

        nonce, ct = raw[:IV_LEN], raw[IV_LEN:]
        try:
            plain = self._aes.decrypt(nonce, ct, self.aad)
        except InvalidTag as e:
            raise DecryptError("解密失败：密钥不匹配或密文被篡改（完整性校验未通过）") from e
        return plain.decode("utf-8")

    def try_decrypt(self, cipher_text: Optional[Union[str, bytes]]) -> Optional[str]:
        """解密失败时返回 None 而不是抛异常，适合批量处理 / 表格里逐格尝试。"""
        try:
            return self.decrypt(cipher_text)
        except CryptoError:
            return None

    def is_encrypted(self, text) -> bool:
        """粗略判断一段文本是不是本工具的密文（用于自动识别、防止重复加密）。"""
        if not isinstance(text, str) or not text.strip():
            return False
        t = "".join(text.split())
        if self.prefix and t.startswith(self.prefix):
            return True
        if len(t) < 40:
            return False
        b64 = t.replace("-", "+").replace("_", "/")
        b64 += "=" * (-len(b64) % 4)
        try:
            return len(base64.b64decode(b64, validate=True)) >= MIN_RAW_LEN
        except (binascii.Error, ValueError):
            return False

    def _raise_empty(self):
        raise CryptoError("待解密的值不能为空")


__all__ = [
    "DEFAULT_PREFIX",
    "CryptoError",
    "InvalidKeyError",
    "DecryptError",
    "FieldCipher",
    "generate_key",
    "key_to_text",
    "key_from_text",
]
