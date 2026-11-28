"""
可检索字段的哈希索引。

AES-GCM 用随机 IV，同一明文密文不同，无法直接做等值查询。
做法：给需要检索的字段再存一列 HMAC-SHA256 哈希（确定性、不可逆），
查询时用同样的哈希做 where 条件，命中后再解密展示。

    phone_enc  ->  AG1:xxxx          只用于展示 / 解密
    phone_hash ->  hmac hexdigest    只用于 where 条件、建索引
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Optional, Union


def index_hash(
    value: Optional[Union[str, bytes]],
    key: Union[bytes, str, bytearray],
    *,
    namespace: str = "default",
) -> Optional[str]:
    """
    :param value:     明文字段值
    :param key:       哈希密钥 bytes（建议与加密密钥分开管理）
    :param namespace: 命名空间，用来区分不同字段/表，避免跨字段哈希碰撞复用
    """
    if value is None or value == "":
        return None
    if isinstance(value, str):
        data = value.strip().encode("utf-8")
    else:
        data = bytes(value)
    if isinstance(key, str):
        key = key.encode("utf-8")
    msg = namespace.encode("utf-8") + b"|" + data
    return hmac.new(bytes(key), msg, hashlib.sha256).hexdigest()


def is_index_hash(text: str) -> bool:
    return isinstance(text, str) and len(text) == 64 and all(
        ch in "0123456789abcdef" for ch in text.lower()
    )


__all__ = ["index_hash", "is_index_hash"]
