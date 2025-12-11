#!/usr/bin/env python3
"""
Derive a Zigbee hashed link key from a 16-byte link key.

This implements the Zigbee-specific hash construction used to
transform the link key into a hashed version suitable for AES usage.
"""

from __future__ import annotations
import argparse
from Crypto.Cipher import AES  # pip install pycryptodome

BLOCK_SIZE = 16  # AES block size
KEY_SIZE = 16    # Zigbee link key size


def zigbee_hash(message: bytes) -> bytes:
    """
    Zigbee-specific hash function used in the link key hashing process.
    """
    hash_state = bytearray(BLOCK_SIZE)
    buffer_block = bytearray(BLOCK_SIZE)

    msg_len = len(message)
    i = 0
    j = 0

    # Process all full blocks
    while i < msg_len:
        buffer_block[j] = message[i]
        i += 1
        j += 1

        if j == BLOCK_SIZE:
            cipher = AES.new(bytes(hash_state), AES.MODE_ECB)
            encrypted = cipher.encrypt(bytes(buffer_block))
            for k in range(BLOCK_SIZE):
                hash_state[k] = encrypted[k] ^ buffer_block[k]
            j = 0

    # Pad with 0x80 then zeros until last 2 bytes remain
    buffer_block[j] = 0x80
    j += 1

    while j != BLOCK_SIZE - 2:
        if j == BLOCK_SIZE:
            cipher = AES.new(bytes(hash_state), AES.MODE_ECB)
            encrypted = cipher.encrypt(bytes(buffer_block))
            for k in range(BLOCK_SIZE):
                hash_state[k] = encrypted[k] ^ buffer_block[k]
            j = 0

        buffer_block[j] = 0x00
        j += 1

    # Add message length in bits
    bit_length = msg_len * 8
    buffer_block[14] = (bit_length >> 8) & 0xFF
    buffer_block[15] = bit_length & 0xFF

    # Final block
    cipher = AES.new(bytes(hash_state), AES.MODE_ECB)
    encrypted = cipher.encrypt(bytes(buffer_block))
    for k in range(BLOCK_SIZE):
        hash_state[k] = encrypted[k] ^ buffer_block[k]

    return bytes(hash_state)


def zigbee_key_hash(key: bytes, data_byte: int) -> bytes:
    """
    HMAC-like Zigbee key hashing construction.
    """
    if len(key) != KEY_SIZE:
        raise ValueError(f"Link key must be {KEY_SIZE} bytes.")

    ipad = 0x36
    opad = 0x5C

    inner_key = bytes(b ^ ipad for b in key)
    inner_hash = zigbee_hash(inner_key + bytes([data_byte]))

    outer_key = bytes(b ^ opad for b in key)
    return zigbee_hash(outer_key + inner_hash)


def hash_link_key(link_key: bytes) -> bytes:
    """
    Produce the Zigbee hashed link key (used in APS encryption).
    """
    return zigbee_key_hash(link_key, 0x00)


# ----------------------------------------------------------------------
# CLI SUPPORT
# ----------------------------------------------------------------------

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Hash a Zigbee 16-byte link key into a Zigbee hashed link key."
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--key",
        help="Link key as a 16-character string (encoded as UTF-8)."
    )
    group.add_argument(
        "--key-hex",
        help="Link key as 32 hex characters (16 bytes). Example: 00112233445566778899AABBCCDDEEFF"
    )

    parser.add_argument(
        "--encoding",
        default="utf-8",
        help="Encoding used for --key (default UTF-8)"
    )

    return parser.parse_args()


def parse_key_bytes(args: argparse.Namespace) -> bytes:
    # String input
    if args.key is not None:
        key_bytes = args.key.encode(args.encoding)
        if len(key_bytes) != KEY_SIZE:
            raise ValueError(
                f"--key value must encode to exactly {KEY_SIZE} bytes, got {len(key_bytes)}."
            )
        return key_bytes

    # Hex input
    try:
        key_bytes = bytes.fromhex(args.key_hex)
    except ValueError as e:
        raise ValueError(f"Invalid hex for --key-hex: {e}")

    if len(key_bytes) != KEY_SIZE:
        raise ValueError(
            f"--key-hex must be exactly 32 hex chars (16 bytes). Got {len(key_bytes)} bytes."
        )

    return key_bytes


def main():
    args = parse_args()
    link_key = parse_key_bytes(args)
    hashed = hash_link_key(link_key)
    print(hashed.hex())


if __name__ == "__main__":
    main()

