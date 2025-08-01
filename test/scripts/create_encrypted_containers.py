#!/usr/bin/env python3
"""
Create test files for TrueCrypt/VeraCrypt container headers
Source: Official TrueCrypt/VeraCrypt specifications
Verified: January 2025
"""

import os
import secrets
from pathlib import Path


def create_truecrypt_container():
    """Create a simulated TrueCrypt container header"""
    # TrueCrypt container structure based on official specification
    container = bytearray(65536)  # 64KB minimum size

    # Salt (64 bytes of random data at offset 0)
    container[0:64] = secrets.token_bytes(64)

    # Simulate encrypted header area (offset 64-511)
    # In real TrueCrypt, "TRUE" would be at offset 64 but encrypted
    encrypted_header = bytearray(448)  # 512 - 64 = 448 bytes

    # Fill with high-entropy data to simulate encryption
    for i in range(448):
        encrypted_header[i] = secrets.randbits(8)

    # Place the encrypted header
    container[64:512] = encrypted_header

    # Fill rest with random data to simulate encrypted volume
    for i in range(512, 65536):
        container[i] = secrets.randbits(8)

    return bytes(container)


def create_veracrypt_container():
    """Create a simulated VeraCrypt container header"""
    # VeraCrypt container structure based on official specification
    container = bytearray(65536)  # 64KB minimum size

    # Salt (64 bytes of random data at offset 0)
    container[0:64] = secrets.token_bytes(64)

    # Simulate encrypted header area (offset 64-511)
    # In real VeraCrypt, "VERA" would be at offset 64 but encrypted
    encrypted_header = bytearray(448)  # 512 - 64 = 448 bytes

    # Fill with high-entropy data to simulate encryption
    for i in range(448):
        encrypted_header[i] = secrets.randbits(8)

    # Place the encrypted header
    container[64:512] = encrypted_header

    # Fill rest with random data to simulate encrypted volume
    for i in range(512, 65536):
        container[i] = secrets.randbits(8)

    return bytes(container)


if __name__ == "__main__":
    # Ensure we're in the test_files directory
    test_dir = Path("test/test_files")
    test_dir.mkdir(parents=True, exist_ok=True)

    # Create TrueCrypt container
    truecrypt_data = create_truecrypt_container()
    with open(test_dir / "truecrypt_container.tc", "wb") as f:
        f.write(truecrypt_data)
    print("✅ Created truecrypt_container.tc")

    # Create VeraCrypt container
    veracrypt_data = create_veracrypt_container()
    with open(test_dir / "veracrypt_container.hc", "wb") as f:
        f.write(veracrypt_data)
    print("✅ Created veracrypt_container.hc")

    print("🔒 Encrypted container test files created successfully!")
