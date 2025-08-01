#!/usr/bin/env python3
"""Create binary test files for wallet formats"""

import os

# Berkeley DB wallet.dat header
# Source: Bitcoin Core Berkeley DB implementation
wallet_dat_header = (
    b"\x62\x31\x05\x00" + b"\x00" * 8 + b"\x10\x00\x00\x00" + b"BTREE\x00"
)
with open("wallet_header.dat", "wb") as f:
    f.write(wallet_dat_header)
    # Add some padding and fake data
    f.write(b"\x00" * 100)
    f.write(b"key\x00")
    f.write(b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa\x00")
    f.write(b"5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ\x00")

# Electrum v1 binary seed header
electrum_v1_header = b"\x01\x00\x00\x00seed"
with open("electrum_v1_seed.dat", "wb") as f:
    f.write(electrum_v1_header)
    f.write(b"4c7a9640c72dc2099f23715d0c8a0d8a35f8906e3cab61dd3f78b67bf887c9ab")

# MultiBit wallet header
multibit_header = b"org.bitcoin.production"
with open("multibit_wallet.wallet", "wb") as f:
    f.write(multibit_header)
    f.write(b"\x00" * 50)
    f.write(b"org.multibit.walletProtect")

# Mixed binary file with patterns
with open("memory_dump.bin", "wb") as f:
    # Add some random data
    f.write(b"\x00\x01\x02\x03" * 100)
    # Embedded WIF key
    f.write(b"garbage_data_before")
    f.write(b"5KN7MzqK5wt2TP1fQCYyHBtDrXdJuXbUzm4A9rKAteGu3Qi5CVR")
    f.write(b"garbage_data_after")
    # Embedded hex key
    f.write(b"\xff" * 50)
    f.write(b"e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
    f.write(b"\x00" * 50)
    # Embedded BIP39 seed
    f.write(b"Memory fragment: ")
    f.write(
        b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    )
    f.write(b"\x00" * 100)

print("Binary test files created successfully")
