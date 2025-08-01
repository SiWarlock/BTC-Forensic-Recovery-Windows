#!/bin/bash
# Bitcoin Core Command History - Test File
# Source: Simulated based on real Bitcoin Core RPC usage
# Date: Various dates from 2011-2023

# Import operations from 2011
bitcoin-cli importprivkey "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ" "genesis-key" false

# Wallet backup commands
bitcoin-cli backupwallet "/backup/wallet-2012-01-15.dat"
bitcoin-cli dumpwallet "/export/wallet-dump-2012.txt"

# Key management
bitcoin-cli dumpprivkey "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
bitcoin-cli dumpprivkey "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM"

# Encrypted wallet operations
bitcoin-cli encryptwallet "my secure passphrase 2013"
bitcoin-cli walletpassphrase "my secure passphrase 2013" 600

# Import compressed key
bitcoin-cli importprivkey "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn" "test-key" true

# HD wallet operations (2016+)
bitcoin-cli importprivkey "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"

# Export operations
bitcoin-cli exportwallet "/backup/full-export-2023.txt"

# Address validation
bitcoin-cli validateaddress "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"
bitcoin-cli validateaddress "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"