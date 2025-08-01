# 🔍 Ultimate Bitcoin Forensic Scanner v6p

## **Professional Bitcoin Wallet Detection & Analysis Tool**

A comprehensive forensic scanner designed to detect, validate, and analyze Bitcoin wallet artifacts across multiple file systems, memory dumps, and storage devices. Built for digital forensics professionals, security researchers, and Bitcoin recovery specialists.

---

## 📋 **Table of Contents**

1. [Overview](#overview)
2. [Key Features](#key-features)
3. [What It Detects](#what-it-detects)
4. [Installation](#installation)
5. [Quick Start](#quick-start)
6. [Detailed Usage](#detailed-usage)
7. [Output & Reports](#output--reports)
8. [Technical Architecture](#technical-architecture)
9. [Validation Systems](#validation-systems)
10. [Performance Optimization](#performance-optimization)
11. [Configuration](#configuration)
12. [Troubleshooting](#troubleshooting)
13. [Examples](#examples)
14. [Contributing](#contributing)

---

## 🎯 **Overview**

The Ultimate Bitcoin Forensic Scanner is a specialized tool that performs deep analysis of digital storage to identify Bitcoin wallet artifacts. It combines advanced regex pattern matching with cryptographic validation to ensure accurate detection while minimizing false positives.

### **Primary Use Cases**

- **Digital Forensics**: Investigate systems for Bitcoin-related evidence
- **Asset Recovery**: Locate lost or forgotten Bitcoin wallets
- **Security Auditing**: Scan systems for cryptocurrency exposure
- **Academic Research**: Study Bitcoin wallet distribution and usage patterns
- **Compliance**: Verify cryptocurrency policy adherence

### **Key Differentiators**

- **28 Advanced Regex Patterns** with cryptographic validation
- **Hybrid Detection** combining regex and keyword matching for optimal performance
- **Professional Validation** using proper Bitcoin cryptographic standards
- **Comprehensive Coverage** supporting all major wallet formats
- **Forensic-Grade Output** with detailed confidence scoring and context

---

## ⭐ **Key Features**

### **🔬 Advanced Pattern Detection**

- **28 Sophisticated Regex Patterns** covering all major Bitcoin wallet types
- **Cryptographic Validation** using Base58Check, SHA256, BIP39 checksums
- **Context-Aware Scanning** with configurable snippet extraction
- **Confidence Scoring** from 0.0 to 1.0 based on validation strength

### **⚡ Performance Optimized**

- **Hybrid Approach**: 28 regex patterns + 170+ keywords for balanced speed/accuracy
- **Multi-threaded Processing** with configurable thread counts
- **Memory Efficient** streaming file processing
- **Configurable Limits** for file size and pattern timeouts

### **📊 Professional Reporting**

- **JSON Output** for programmatic analysis
- **Context Snippets** showing surrounding data
- **Timeline Generation** with file modification dates
- **Confidence Metrics** for result prioritization
- **Detailed Error Logging** with debug capabilities

### **🛠 Forensic Features**

- **Raw Disk Scanning** with mount point support
- **Memory Dump Analysis** with volatility integration
- **Unallocated Space** scanning with bulk_extractor
- **Archive Support** for ZIP, 7Z, RAR formats
- **Registry Analysis** for Windows Bitcoin installations

---

## 🎯 **What It Detects**

### **🔑 Private Key Formats (5 Patterns)**

#### **1. WIF (Wallet Import Format) Keys**

- **Uncompressed WIF**: 51-character Base58 keys starting with `5`
  - Example: `5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf`
  - Validation: Base58Check with proper private key range
- **Compressed WIF**: 52-character Base58 keys starting with `K` or `L`
  - Example: `KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617`
  - Validation: Base58Check + compression flag verification

#### **2. Mini Private Keys**

- **Casascius Format**: 22-30 character keys starting with `S`
  - Example: `S6c56bnXQiBjk9mqSYE7ykVq7tB7XmE`
  - Validation: SHA256 doubling test + key range verification

#### **3. Raw Hex Private Keys**

- **32-byte Hex**: 64 hexadecimal characters (with optional 0x prefix)
  - Example: `1e99423a4ed27608a15a2616a2b0e9e52ced330ac530edcc32c8ffc6a526aedd`
  - Validation: Hex format + secp256k1 curve range (1 to n-1)

#### **4. BIP38 Encrypted Keys**

- **Password-Protected**: 58-character Base58 keys starting with `6P`
  - Example: `6PfQu77ygVyJLZjfvMLyhLMQbYnu5uguoJJ4kMCLqWwPEdfpwANVS13gs7`
  - Validation: Base58Check + BIP38 structure verification

### **🏠 Address Formats (3 Patterns)**

#### **5-6. Legacy Bitcoin Addresses**

- **P2PKH Addresses**: Starting with `1` (Pay-to-Public-Key-Hash)
  - Example: `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`
- **P2SH Addresses**: Starting with `3` (Pay-to-Script-Hash)
  - Example: `3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy`
- **Testnet Support**: Addresses starting with `m`, `n`, or `2`
- **Validation**: Base58Check + RIPEMD160 hash verification

#### **7. Bech32 SegWit Addresses**

- **Native SegWit**: Starting with `bc1` (mainnet) or `tb1` (testnet)
  - Example: `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`
- **Taproot Support**: Longer format P2TR addresses
- **Validation**: Bech32 polymod checksum + witness program verification

### **🔗 Extended Keys (2 Patterns)**

#### **8. BIP32 Extended Keys (Strict)**

- **Private Keys**: `xprv`, `yprv`, `zprv`, `tprv` prefixes
- **Public Keys**: `xpub`, `ypub`, `zpub`, `tpub` prefixes
- **Length**: Exactly 111 characters
- **Validation**: Base58Check + BIP32 structure + depth/fingerprint verification

#### **9. Extended Keys (Loose)**

- **Truncated Keys**: 100-110 character extended keys (for partial recovery)
- **Confidence**: Lower confidence (0.6) requiring manual review
- **Use Case**: Damaged or partially recovered wallet files

### **🌱 Seed Phrases (1 Pattern)**

#### **10. BIP39 Mnemonic Seeds**

- **Word Counts**: 12, 15, 18, 21, or 24 words
- **Languages**: English wordlist (2048 words)
- **Formats**: Space, newline, or tab separated
- **Validation**: BIP39 wordlist + entropy checksum verification
- **Example**: `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`

### **💾 Wallet File Patterns (8 Patterns)**

#### **11. Berkeley DB Wallet Files**

- **Bitcoin Core**: `wallet.dat` files with BDB BTREE headers
- **Magic Bytes**: `0x62 0x31 0x05 0x00` + "BTREE" signature
- **Validation**: Header structure + page size verification

#### **12-13. Electrum Wallet Formats**

- **Binary Seeds**: Version 1 format with `0x01000000` header
- **JSON Seeds**: Version 2+ with hex seed fields
- **Master Keys**: Extended private keys in JSON structure

#### **14. Electrum Master Private Keys**

- **JSON Format**: `"master_private_key"` field extraction
- **Key Types**: xprv, zprv extended keys within wallet files
- **Validation**: Full BIP32 extended key validation

#### **15. Armory Wallet XML**

- **XML Structure**: `<wallet>` root elements
- **Formats**: ASCII-armored wallet exports
- **Validation**: XML structure + Armory-specific elements

#### **16-17. MultiBit Wallet Formats**

- **Classic Format**: `org.bitcoin.production` headers
- **Protobuf Format**: `org.multibit` markers
- **File Types**: `.wallet`, `.key`, `.info` extensions

#### **18. Paper Wallet ASCII Armor**

- **Format**: `-----BEGIN BTC PRIVATE KEY-----` blocks
- **Sources**: Bitaddress.org, other paper wallet generators
- **Content**: WIF or hex private keys in ASCII armor

### **🏢 Exchange & Service Patterns (3 Patterns)**

#### **19. Blockchain.com Wallet GUIDs**

- **Format**: Standard UUID format (8-4-4-4-12 hex digits)
- **Example**: `12345678-abcd-1234-5678-1234567890ab`
- **Context**: Blockchain.com wallet identification

#### **20. Mt.Gox Redeem Coupons**

- **Format**: `MG-` prefix + 10-16 alphanumeric characters
- **Example**: `MG-ABCD123456789`
- **Historical**: Legacy Mt.Gox exchange redemption codes

#### **21. Bitcoin Core RPC Commands**

- **Commands**: `dumpprivkey`, `importprivkey`, `backupwallet`, `dumpwallet`, `exportwallet`, `walletpassphrase`
- **Format**: Command + quoted or unquoted arguments
- **Context**: Bitcoin Core console commands and scripts

### **🧠 Special Patterns (5 Patterns)**

#### **22. Brainwallet Phrases**

- **Definition**: High-entropy passphrases used as private key seeds
- **Length**: 30+ characters with 5+ words
- **Entropy**: Minimum 4.0 bits (configurable)
- **Risk**: Vulnerable to dictionary attacks

#### **23. OpenSSL Encrypted Private Keys**

- **Format**: `-----BEGIN ENCRYPTED PRIVATE KEY-----` PEM blocks
- **Standard**: PKCS#8 encrypted format
- **Usage**: SSL certificates with Bitcoin private keys

#### **24. Dark Wallet Stealth Addresses**

- **Format**: 96-character Base58 strings starting with `6`
- **Purpose**: Privacy-enhanced Bitcoin addresses
- **Structure**: Payment code format

#### **25. Trezor Watch-Only Flags**

- **Format**: JSON `"wallet_type": "trezor"` fields
- **Context**: Hardware wallet integration files
- **Purpose**: Identifies Trezor-connected wallets

#### **26-27. Encrypted Container Headers**

- **TrueCrypt**: `TRUE` signature detection with entropy analysis
- **VeraCrypt**: `VERA` signature detection with entropy analysis
- **Validation**: High entropy thresholds (encrypted data detection)

### **📁 Keyword Detection (170+ Terms)**

The scanner also performs high-speed keyword detection for:

#### **File Extensions & Names**

- `wallet.dat`, `electrum.wallet`, `multibit.key`, `blockchain.aes.json`
- `wallet.aes`, `wallet.enc`, `backup.dat`, `seed.txt`

#### **Software Identifiers**

- `bitcoin-qt`, `electrum`, `armory`, `multibit`, `trezor`, `ledger`
- `mycelium`, `breadwallet`, `coinbase`, `blockchain.info`

#### **Technical Terms**

- `private key`, `mnemonic`, `seed phrase`, `xprv`, `xpub`
- `base58`, `bip32`, `bip39`, `brain wallet`, `paper wallet`

#### **Command & Configuration**

- `dumpprivkey`, `importprivkey`, `bitcoin.conf`, `walletnotify`
- `rpcuser`, `rpcpassword`, `testnet`, `regtest`

---

## 🚀 **Installation**

### **System Requirements**

- **Operating System**: Linux, macOS, Windows
- **Python**: 3.8+ (recommended 3.10+)
- **Memory**: 4GB+ RAM (8GB+ for large scans)
- **Storage**: Varies by scan target size
- **Permissions**: Administrative access for raw disk scanning

### **Required Dependencies**

```bash
# Core dependencies
pip install tqdm ecdsa base58 py7zr rarfile regipy

# Optional dependencies (recommended)
pip install python-magic volatility3 btcrecover

# System tools (Linux/macOS)
apt-get install bulk-extractor  # or brew install bulk-extractor
```

### **Installation Steps**

1. **Clone Repository**

   ```bash
   git clone <repository-url>
   cd brodybtc2
   ```

2. **Set Up Virtual Environment** (Recommended)

   ```bash
   python3 -m venv btc_scanner_env
   source btc_scanner_env/bin/activate  # Linux/macOS
   # or
   btc_scanner_env\Scripts\activate  # Windows
   ```

3. **Install Dependencies**

   ```bash
   pip install -r requirements.txt
   ```

4. **Prepare Required Files**

   ```bash
   # Download BIP39 wordlist
   curl -s https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt > bip39_wordlist.txt

   # Create password list (optional)
   echo "password" > password_list.txt
   echo "123456" >> password_list.txt
   ```

5. **Verify Installation**
   ```bash
   python3 scripts/Ultimate_scanner_v6p_implemented.py --help
   ```

---

## ⚡ **Quick Start**

### **Basic File Scan**

```bash
python3 scripts/Ultimate_scanner_v6p_implemented.py \
    --input /path/to/scan \
    --output-mount ./output \
    --keyword-list keyword_list.txt \
    --password-list password_list.txt \
    --bip39-wordlist bip39_wordlist.txt
```

### **Scan with Debug Output**

```bash
python3 scripts/Ultimate_scanner_v6p_implemented.py \
    --input /path/to/scan \
    --output-mount ./output \
    --debug \
    --confidence-threshold 0.3
```

### **High-Performance Scan**

```bash
python3 scripts/Ultimate_scanner_v6p_implemented.py \
    --input /path/to/scan \
    --output-mount ./output \
    --threads 8 \
    --max-file-mb 1024
```

---

## 📖 **Detailed Usage**

### **Command Line Options**

```bash
python3 scripts/Ultimate_scanner_v6p_implemented.py [OPTIONS]
```

#### **Required Arguments**

- `--input PATH`: Input path to scan (file, directory, or mount point)

#### **Optional Arguments**

**Output Configuration:**

- `--output-mount PATH`: Output directory (default: `./output`)
- `--snippet-chars INT`: Context characters around matches (default: 80)

**Performance Settings:**

- `--threads INT`: Number of processing threads (default: 1)
- `--max-file-mb INT`: Maximum file size in MB (default: 7168)

**Detection Configuration:**

- `--keyword-list PATH`: Keyword list file (default: `keyword_list.txt`)
- `--password-list PATH`: Password list file (default: `password_list.txt`)
- `--bip39-wordlist PATH`: BIP39 wordlist file (default: `bip39_wordlist.txt`)
- `--confidence-threshold FLOAT`: Minimum confidence score (default: 0.5)
- `--hex-key-mode {strict,relaxed}`: Hex key validation mode (default: relaxed)

**Advanced Options:**

- `--enable-bulk-extractor`: Enable bulk_extractor for unallocated space
- `--source-mount PATH`: Source mount point for forensic imaging
- `--debug`: Enable detailed debug logging

### **Input Types**

#### **File System Scanning**

```bash
# Scan entire directory tree
--input /home/user

# Scan specific file
--input /home/user/wallet.dat

# Scan mounted drive
--input /mnt/evidence_disk
```

#### **Raw Disk Scanning**

```bash
# Scan raw disk image
--input /dev/sdb1

# Scan forensic image
--input /path/to/evidence.dd
```

#### **Memory Dump Analysis**

```bash
# Scan memory dump
--input /path/to/memory.dmp
--enable-bulk-extractor
```

### **Configuration Files**

#### **keyword_list.txt Format**

```text
# High-value keywords (40 points)
wallet.dat
private key
seed phrase

# Medium-value keywords (20 points)
bitcoin
btc
crypto

# Comments start with #
```

#### **password_list.txt Format**

```text
password
123456
admin
bitcoin
wallet
```

---

## 📊 **Output & Reports**

### **Output Directory Structure**

```
output/
├── scan_v6p_20250101_123456/
│   ├── master_findings.json          # Main results file
│   ├── file_analysis_summary.json    # File-level analysis
│   ├── pattern_statistics.json       # Detection statistics
│   ├── timeline_analysis.json        # Temporal analysis
│   ├── confidence_breakdown.json     # Confidence metrics
│   ├── context_snippets/             # Text context files
│   ├── error_log.txt                 # Processing errors
│   └── scan_metadata.json           # Scan configuration
```

### **master_findings.json Structure**

```json
{
  "scan_metadata": {
    "scan_id": "scan_v6p_20250101_123456",
    "timestamp": "2025-01-01T12:34:56Z",
    "scanner_version": "v6p",
    "input_path": "/path/to/scan",
    "total_files_scanned": 1234,
    "total_matches": 56,
    "scan_duration_seconds": 123.45
  },
  "findings": [
    {
      "id": "finding_001",
      "pattern_name": "wif_uncompressed",
      "pattern_description": "WIF uncompressed private key (51 chars)",
      "file_path": "/path/to/wallet.dat",
      "file_offset": 1024,
      "match_value": "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf",
      "confidence": 1.0,
      "validation": {
        "valid": true,
        "details": {
          "type": "WIF_uncompressed",
          "key_hex": "0000000000000000000000000000000000000000000000000000000000000001"
        },
        "error": null
      },
      "context": {
        "before": "...wallet data before...",
        "match": "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf",
        "after": "...wallet data after..."
      },
      "file_metadata": {
        "size_bytes": 65536,
        "modified_time": "2025-01-01T10:30:00Z",
        "file_type": "Berkeley DB"
      }
    }
  ],
  "statistics": {
    "patterns_detected": {
      "wif_uncompressed": 3,
      "legacy_addr_strict": 12,
      "bip39_mnemonic": 1
    },
    "confidence_distribution": {
      "1.0": 8,
      "0.9": 4,
      "0.8": 3,
      "0.7": 2
    },
    "file_types": {
      "wallet.dat": 5,
      "text_file": 8,
      "json_file": 3
    }
  }
}
```

### **Report Analysis**

#### **Confidence Scoring**

- **1.0**: Cryptographically validated (Base58Check, BIP39 checksum passed)
- **0.9**: High confidence with strong structural validation
- **0.8**: Good confidence with format validation
- **0.7**: Moderate confidence (relaxed validation)
- **0.6**: Low confidence requiring manual review
- **0.5**: Minimum threshold for reporting
- **< 0.5**: Filtered out unless debug mode enabled

#### **Priority Ranking**

1. **Critical (1.0)**: Valid private keys, seed phrases, wallet files
2. **High (0.8-0.9)**: Service accounts, encrypted keys, commands
3. **Medium (0.6-0.7)**: Addresses, partial keys, configuration
4. **Low (0.5)**: Keywords, potential matches, high entropy text

### **Context Analysis**

Each finding includes surrounding context to help with analysis:

```json
"context": {
  "before": "Previous 40 characters of surrounding data",
  "match": "The exact matched pattern",
  "after": "Following 40 characters of surrounding data"
}
```

This context is crucial for:

- **False Positive Detection**: Identifying non-Bitcoin data
- **Data Correlation**: Linking related wallet components
- **Forensic Analysis**: Understanding file structure and purpose

---

## 🏗 **Technical Architecture**

### **Core Components**

#### **1. Pattern Engine**

```python
# Regex pattern with validator
"wif_uncompressed": {
    "regex": re.compile(rb"(?<!\w)5[HJK][1-9A-HJ-NP-Za-km-z]{49}(?!\w)"),
    "validator": lambda m, content=None, offset=None: validate_wif_uncompressed(m, content, offset),
    "description": "WIF uncompressed private key (51 chars)",
    "source": "Bitcoin Core specification",
}
```

#### **2. Validation Framework**

```python
def validate_wif_uncompressed(match, content=None, offset=None):
    """
    Validates WIF uncompressed private key using Base58Check
    Returns: {valid: bool, confidence: float, details: dict, error: str}
    """
    try:
        key_data = base58.b58decode_check(match)
        private_key = key_data[1:]  # Remove version byte

        if len(private_key) != 32:
            return {"valid": False, "confidence": 0.0,
                   "details": {"reason": "Invalid key length"}, "error": None}

        # Verify key is in valid range (1 to n-1)
        key_int = int.from_bytes(private_key, 'big')
        if not (1 <= key_int < SECP256K1_ORDER):
            return {"valid": False, "confidence": 0.0,
                   "details": {"reason": "Key out of valid range"}, "error": None}

        return {"valid": True, "confidence": 1.0,
               "details": {"type": "WIF_uncompressed", "key_hex": private_key.hex()},
               "error": None}
    except Exception as e:
        return {"valid": False, "confidence": 0.0,
               "details": {"reason": "Validation error"}, "error": str(e)}
```

#### **3. File Processing Pipeline**

1. **Discovery Phase**: Enumerate files with size/type filtering
2. **Content Analysis**: Stream file content through pattern matchers
3. **Validation Phase**: Apply cryptographic validation to matches
4. **Context Extraction**: Capture surrounding data for analysis
5. **Result Aggregation**: Compile findings with confidence scoring

#### **4. Output Generation**

- **JSON Serialization**: Structured data for programmatic analysis
- **Context Preservation**: Original binary data with safe encoding
- **Metadata Enrichment**: File timestamps, sizes, types
- **Statistical Analysis**: Pattern distribution and confidence metrics

### **Performance Optimizations**

#### **Hybrid Detection Strategy**

- **Regex Patterns (28)**: High-accuracy, computationally expensive
- **Keyword Matching (170+)**: High-speed, lower precision
- **Balanced Approach**: Critical patterns as regex, common terms as keywords

#### **Memory Management**

- **Streaming I/O**: Process files without loading entirely into memory
- **Chunked Reading**: Process large files in configurable chunks
- **Garbage Collection**: Explicit cleanup of pattern match objects

#### **Threading Model**

- **File-Level Parallelism**: Multiple files processed simultaneously
- **Pattern Isolation**: Thread-safe regex compilation and matching
- **Result Synchronization**: Lock-free result collection

---

## ✅ **Validation Systems**

### **Cryptographic Validation**

#### **Base58Check Validation**

```python
def validate_base58check(data):
    """
    Validates Base58Check encoding used in Bitcoin addresses and keys
    Steps: Base58 decode → Split payload/checksum → SHA256(SHA256(payload)) → Compare
    """
    decoded = base58.b58decode(data)
    payload, checksum = decoded[:-4], decoded[-4:]
    hash_result = hashlib.sha256(hashlib.sha256(payload).digest()).digest()
    return hash_result[:4] == checksum
```

#### **BIP39 Checksum Validation**

```python
def validate_bip39_checksum(mnemonic_words):
    """
    Validates BIP39 mnemonic checksum
    Steps: Words → Indices → Binary → Entropy + Checksum → SHA256 validation
    """
    indices = [BIP39_WORDLIST.index(word) for word in mnemonic_words]
    binary = ''.join(format(i, '011b') for i in indices)
    entropy_bits = len(binary) * 32 // 33
    entropy, checksum = binary[:entropy_bits], binary[entropy_bits:]
    expected_checksum = hashlib.sha256(bytes.fromhex(hex(int(entropy, 2))[2:])).digest()
    return bin(expected_checksum[0])[2:].zfill(8)[:len(checksum)] == checksum
```

#### **Bech32 Polymod Validation**

```python
def bech32_polymod(values):
    """
    Validates Bech32 addresses using polynomial modular arithmetic
    Implements BIP173/BIP350 checksum algorithm
    """
    GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for value in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ value
        for i in range(5):
            chk ^= GENERATOR[i] if ((top >> i) & 1) else 0
    return chk
```

### **Range Validation**

#### **Private Key Range Check**

```python
SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

def validate_private_key_range(key_bytes):
    """
    Ensures private key is within valid secp256k1 range [1, n-1]
    """
    key_int = int.from_bytes(key_bytes, 'big')
    return 1 <= key_int < SECP256K1_ORDER
```

#### **Address Format Validation**

```python
def validate_address_format(address):
    """
    Validates Bitcoin address format and network consistency
    """
    if address.startswith(('1', '3')):  # Legacy
        return validate_base58check(address)
    elif address.startswith(('bc1', 'tb1')):  # Bech32
        return validate_bech32(address)
    else:
        return False
```

### **Entropy Analysis**

#### **High-Entropy Detection**

```python
def compute_entropy(data):
    """
    Calculates Shannon entropy for randomness detection
    Used for: Brainwallets, encrypted containers, random keys
    """
    if len(data) == 0:
        return 0
    entropy = 0
    for x in range(256):
        p_x = data.count(x) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log2(p_x)
    return entropy
```

---

## 🚀 **Performance Optimization**

### **Optimization Strategy**

The scanner uses a **hybrid approach** balancing accuracy and performance:

#### **Performance Metrics**

- **Scanning Speed**: 67+ files/second on modern hardware
- **Memory Usage**: < 1GB for typical scans
- **CPU Efficiency**: Multi-threaded with configurable limits
- **I/O Optimization**: Streaming reads with minimal seeking

#### **Pattern Distribution**

- **28 Regex Patterns**: High-accuracy detection for critical wallet data
- **170+ Keywords**: High-speed detection for common terms
- **Smart Filtering**: Confidence thresholds eliminate noise

#### **Threading Model**

```python
# Optimal thread configuration
--threads $(nproc)  # Linux: Use all CPU cores
--threads 8         # Manual: 8 threads for balanced performance
--threads 1         # Safe: Single-threaded for forensic integrity
```

### **Resource Management**

#### **Memory Limits**

```bash
# Configure maximum file size processing
--max-file-mb 1024    # Process files up to 1GB
--max-file-mb 7168    # Default: 7GB maximum
--max-file-mb 100     # Conservative: 100MB limit
```

#### **Timeout Controls**

```python
# Pattern-specific timeouts prevent hanging
PATTERN_TIMEOUT = 10  # seconds per pattern per file
```

#### **Chunk Processing**

```python
# Stream large files in chunks
CHUNK_SIZE = 8192 * 1024  # 8MB chunks for optimal I/O
```

---

## ⚙️ **Configuration**

### **Configuration Files**

#### **keyword_list.txt Structure**

```text
# === KEYWORDS_HIGH (40 points) ===
wallet.dat
private key
seed phrase
xprv
bitcoin.conf

# === KEYWORDS_LOW (20 points) ===
bitcoin
btc
crypto
blockchain

# Comments and empty lines ignored
```

#### **Advanced Configuration**

```python
# In Ultimate_scanner_v6p_implemented.py

# Confidence thresholds
CONFIDENCE_THRESHOLDS = {
    'MINIMUM_REPORT': 0.5,    # Only report findings above this
    'HIGH_CONFIDENCE': 0.8,   # Flag as high-priority
    'CRYPTOGRAPHIC': 1.0      # Cryptographically validated
}

# Validation parameters
VALIDATION_CONFIG = {
    'BIP39_MIN_ENTROPY': 128,     # Minimum entropy bits for seeds
    'BRAINWALLET_MIN_ENTROPY': 4.0,  # Shannon entropy threshold
    'HEX_KEY_MIN_ENTROPY': 3.0,   # Hex key randomness check
}

# Performance limits
PERFORMANCE_LIMITS = {
    'MAX_FILE_SIZE_MB': 7168,     # 7GB default limit
    'PATTERN_TIMEOUT_SEC': 10,    # Per-pattern timeout
    'MAX_CONTEXT_CHARS': 200,     # Context snippet size
}
```

### **Environment Variables**

```bash
# Optional environment configuration
export BTC_SCANNER_THREADS=8
export BTC_SCANNER_TIMEOUT=30
export BTC_SCANNER_DEBUG=1
export BTC_SCANNER_OUTPUT_DIR=/tmp/btc_scans
```

### **Custom Pattern Addition**

To add custom patterns, modify `REGEX_PATTERNS` dictionary:

```python
"custom_pattern": {
    "regex": re.compile(rb"your_pattern_here"),
    "validator": lambda m, content=None, offset=None: your_validator_function(m),
    "description": "Description of what this pattern detects",
    "source": "Reference documentation or specification",
}
```

---

## 🔧 **Troubleshooting**

### **Common Issues & Solutions**

#### **Installation Problems**

**Issue**: Missing dependencies

```bash
ModuleNotFoundError: No module named 'tqdm'
```

**Solution**:

```bash
pip install tqdm ecdsa base58 py7zr rarfile regipy
# Or install with --break-system-packages if needed
pip install --break-system-packages tqdm ecdsa base58
```

**Issue**: Permission denied

```bash
PermissionError: [Errno 13] Permission denied: '/dev/sdb1'
```

**Solution**:

```bash
sudo python3 scripts/Ultimate_scanner_v6p_implemented.py --input /dev/sdb1
# Or add user to disk group
sudo usermod -a -G disk $USER  # Logout/login required
```

#### **Runtime Problems**

**Issue**: File not found errors

```bash
FileNotFoundError: bip39_wordlist.txt not found
```

**Solution**:

```bash
curl -s https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt > bip39_wordlist.txt
```

**Issue**: Out of memory errors

```bash
MemoryError: Unable to allocate array
```

**Solution**:

```bash
# Reduce file size limit and thread count
--max-file-mb 1024 --threads 2
```

**Issue**: Slow performance

```bash
# Scanner appears to hang on large files
```

**Solution**:

```bash
# Add timeouts and limits
--max-file-mb 512 --threads 4 --debug
```

#### **Output Problems**

**Issue**: No results in output

```bash
# Scan completes but no findings
```

**Solution**:

```bash
# Lower confidence threshold and enable debug
--confidence-threshold 0.1 --debug
```

**Issue**: JSON parsing errors

```bash
JSONDecodeError: Expecting value
```

**Solution**:

```bash
# Check output directory permissions and disk space
ls -la output/
df -h
```

### **Debug Mode**

Enable comprehensive debugging:

```bash
python3 scripts/Ultimate_scanner_v6p_implemented.py \
    --input /path/to/scan \
    --debug \
    --confidence-threshold 0.1 \
    --max-file-mb 100
```

Debug output includes:

- File processing status
- Pattern matching details
- Validation step-by-step results
- Performance timing information
- Error stack traces

### **Performance Tuning**

#### **For Speed**

```bash
# Maximum performance configuration
--threads $(nproc) \
--max-file-mb 2048 \
--confidence-threshold 0.7
```

#### **For Thoroughness**

```bash
# Maximum detection configuration
--threads 1 \
--confidence-threshold 0.1 \
--max-file-mb 10240 \
--debug
```

#### **For Forensic Integrity**

```bash
# Forensic-safe configuration
--threads 1 \
--confidence-threshold 0.5 \
--source-mount /media/evidence \
--output-mount /media/analysis
```

---

## 💡 **Examples**

### **Real-World Scenarios**

#### **1. Lost Wallet Recovery**

```bash
# Scan user home directory for wallet files
python3 scripts/Ultimate_scanner_v6p_implemented.py \
    --input /home/user \
    --output-mount ./recovery_scan \
    --confidence-threshold 0.3 \
    --debug

# Results: Found wallet.dat with 3 private keys, 1 seed phrase
```

#### **2. Forensic Investigation**

```bash
# Scan seized computer hard drive
sudo python3 scripts/Ultimate_scanner_v6p_implemented.py \
    --input /dev/sdb \
    --output-mount /media/analysis/case_2025_001 \
    --source-mount /media/evidence \
    --enable-bulk-extractor \
    --threads 1

# Results: 15 Bitcoin addresses, 2 exchange accounts, RPC commands
```

#### **3. Corporate Security Audit**

```bash
# Scan network shares for unauthorized crypto activity
python3 scripts/Ultimate_scanner_v6p_implemented.py \
    --input /mnt/corporate_shares \
    --output-mount ./security_audit \
    --confidence-threshold 0.6 \
    --threads 8

# Results: Policy violations in 3 user directories
```

#### **4. Memory Analysis**

```bash
# Analyze memory dump for in-memory keys
python3 scripts/Ultimate_scanner_v6p_implemented.py \
    --input /path/to/memory.dmp \
    --output-mount ./memory_analysis \
    --enable-bulk-extractor \
    --max-file-mb 16384

# Results: 2 unencrypted private keys in browser memory
```

### **Sample Findings Analysis**

#### **High-Confidence Finding**

```json
{
  "pattern_name": "bip39_mnemonic",
  "confidence": 1.0,
  "match_value": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "validation": {
    "valid": true,
    "details": {
      "type": "BIP39_mnemonic",
      "word_count": 12,
      "entropy_bits": 128
    }
  },
  "analysis": "CRITICAL: Valid 12-word BIP39 seed phrase with proper checksum. Can generate Bitcoin private keys."
}
```

#### **Medium-Confidence Finding**

```json
{
  "pattern_name": "legacy_addr_relaxed",
  "confidence": 0.7,
  "match_value": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
  "validation": {
    "valid": true,
    "details": {
      "type": "P2PKH",
      "hash160": "62e907b15cbf27d5425399ebf6f0fb50ebb88f18",
      "relaxed": true
    }
  },
  "analysis": "MODERATE: Valid Bitcoin address (Genesis block). Historical significance."
}
```

#### **Low-Confidence Finding**

```json
{
  "pattern_name": "brainwallet_phrase",
  "confidence": 0.5,
  "match_value": "The quick brown fox jumps over the lazy dog with great enthusiasm",
  "validation": {
    "valid": true,
    "details": {
      "type": "potential_brainwallet",
      "entropy": 5.2
    }
  },
  "analysis": "LOW: High-entropy phrase potentially used as brainwallet. Requires context analysis."
}
```

---

## 🤝 **Contributing**

### **Development Setup**

```bash
git clone <repository-url>
cd brodybtc2
python3 -m venv dev_env
source dev_env/bin/activate
pip install -e .
pip install pytest black flake8
```

### **Testing**

```bash
# Run comprehensive tests
python3 -m pytest test/

# Run specific pattern tests
python3 test/test_bitcoin_patterns_comprehensive.py

# Performance benchmarks
python3 test/benchmark_scanner.py
```

### **Code Style**

```bash
# Format code
black scripts/Ultimate_scanner_v6p_implemented.py

# Lint code
flake8 scripts/Ultimate_scanner_v6p_implemented.py --max-line-length=100
```

### **Adding New Patterns**

1. **Research**: Document the pattern specification and validation requirements
2. **Implement**: Add regex pattern and validation function
3. **Test**: Create test cases with real-world examples
4. **Document**: Update README and inline documentation
5. **Submit**: Create pull request with comprehensive testing

### **Reporting Issues**

Please include:

- Operating system and Python version
- Command line used
- Input file types and sizes
- Expected vs actual behavior
- Debug output (with `--debug` flag)

---

## 📄 **License**

This project is licensed under the MIT License - see the LICENSE file for details.

## ⚖️ **Legal Notice**

**Important**: This tool is designed for legitimate purposes including:

- Digital forensics investigations
- Personal wallet recovery
- Security auditing with proper authorization
- Academic research

**Users are responsible for**:

- Obtaining proper authorization before scanning systems
- Complying with local laws and regulations
- Respecting privacy and confidentiality
- Using findings appropriately and lawfully

**The developers assume no liability** for misuse of this tool or any consequences resulting from its use.

---

## 📞 **Support**

For technical support, bug reports, or feature requests:

- **Issues**: Create GitHub issues with detailed information
- **Documentation**: Check this README and inline code comments
- **Community**: Join discussions in the GitHub repository

---

_Generated: January 1, 2025_  
_Version: Ultimate Bitcoin Forensic Scanner v6p_  
_Maintained by: Digital Forensics Team_
