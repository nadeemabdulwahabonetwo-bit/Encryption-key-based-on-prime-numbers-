# Post-Quantum Dynamic Key Encryption Engine (`TamperProofQuantumCipher`)

A hybrid post-quantum cryptographic engine written in Java that pairs a custom recursive sequence-to-binary scaling ladder with **NIST ML-KEM-1024 (Kyber)** key encapsulation, **SHA-512** key derivation, and **AES-256-GCM + HMAC-SHA512** authenticated encryption.

---

## Key Features

* **Post-Quantum Root Handshake (`ML-KEM-1024`):** Replaces quantum-vulnerable Elliptic Curve (`secp256k1`) key exchanges with NIST Level 5 module-lattice cryptography.
* **Custom Recursive Sequence Mapping:** Maps a custom integer sequence (`1, 2, 3, 5, 7, 11, 14, 22, 38, 70, 134...`) onto binary bit-widths (`1-bit` through `1024-bit`, scaling linearly to `1K`, `1M`, `1Gb`, and `1Tb`).
* **Deterministic Blockchain Sync:** Anchors key derivation to a public synchronization state (such as Bitcoin block height) to guarantee zero key reuse (Forward Secrecy).
* **Tamper-Proof AEAD + Encrypt-then-MAC:** Combines `AES/GCM/NoPadding` (128-bit tag + Additional Authenticated Data) with a constant-time `HmacSHA512` outer signature so any bit-level tampering or metadata spoofing is blocked immediately.

---

## Sequence-to-Binary Progression Ladder

| Step | Sequence Value ($S_n$) | Mapped Key Width | Scaling Rule |
| :--- | :--- | :--- | :--- |
| **1** | `1` | `1-bit` ($2^0$) | Base seed |
| **2** | `2` | `2-bit` ($2^1$) | Base seed |
| **3** | `3` | `4-bit` ($2^2$) | Base seed |
| **4** | `5` | `8-bit` ($2^3$) | Base seed |
| **5** | `7` | `16-bit` ($2^4$) | Base seed |
| **6** | `11` | `32-bit` ($2^5$) | Base seed |
| **7** | `14` | `64-bit` ($2^6$) | Base seed |
| **8** | `22` | `128-bit` ($2^7$) | Base seed |
| **9** | `38` | `256-bit` ($2^8$) | Base seed |
| **10** | `70` | `512-bit` ($2^9$) | Recursive: $38 + 32 = 70$ |
| **11** | `134` | `1024-bit` ($2^{10}$) | Recursive: $70 + 64 = 134$ |
| **12+** | $S_{n-1} + 2^{n-3}$ | `1K, 2K ... 1M ... 1Gb ... 1Tb` | Linear tier increments |

---

## Cryptographic Architecture

1. **Key Encapsulation (`ML-KEM-1024`):** Sender encapsulates a fresh 256-bit shared root secret against the receiver's ML-KEM public key.
2. **Split Key Derivation (`SHA-512`):** Combines the ML-KEM root secret, sequence value ($S_n$), bit-width, and synchronization block height into a 512-bit digest:
   * **First 256 bits:** `AES-256-GCM` encryption key.
   * **Last 256 bits:** `HmacSHA512` authentication key.
3. **Authenticated Encryption (`AES-256-GCM`):** Encrypts the payload using a random 96-bit IV while binding `stepIndex`, `sequenceValue`, `bitWidth`, and `syncBlockHeight` via `updateAAD()`.
4. **Outer Integrity Seal (`HmacSHA512`):** Signs `AAD || IV || Ciphertext` and verifies with `MessageDigest.isEqual()` (constant-time comparison) prior to decryption.

---

## Prerequisites & Dependencies

* **Java Development Kit (JDK):** Java 21 or newer (required for the built-in `javax.crypto.KEM` API).
* **Bouncy Castle Provider (v1.84+):**
  * `bcprov-jdk18on-1.84.jar`
  * `bcpkix-jdk18on-1.84.jar`

### Maven (`pom.xml`)
```xml
<dependencies>
    <dependency>
        <groupId>org.bouncycastle</groupId>
        <artifactId>bcprov-jdk18on</artifactId>
        <version>1.84</version>
    </dependency>
    <dependency>
        <groupId>org.bouncycastle</groupId>
        <artifactId>bcpkix-jdk18on</artifactId>
        <version>1.84</version>
    </dependency>
</dependencies>
```

---

## Quick Start (Command Line)

Place `TamperProofQuantumCipher.java` and the two Bouncy Castle JAR files in your project directory, then compile and run:

### Linux / macOS
```bash
javac -cp ".:bcprov-jdk18on-1.84.jar:bcpkix-jdk18on-1.84.jar" TamperProofQuantumCipher.java
java -cp ".:bcprov-jdk18on-1.84.jar:bcpkix-jdk18on-1.84.jar" TamperProofQuantumCipher
```

### Windows (PowerShell / CMD)
```powershell
javac -cp ".;bcprov-jdk18on-1.84.jar;bcpkix-jdk18on-1.84.jar" TamperProofQuantumCipher.java
java -cp ".;bcprov-jdk18on-1.84.jar;bcpkix-jdk18on-1.84.jar" TamperProofQuantumCipher
```

---

## Security Notes

* **Minimum Operational Step:** Always start encryption at **Step 9 (`Seq: 38` / `256-bit`)** or **Step 10 (`Seq: 70` / `512-bit`)** or higher so derived keys provide full classical and quantum security.
* **Memory Management at High Tiers:** When scaling beyond `1M` into `1Gb` or `1Tb` tiers for One-Time Pad (OTP) streaming, stream hash chunks directly into a cipher buffer rather than allocating full arrays in heap memory.
* **Disclaimer:** This project is an experimental cryptographic architecture. Any custom cryptographic implementation should undergo formal third-party security auditing before deployment in production financial or critical infrastructure systems.
* 
