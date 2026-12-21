[![http://hackingyseguridad.com/](https://github.com/hackingyseguridad/ia/raw/main/banner.png)](https://github.com/hackingyseguridad/ia/blob/main/banner.png)

---

> **Recomendado:**  TLS 1.2/1.3, AES-GCM/ChaCha20, ECDHE, SHA-2/3 y firmas EdDSA/ECDSA/RSA ≥3072, y descarta lo obsoleto (SSL/TLS 1.0-1.1, DES/3DES, RC4, MD5, SHA-1, CBC). Con PQC, lo que cambia es el intercambio de claves (ML-KEM) y la firma (ML-DSA, SLH-DSA, Falcon), mientras que AES-256 y los hashes SHA-2/3 se mantienen.

---

### 0.- [Introduccion](https://github.com/hackingyseguridad/cifrados/blob/main/INTRODUCCION.md):


### 1.- Protocolos y [cifrados recomendados](https://github.com/hackingyseguridad/cifrados/blob/main/LEEME.md):

[#1--protocolos-y-cifrados-recomendados](#1--protocolos-y-cifrados-recomendados)

| Protocolo                             | Seguridad Media (Recomendado)                            | Seguridad Alta                                            |
| ------------------------------------- | -------------------------------------------------------- | --------------------------------------------------------- |
| **Protocolos TLS**                    | TLS 1.3, TLS 1.2 (solo ECDHE + AEAD, por compatibilidad) | TLS 1.3                                                   |
| **Cifrado de transporte (TLS/SSH)**   | AES-128-GCM, CHACHA20-POLY1305                           | AES-256-GCM, CHACHA20-POLY1305                            |
| **Intercambio de claves (TLS/IPsec)** | X25519MLKEM768; respaldo: ECDHE P-384, DH ≥ 3072 bits    | SecP384r1MLKEM1024; respaldo: DH grupo 20 o 21            |
| **Funciones hash (HMAC)**             | SHA-2 (256, 384 bits)                                    | SHA-2 (384, 512 bits), SHA-3                              |
| **Firma digital**                     | ECDSA (P-384), RSA (≥3072 bits), provisionales           | ML-DSA-87, SLH-DSA                                        |
| **IPsec IKEv2**                       | AES-256-GCM, SHA-384, DH grupo 20 (P-384)                | AES-256-GCM, SHA-384/512, DH grupo 20 o 21 + ML-KEM (RFC 9370, híbrido) |
| **SSH v2**                            | mlkem768x25519-sha256, aes256-gcm@openssh.com (OpenSSH ≥ 10.6) | mlkem768x25519-sha256, ssh-mldsa44-ed25519, aes256-gcm@openssh.com, chacha20-poly1305@openssh.com (OpenSSH ≥ 10.6p2) |
| **WiFi**                              | WPA2-AES/CCMP (con PMF 802.11w), WPA3-SAE                | WPA3-Enterprise modo 192 bits (GCMP-256, P-384, SHA-384)  |
| **PGP/GPG**                           | AES-192, ECDH (Curve25519), ECDSA                        | AES-256, EdDSA (Ed25519), RSA 4096, OpenPGP v6 (RFC 9580) |
| **Post-cuántico (PQC)**               | X25519MLKEM768 (híbrido), ML-KEM-768 (Kyber), ML-DSA-65 (Dilithium) | ML-KEM-1024 (híbrido con ECDH P-384), ML-DSA-87, SLH-DSA (SPHINCS+), LMS/XMSS (firmware) |
| **Contraseñas / KDF**                 | PBKDF2-HMAC-SHA256 (≥600.000 iteraciones), bcrypt (coste ≥12) | Argon2id, scrypt                                     |
| **Cifrado en reposo**                 | AES-256-XTS (disco), AES-256-GCM                         | AES-256-GCM-SIV, XChaCha20-Poly1305 (nonce nunca repetido) |
| **Cifrado asimétrico**                | RSA-OAEP (≥3072 bits), provisional                       | HPKE (RFC 9180) con KEM híbrido o PQC                     |


[![http://hackingyseguridad.com/](https://github.com/hackingyseguridad/ia/raw/main/migracion.png)](https://github.com/hackingyseguridad/ia/blob/main/migracion.png)

**Migración poscuántica** (NIST: obsoletos después de 2030, no permitidos después de 2035)

| Algoritmo actual                  | Sustituir por                                  |
| --------------------------------- | ---------------------------------------------- |
| **RSA-2048/4096** (claves)        | ML-KEM (Kyber)                                 |
| **RSA** (firma)                   | ML-DSA (Dilithium) o SLH-DSA                   |
| **DH/DHE, ECDH/ECDHE**            | ML-KEM (híbrido durante la transición)         |
| **ECDSA, DSA**                    | ML-DSA                                         |
| **Ed25519, Ed448**                | ML-DSA o SLH-DSA                               |

---

### 2.- Cifrados y protocolos no recomendados (Obsoletos rotos o vulnerables):

[#2--cifrados-y-protocolos-no-recomendados-obsoletos-rotos-o-vulnerables](#2--cifrados-y-protocolos-no-recomendados-obsoletos-rotos-o-vulnerables)

| Tipo / Protocolo                  | algoritmos / cifrados a evitar (Inseguros)                                                 |
| --------------------------------- | ------------------------------------------------------------------------------------------ |
| **Protocolos SSL/TLS obsoletos**  | SSLv2, SSLv3, TLS 1.0, TLS 1.1                                                             |
| **Cifrados de bloque débiles**    | DES (40/56 bits), 3DES, RC2, RC4, IDEA, CAST5, Blowfish, suites NULL / EXPORT / anónimas (aNULL, eNULL) |
| **Modos de operación inseguros**  | AES-ECB, AES-CBC (sin Encrypt-then-MAC), AES-CFB, AES-CTR sin MAC (cualquier modo sin autenticación)    |
| **Intercambio de clave inseguro** | RSA estático (sin PFS; ROBOT, Marvin), DH/ECDH estático, PSK sin (EC)DHE, grupos DH < 3072 bits, curvas < 256 bits |
| **Funciones hash rotas**          | MD2, MD4, MD5, SHA-1 (en firmas y certificados; HMAC-SHA1 es solo obsoleto)                |
| **Firma digital débil**           | RSA < 3072 bits, DSA, ECDSA con curvas < 256 bits o no estándar, ssh-rsa (SHA-1; usar rsa-sha2-256/512), RSASHA1 (DNSSEC) |
| **IPsec**                         | IKEv1 (modo agresivo), grupos DH 1, 2 y 5, 3DES, MD5/SHA-1                                 |
| **SSH**                           | SSH v1; cifrados: 3des-cbc, arcfour, blowfish-cbc, aes*-cbc; MACs: hmac-md5, hmac-sha1 (obsoletos); claves ssh-rsa (SHA-1), ssh-dss; OpenSSH < 9.6 (Terrapin) |
| **WiFi**                          | WEP, WPA-TKIP, WPA2 con TKIP, WPS activado, WPA3 en modo transición o sin PMF              |
| **PGP/GPG**                       | RSA < 3072 bits, DSA, ElGamal, IDEA, CAST5, 3DES, SHA-1, mensajes sin MDC/AEAD (EFAIL)     |
| **Almacenamiento**                | MD5, SHA-1, SHA-256 sin sal/KDF para contraseñas, DES, 3DES, ECB, AES-128 (en contextos de alta seguridad) |
| **En retirada (riesgo cuántico e IA)** | P-256, X25519, Ed25519 y RSA-2048 usados en solitario (criterio de precaución)  |
| **No rotos, pero no recomendados (compatibilidad)** | CAMELLIA, ARIA, Twofish, Serpent: válidos, pero poco soportados; preferir AES o ChaCha20 |

Vulnerabilidades conocidas asociadas: POODLE, BEAST, CRIME, Lucky13, Sweet32 (3DES), KRACK (WPA2), Dragonblood (WPA3), FragAttacks (WiFi), Logjam, FREAK, DROWN, SLOTH, Heartbleed, ROBOT y Marvin (RSA PKCS#1 v1.5), Raccoon (DH), Terrapin (SSH), EFAIL (PGP), BlastRADIUS (RADIUS/MD5), SHAttered (SHA-1), ataques a CBC (padding oracle, bit flipping)

[**+ cifrados recomendados**](https://github.com/hackingyseguridad/cifrados/blob/main/LEEME.md)

[**+ cifrados recomendados 2**](https://github.com/hackingyseguridad/cifrados/blob/main/CIFRADOS.md)

---

### 3.- Certificado digital, recomendaciones de seguridad

[#3--certificado-digital-recomendaciones-de-seguridad](#3--certificado-digital-recomendaciones-de-seguridad)

<https://github.com/hackingyseguridad/certificado/>

**Urgente:** Chrome dejará de confiar en claves de **CA** ECDSA P-256 el 15-03-2027; revisar toda la cadena, intermedias incluidas.

---

### 4.- Escaneo subrutinas:

[#4--escaneo-subrutinas](#4--escaneo-subrutinas)

testssl.sh IP/rango

sh scan_cifrados.sh lista de IP en ip.txt

nmap --script ssl-enum-ciphers -p 443 IP

openssl s_client -connect IP:443 -groups X25519MLKEM768 -brief (OpenSSL ≥ 3.5)

ssh-audit IP

---

<http://www.hackingyseguridad.com/>
