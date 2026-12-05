### Cifrados recomendados 

> **Repositorio de protocolos y cifrados seguros recomendados para implementaciones criptográficas modernas.**
>
> **Estado a 05-12-2026:** OpenAI y Anthropic [confirman debilidades](https://thehackernews.com/2026/12/openai-and-anthropic-confirm.html) en parte de la criptografía de Internet, halladas con IA, sin detallar los algoritmos. Según ambas, los estándares PQC del NIST no están afectados y no hay peligro inmediato para el público. La computación cuántica probablemente empiece a romper RSA y ECC entre 2030 y 2035; la IA acelera el proceso. **Acción:** migrar a PQC, con híbridos durante la transición.

### Tabla de Contenidos

- [Introducción](#introducción)
- [Niveles de Seguridad](#niveles-de-seguridad)
- [Cifrados y Protocolos Recomendados](#protocolos-recomendados)
- [Cifrados NO Recomendados](#cifrados-y-protocolos-no-recomendados)
- [Certificados Digitales](#certificados-digitales)
- [Herramientas de Escaneo](#herramientas-de-escaneo)
- [Guía de Instalación](#guía-de-instalación)

---

### Introducción

Este repositorio contiene una guía completa sobre **criptografía moderna**, cifrados seguros y protocolos de seguridad recomendados

### Objetivo

Proporcionar recomendaciones actualizadas sobre qué cifrados usar, cuáles evitar y por qué, considerando tanto la seguridad a corto plazo como la resistencia post-cuántica.

---

### Niveles de seguridad

Se clasifica las recomendaciones en **4 niveles de seguridad**:

| Nivel | Descripción | Casos de Uso | Archivos |
|-------|-------------|-------------|----------|
| Seguridad Baja | Cifrados legacy, no recomendados para datos sensibles | Sistemas heredados, compatibilidad | `seguridad_baja.txt` |
| Seguridad Media | Aceptables para la mayoría de aplicaciones comerciales | E-commerce, aplicaciones web, HTTPS | `seguridad_media.txt` |
| Seguridad Alta | Recomendado para datos muy sensibles y financieros | Banca, datos personales, HIPAA | `seguridad_alta.txt` |
| Seguridad Militar | Nivel máximo, usado en contextos de defensa (referencia: CNSA 2.0) | Secretos de estado, datos clasificados | `seguridad_militar.txt` |

---

### Protocolos recomendados

### Tabla Comparativa - Protocolos TLS/SSL

| Protocolo | Estado | Año | Recomendación | Notas |
|-----------|--------|------|----------------|--------|
| **SSLv2** | ❌ Roto | 1995 | 🚫 NO USAR | Completamente comprometido (DROWN) |
| **SSLv3** | ❌ Roto | 1996 | 🚫 NO USAR | Vulnerable a POODLE |
| **TLS 1.0** | ❌ Deprecado | 1999 | 🚫 NO USAR | Deprecado por RFC 8996; vulnerable a BEAST |
| **TLS 1.1** | ❌ Deprecado | 2006 | 🚫 NO USAR | Deprecado por RFC 8996; no soporta AEAD, POODLE |
| **TLS 1.2** | ✅ Soportado | 2008 | 🟠 ACEPTABLE | Solo con ECDHE + AEAD (GCM, ChaCha20); sin CBC ni RSA estático |
| **TLS 1.3** | ✅ Actual | 2018 | 🟢 RECOMENDADO | Estado del arte, eliminó debilidades |

> **Nota**: TLS 1.4 no existe. El soporte post-cuántico llega a TLS 1.3 mediante grupos de intercambio híbridos (X25519MLKEM768, SecP384r1MLKEM1024; RFC 10024).

### Cifrados simétricos recomendados

| Cifrado | Tamaño clave | Modo | Seguridad | Comentario |
|---------|-------------|------|----------|-----------|
| **AES-128** | 128 bits | GCM | 🟠 Media | Aceptable, estándar NIST |
| **AES-192** | 192 bits | GCM | 🟢 Alta | Buen balance; no existe en suites TLS (sí en IPsec, PGP y almacenamiento) |
| **AES-256** | 256 bits | GCM | 🟢 Muy Alta | Máxima seguridad (recomendado) |
| **ChaCha20-Poly1305** | 256 bits | AEAD | 🟢 Muy Alta | Rápido en CPU sin AES-NI |
| **AES-GCM** | 128-256 | AEAD | 🟢 Alta | Integridad + confidencialidad |
| **AES-GCM-SIV** | 128-256 | AEAD | 🟢 Alta | Resistente a reutilización de nonce |
| **XChaCha20-Poly1305** | 256 bits | AEAD | 🟢 Muy Alta | Nonce de 192 bits, seguro para cifrado en reposo |
| **AES-256-XTS** | 512 bits (2×256) | XTS | 🟢 Alta | Solo cifrado de disco (sin integridad) |

⚠️ **Modos INSEGUROS**: AES-ECB, AES-CBC (sin Encrypt-then-MAC), AES-CFB, AES-CTR (sin MAC)

⚠️ Con GCM nunca se debe repetir el nonce con la misma clave.

### 🔑 Intercambio de Claves (Key Exchange)

| Método | Tamaño | Seguridad | PFS | Recomendación |
|--------|--------|----------|-----|----------------|
| **ECDHE-P256** | 256 bits | 🟠 En retirada | ✅ Sí | Evitar en solitario |
| **ECDHE-P384** | 384 bits | 🟠 Media | ✅ Sí | Respaldo clásico provisional |
| **ECDHE-P521** | 521 bits | 🟠 Media | ✅ Sí | Respaldo clásico provisional |
| **X25519** | 256 bits | 🟠 En retirada | ✅ Sí | Solo dentro de un híbrido |
| **X448** | 448 bits | 🟠 Media | ✅ Sí | No post-cuántico |
| **DH grupos < 2048** | < 2048 bits | 🔴 Baja | ❌ No | Vulnerable (Logjam) |
| **DH grupo 14** | 2048 bits | 🟠 En retirada | ✅ Sí | Solo compatibilidad; preferir ≥ 3072 |
| **DH grupo 19** | 256 bits (P-256) | 🟠 En retirada | ✅ Sí | Evitar en solitario |
| **DH grupo 21** | 521 bits (P-521) | 🟠 Media | ✅ Sí | Respaldo clásico provisional |
| **X25519MLKEM768** (híbrido) | 1216 bytes (clave pública) | 🟢 Muy Alta | ✅ Sí | Recomendado, post-cuántico |
| **SecP384r1MLKEM1024** (híbrido) | 1665 bytes (cliente) | 🟢 Muy Alta | ✅ Sí | Máxima seguridad, post-cuántico |
| **RSA estático / DH-ECDH estático** | — | 🔴 Baja | ❌ No | 🚫 NO USAR (sin PFS; ROBOT, Marvin) |

**PFS = Perfect Forward Secrecy** (si se compromete la clave privada, sesiones pasadas permanecen seguras)

###  Funciones Hash (Digest)

| Hash | Tamaño | Colisiones | Seguridad | Uso |
|------|--------|-----------|----------|-----|
| **MD5** | 128 bits | ❌ Encontradas | 🔴 NO USAR | Completamente roto |
| **SHA-1** | 160 bits | ❌ Prácticas | 🔴 NO USAR | Deprecado en HTTPS y firmas; HMAC-SHA1 solo obsoleto |
| **SHA-256** | 256 bits | ✅ Seguro | 🟢 Recomendado | Estándar actual |
| **SHA-384** | 384 bits | ✅ Seguro | 🟢 Recomendado | Mayor seguridad |
| **SHA-512** | 512 bits | ✅ Seguro | 🟢 Recomendado | Máxima seguridad |
| **SHA-3** | 256/512 | ✅ Seguro | 🟢 Recomendado | Estándar moderno (FIPS 202) |
| **BLAKE2** | Variable | ✅ Seguro | 🟢 Rápido | Más rápido que MD5 |

> **Contraseñas**: no usar hashes simples (MD5, SHA-1, SHA-256) para almacenarlas; ver *Contraseñas (KDF) y cifrado en reposo*.

### Firma Digital (Digital Signatures)

| Algoritmo | Tamaño Clave | Seguridad | Velocidad | Recomendación |
|-----------|-------------|----------|-----------|----------------|
| **RSA-2048** | 2048 bits | 🟠 En retirada | Lenta | Migrar a ML-DSA; obsoleto después de 2030 |
| **RSA-3072** | 3072 bits | 🟠 Media | Lenta | Provisional |
| **RSA-4096** | 4096 bits | 🟠 Media | Lenta | Provisional |
| **ECDSA-P256** | 256 bits | 🟠 En retirada | Rápida | Evitar; Chrome rechazará CA P-256 |
| **ECDSA-P384** | 384 bits | 🟠 Media | Rápida | Provisional |
| **EdDSA (Ed25519)** | 256 bits | 🟠 En retirada | Muy Rápida | Solo dentro de un híbrido |
| **EdDSA (Ed448)** | 456 bits | 🟠 Media | Muy Rápida | Migrar a ML-DSA o SLH-DSA |
| **DSA** | 1024-3072 bits | 🔴 Obsoleto | Lenta | 🚫 NO USAR (retirado en FIPS 186-5) |
| **ML-DSA-65 / 87** | 1952 / 2592 bytes (clave pública) | 🟢 Muy Alta | Rápida | ✅ MEJOR OPCIÓN (FIPS 204) |
| **SLH-DSA** | 32-64 bytes (clave pública) | 🟢 Muy Alta | Lenta | Alternativa basada en hash (FIPS 205) |

**ML-DSA es la opción recomendada** frente a la amenaza cuántica; las firmas clásicas quedan como solución de transición.

Para cifrar con RSA usar siempre RSA-OAEP, nunca PKCS#1 v1.5 (ROBOT, Marvin).

> **Nota**: RSA, ECDSA, EdDSA, DH y ECDH son vulnerables a un ordenador cuántico. NIST IR 8547 (final, octubre 2026): obsoletos después de 2030 y no permitidos después de 2035.

### Protocolo SSH

#### SSH v2 (Recomendado)

| Componente | Recomendado (Seguridad Media) | Recomendado (Seguridad Alta) |
|-----------|--------------------------------|------------------------------|
| **Host Key** | ssh-mldsa44-ed25519, ecdsa-sha2-nistp384 | ssh-mldsa44-ed25519 |
| **Key Exchange** | mlkem768x25519-sha256 | mlkem768x25519-sha256 (sin respaldo clásico) |
| **Encryption** | aes256-gcm@openssh.com, aes256-ctr, chacha20-poly1305@openssh.com | chacha20-poly1305@openssh.com, aes256-gcm@openssh.com |
| **MAC** | hmac-sha2-256-etm@openssh.com | hmac-sha2-512-etm@openssh.com |
| **Compression** | Desactivada | Desactivada |
| **Versión OpenSSH** | ≥ 10.6 (ssh-mldsa44-ed25519) | ≥ 10.6p2 |

```bash
# Configuración SSH segura (/etc/ssh/sshd_config)
# strict-KEX (Terrapin): OpenSSH ≥ 9.6 en cliente y servidor
# mlkem768x25519-sha256 requiere OpenSSH ≥ 9.9; ssh-mldsa44-ed25519 requiere ≥ 10.6
Protocol 2
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms mlkem768x25519-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
```

**Cómo interpretar las tablas de SSH**

> Las tablas de seguridad media y alta son **combinaciones recomendadas**, no una lista cerrada de lo único permitido. Se aplican con rigor cuando SSH se expone a Internet o a proveedores. En LAN internas y redes de gestión aisladas deberían ser el objetivo, aunque en muchos casos sea difícil de conseguir por las versiones de los equipos, del sistema operativo o de OpenSSH.

| Nivel | Ejemplos |
|-------|----------|
| 🟢 Recomendado seguridad alta (militar) | `mlkem768x25519-sha256`, `ssh-mldsa44-ed25519`, `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `hmac-sha2-256-etm@openssh.com` |
| 🟡 Aceptable por compatibilidad con lo que hay | `aes128-ctr`, `aes192-ctr`, `aes256-ctr`, `aes128-gcm@openssh.com`, `hmac-sha2-256/512` (sin `-etm`), `curve25519-sha256`, `ssh-ed25519`, `ecdh-sha2-nistp256/384/521`, `diffie-hellman-group14-sha256`, `group16-sha512`, claves `rsa-sha2-256/512` (RSA ≥ 3072), `ecdsa-sha2-nistp256` |
| 🔴 Evitar: muy inseguros, rotos, vulnerables! | SSH v1, `3des-cbc`, `arcfour`, `blowfish-cbc`, `hmac-md5`, `hmac-sha1`, `diffie-hellman-group1-sha1`, `group14-sha1`, `ssh-rsa` (SHA-1), `ssh-dss` |

- Los `aes*-cbc` están en el límite entre amarillo y rojo: solo si es imprescindible y con controles compensatorios.
- **SSH expuesto a Internet o a proveedores:** solo verde, o amarillo muy acotado y justificado, con OpenSSH parcheado, acceso por clave y filtrado por IP o VPN.
- **LAN internas y redes de gestión aisladas:** el verde es el objetivo. Se tolera amarillo mientras haya equipos que no puedan actualizarse, con controles compensatorios (segmentación, bastión o salto, registro y plan de actualización).
- **Versión mínima recomendada: OpenSSH 10.6.** Los mínimos técnicos de cada función son 9.6 (strict-KEX, Terrapin) y 9.9 (ML-KEM híbrido). En distribuciones con parches retroportados, comprobar el parche y no solo el número de versión. Las claves `ssh-mldsa44-ed25519@openssh.com` experimentales de 10.4 deben regenerarse.

#### IPsec (IKEv2)

| Parámetro | Seguridad Media | Seguridad Alta |
|-----------|-----------------|-----------------|
| **Protocolo** | IKEv2 | IKEv2 (no IKEv1) |
| **Autenticación** | RSA ≥ 3072 o ECDSA P-384 | ML-DSA, si el equipo lo soporta |
| **Cifrado** | AES-256-GCM | AES-256-GCM (o ChaCha20-Poly1305) |
| **Grupo DH** | Grupo 20 (P-384) | Grupo 20 o 21 + ML-KEM-1024 (RFC 9370, híbrido) |
| **Integridad** | SHA-384 | SHA-512 |

#### WPA/WiFi

| Estándar | Seguridad | Recomendación | Notas |
|----------|----------|----------------|-------|
| **WEP** | 🔴 Roto | ❌ NO USAR | 40-bit IV, completamente comprometido |
| **WPA** | 🔴 Roto | ❌ NO USAR | TKIP roto (Beck-Tews) |
| **WPA2-Personal** | 🟠 Media | Aceptable | Solo con AES-CCMP (nunca TKIP), PMF y contraseña robusta; KRACK mitigado con parches |
| **WPA2-Enterprise** | 🟢 Alta | Recomendado | Con 802.1X |
| **WPA3-Personal** | 🟢 Alta | ✅ Recomendado | SAE (Dragonblood mitigado en firmware actual); OWE es solo para redes abiertas (Enhanced Open) |
| **WPA3-Enterprise** | 🟢 Muy Alta | ✅ MEJOR | Modo 192 bits (GCMP-256, ECDH/ECDSA P-384, SHA-384) |
| **WPA3 modo transición** | 🟠 Media | ⚠️ EVITAR | Permite downgrade a WPA2 (Dragonblood); exigir PMF |

> **PQC:** WPA3-SAE no es post-cuántico. Proteger el tráfico sensible también con TLS, SSH o VPN híbridos.

#### PGP/GPG

| Componente | Recomendado (Media) | Recomendado (Alta) |
|-----------|----------------------|----------------------|
| **Cifrado Simétrico** | AES-192 | AES-256 |
| **Cifrado Asimétrico** | RSA ≥ 3072 o ECDH P-384 (provisional) | ML-KEM híbrido, si la implementación lo soporta |
| **Firma** | ECDSA P-384 o RSA ≥ 3072 (provisional) | ML-DSA, si la implementación lo soporta |
| **Hash** | SHA-256 | SHA-512 |
| **Tamaño RSA (si se usa)** | 3072 bits | 4096 bits |
| **Formato / integridad** | MDC obligatorio (EFAIL) | OpenPGP v6 (RFC 9580, AEAD OCB/GCM) si la implementación lo soporta |

### Contraseñas (KDF) y cifrado en reposo

| Uso | Recomendado (Media) | Recomendado (Alta) | Evitar |
|-----|----------------------|----------------------|--------|
| **Contraseñas** | PBKDF2-HMAC-SHA256 (≥600.000 iteraciones), bcrypt (coste ≥12) | Argon2id, scrypt | MD5, SHA-1, SHA-256 sin sal ni KDF |
| **Derivación de claves** | HKDF-SHA256 | HKDF-SHA384/512 | Hash simple de la contraseña |
| **Disco** | AES-256-XTS | AES-256-XTS | AES-ECB, AES-CBC sin autenticar |
| **Datos / ficheros** | AES-256-GCM | AES-256-GCM-SIV, XChaCha20-Poly1305 | Reutilizar nonce |

### Post-Cuántico (Quantum-Safe)

| Algoritmo | Tipo | Tamaño Clave | Estado | Recomendación |
|-----------|------|-------------|--------|----------------|
| **ML-KEM-768** (Kyber) | Encapsulación | 1184 bytes (clave pública) | 🟢 NIST FIPS 203 | Media/Alta |
| **ML-KEM-1024** | Encapsulación | 1568 bytes (clave pública) | 🟢 NIST FIPS 203 | Muy Alta |
| **ML-DSA** (Dilithium) | Firma | 1952 bytes (ML-DSA-65, clave pública) | 🟢 NIST FIPS 204 | Recomendado |
| **SLH-DSA** (SPHINCS+) | Firma | Variable | 🟢 NIST FIPS 205 | Stateless |
| **FN-DSA** (Falcon) | Firma | 897 bytes (Falcon-512, clave pública) | 🟠 FIPS 206 (en desarrollo) | Esperar al estándar final |
| **X25519MLKEM768** | KEM híbrido | 1216 bytes | 🟢 Desplegado en navegadores y CDN | Recomendado (TLS 1.3) |
| **HQC** | Encapsulación (códigos) | — | 🟠 Seleccionado por NIST (2025), en estandarización | Respaldo de ML-KEM |
| **LMS / XMSS** | Firma con estado | — | 🟢 NIST SP 800-208 | Firmware y arranque seguro |

#### Tabla de sustitución

| Algoritmo actual | Uso | Sustituir por |
|------------------|-----|---------------|
| **RSA-2048 / RSA-4096** | Intercambio de claves | ML-KEM (Kyber) |
| **RSA** | Firma digital | ML-DSA (Dilithium) o SLH-DSA |
| **DH / DHE, ECDH / ECDHE** | Intercambio de claves | ML-KEM (híbrido durante la transición) |
| **ECDSA, DSA** | Firma digital | ML-DSA |
| **Ed25519, Ed448** | Firma digital | ML-DSA o SLH-DSA |

> **Nota**: Los algoritmos post-cuánticos de NIST (FIPS 203, 204 y 205, agosto de 2024) son los más actuales y recomendados. Se aconseja el modo **híbrido** (clásico + post-cuántico).

---

### Cifrados y protocolos no recomendados

### Matriz de cifrados INSEGUROS

| Categoría | Algoritmos | Vulnerabilidades | Riesgo |
|-----------|-----------|-----------------|--------|
| **Cifrados de Bloque Débiles** | DES, 3DES, RC2, IDEA, CAST5, Blowfish | Clave o bloque pequeño (Sweet32) | 🔴 CRÍTICO |
| **Cifrados Stream** | RC4 | Sesgos en el keystream (Bar Mitzvah, RC4 NOMORE) | 🔴 CRÍTICO |
| **Cifrados Modernos (Mal Usados)** | AES-ECB, AES-CBC (sin EtM), AES-CFB, AES-CTR sin MAC | Patrones (ECB), bit-flipping, padding oracle (CBC) | 🔴 CRÍTICO |
| **Funciones Hash** | MD2, MD4, MD5, SHA-1 | Colisiones prácticas | 🔴 CRÍTICO |
| **Intercambio Claves** | Diffie-Hellman < 2048 | Logjam, pre-computation | 🔴 CRÍTICO |
| **Riesgo cuántico e IA (en retirada)** | P-256, X25519, Ed25519, RSA-2048 en solitario | Algoritmo de Shor; posibles debilidades no publicadas | 🟠 ALTO |
| **Cifrado / intercambio RSA** | RSA estático, RSA PKCS#1 v1.5 | ROBOT, Marvin (padding oracle), sin PFS | 🔴 CRÍTICO |
| **Suites obsoletas** | NULL, EXPORT, anónimas (aNULL/eNULL) | FREAK, Logjam | 🔴 CRÍTICO |

> **No rotos, pero no recomendados (compatibilidad)**: CAMELLIA, ARIA, Twofish y Serpent no tienen ataques prácticos, pero están poco soportados; preferir AES o ChaCha20.

### Vulnerabilidades por protocolo/algoritmo

| Vulnerabilidad | Afecta a | Año | CVSS | Mitigación |
|----------------|----------|------|------|-----------|
| **POODLE** | SSLv3, TLS 1.0 | 2014 | 7.1 | Deshabilitar SSLv3 |
| **Heartbleed** | OpenSSL 1.0.1 a 1.0.1f | 2014 | 7.5 | Actualizar OpenSSL |
| **FREAK** | OpenSSL, exportación | 2015 | 5.9 | Deshabilitar suites EXPORT y actualizar |
| **Logjam** | DH < 2048 bits | 2015 | 5.9 | Usar DH >= 2048 o ECDHE |
| **DROWN** | SSLv2 | 2016 | 7.5 | Deshabilitar SSLv2 |
| **Sweet32** | 3DES, Blowfish | 2016 | 6.8 | No usar cifrados de bloque de 64 bits |
| **KRACK** | WPA2 (4-way handshake) | 2017 | 8.1 | Parchear clientes y AP; usar WPA3 |
| **BEAST** | AES-CBC en TLS 1.0 | 2011 | 5.9 | Usar TLS 1.2+ |
| **Lucky13** | CBC mode en TLS | 2013 | 5.1 | Usar AEAD (GCM) |
| **CRIME** | Compresión TLS | 2012 | 7.5 | Deshabilitar compresión |
| **SLOTH** | TLS 1.2 con MD5/SHA-1 en firmas | 2016 | — | No usar MD5/SHA-1 en firmas |
| **SHAttered** | SHA-1 | 2017 | — | Migrar a SHA-256 o superior |
| **ROBOT** | RSA PKCS#1 v1.5 en TLS | 2017 | — | Deshabilitar RSA estático |
| **EFAIL** | PGP / S-MIME (CBC/CFB sin MDC) | 2018 | — | Exigir MDC/AEAD y actualizar clientes |
| **Dragonblood** | WPA3-SAE | 2019 | — | Actualizar firmware; evitar modo transición |
| **Raccoon** | DH en TLS ≤ 1.2 | 2020 | — | Usar ECDHE o TLS 1.3 |
| **FragAttacks** | WiFi (WEP a WPA3) | 2021 | — | Parchear dispositivos |
| **Terrapin** | SSH (ChaCha20-Poly1305, CBC-EtM) | 2023 | 5.9 (CVE-2023-48795) | OpenSSH ≥ 9.6 con strict-KEX |
| **Marvin** | RSA PKCS#1 v1.5 (descifrado) | 2023 | — | Usar RSA-OAEP o ECDHE |
| **BlastRADIUS** | RADIUS (MD5) | 2024 | — | Actualizar RADIUS; usar Message-Authenticator o RADIUS sobre TLS |

### Protocolos específicos a evitar

```yaml
SSH v1:
  - ❌ Completamente roto
  - Usar: SSH v2 siempre

Cifrados SSH a evitar:
  - 3des-cbc, arcfour, blowfish-cbc, aes*-cbc
  - hmac-md5, hmac-sha1 (sin -etm)
  - OpenSSH < 9.6 sin strict-KEX (Terrapin)
  
IKEv1:
  - ❌ Obsoleto (incluido el modo agresivo)
  - Usar: IKEv2 siempre
  
Grupos DH:
  - ❌ Grupo 1 (768 bits) - Totalmente roto
  - ❌ Grupo 2 (1024 bits) - Vulnerable a Logjam
  - ❌ Grupo 5 (1536 bits) - Insuficiente
  - ✅ Mínimo: ≥ 3072 bits (Grupo 15 o superior); Grupo 14 solo por compatibilidad
  
WEP/WPA:
  - ❌ Completamente comprometido
  - ❌ WPA2 con TKIP, WPS activado
  - Usar: WPA2-AES o WPA3 siempre

TLS 1.2 mal configurado:
  - ❌ Suites CBC, RSA estático, sin AEAD
  - Usar: ECDHE + AEAD (GCM o ChaCha20)
```

---

### Certificados digitales

**[Certificados Digitales](https://github.com/hackingyseguridad/certificado/)**

### Recomendaciones 

| Aspecto | Recomendación | Por qué |
|--------|----------------|--------|
| **Autoridad Certificadora** | CA reconocida (Let's Encrypt, Sectigo, etc.) | Validación de confianza |
| **Algoritmo Firma** | SHA-256, SHA-384, SHA-512 | SHA-1 está deprecado |
| **Algoritmo Clave** | RSA ≥ 3072 o ECDSA-P384 (provisional); ML-DSA cuando la CA lo ofrezca | Transición a PQC |
| **Tipo Certificado** | DV, OV, EV (según necesidad) | Validación de dominio/organización |
| **Validez** | Máx. 200 días (desde mar-2026), 100 días (2027) y 47 días (2029) según CA/B Forum; automatizar con ACME | Rotación frecuente = seguridad |
| **SAN** | Múltiples dominios si es necesario | Flexibilidad y costo |
| **OCSP Stapling** | Habilitado | Revocación sin latencia |
| **Certificate Transparency** | Monitorizar los logs CT de tus dominios | Detecta certificados emitidos sin autorización |
| **ECH** | Encrypted Client Hello donde sea posible | Oculta el SNI |
| **Cadena de CA** | Sin claves de CA ECDSA P-256, intermedias incluidas | Chrome dejará de confiar el 15-03-2027 |
| **PQC en la Web** | Preparar ML-DSA y Merkle Tree Certificates | Let's Encrypt los prevé para 02-2027 |

### Herramientas para Verificar Certificados

```bash
# Ver detalles del certificado
openssl x509 -in cert.pem -text -noout

# Verificar cadena de certificados
openssl verify -CAfile ca.pem cert.pem

# Verificar con OpenSSL s_client
openssl s_client -connect example.com:443 -showcerts
```

---

### Herramientas de Escaneo

Este repositorio incluye herramientas automáticas para auditar la seguridad criptográfica:

### 🔧 testssl.sh

**Descripción**: Auditoría completa de TLS/SSL en servidores web

**Uso**:
```bash
./testssl.sh https://ejemplo.com
./testssl.sh 192.168.1.1:443
./testssl.sh --full ejemplo.com
./testssl.sh --jsonfile results.json ejemplo.com
```

**Funcionalidades**:
- Detecta versión TLS/SSL
- Enumera cifrados soportados
- Identifica vulnerabilidades conocidas
- Genera reportes en JSON/HTML
- Verifica certificados
- Pruebas de OCSP, CRL
- Análisis de seguridad PFS

**Requisitos**: bash, openssl, curl

### scan_cifrados.sh

**Descripción**: Escanea múltiples direcciones IP y clasifica por nivel de seguridad

**Uso**:
```bash
sh scan_cifrados.sh
# Lee IPs desde: ip.txt (una por línea)

# Archivo ip.txt:
192.168.1.1:443
10.0.0.1:22
ejemplo.com:443
```

**Salida**:
- Clasifica en: `seguridad_alta.txt`, `seguridad_media.txt`, `seguridad_baja.txt`, `seguridad_militar.txt`
- Genera reportes por nivel de seguridad

### 🔦 filtro.sh

**Descripción**: Filtra y procesa resultados de escaneos

**Uso**:
```bash
./filtro.sh <archivo_entrada> <filtro>
# Ejemplo:
./filtro.sh resultados.txt "AES-256"
```

### 🔧 ssh-audit

**Descripción**: Auditoría de servidores y clientes SSH (algoritmos, claves, Terrapin)

**Uso**:
```bash
ssh-audit ejemplo.com
ssh-audit -p 2222 192.168.1.1
```

### 🔧 nmap (ssl-enum-ciphers)

**Descripción**: Enumera protocolos y cifrados TLS soportados y los califica

**Uso**:
```bash
nmap --script ssl-enum-ciphers -p 443 ejemplo.com
```

---

### Guía de Instalación

### Requisitos Previos

```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install -y openssl curl bash git nmap

# CentOS/RHEL
sudo yum install -y openssl curl bash git nmap

# macOS
brew install openssl curl bash nmap

# ssh-audit (todas las plataformas)
pip install ssh-audit
```

### Descarga del Repositorio

```bash
git clone https://github.com/hackingyseguridad/cifrados.git
cd cifrados
chmod +x testssl.sh scan_cifrados.sh filtro.sh
```

### Configuración Inicial

```bash
# Crear archivo de IPs para escanear
cat > ip.txt << EOF
ejemplo.com:443
192.168.1.1:443
10.0.0.1:22
EOF

# Ejecutar escaneo
sh scan_cifrados.sh

# Ver resultados
cat seguridad_alta.txt
cat seguridad_media.txt
cat seguridad_baja.txt
```

---

### Casos de Uso

### securizar servidor Web (Apache/Nginx)

```bash
# 1. Auditar servidor actual
./testssl.sh https://tu-servidor.com

# 2. Implementar configuración segura
# En Apache: /etc/apache2/mods-enabled/ssl.conf
SSLProtocol -all +TLSv1.3 +TLSv1.2
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305
# Híbrido post-cuántico (OpenSSL ≥ 3.5):
SSLOpenSSLConfCmd Curves X25519MLKEM768:SecP384r1MLKEM1024:secp384r1
# Con versiones anteriores (sin PQC):
# SSLOpenSSLConfCmd Curves secp384r1:X25519

# En Nginx: /etc/nginx/nginx.conf
ssl_protocols TLSv1.3 TLSv1.2;
ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
# Híbrido post-cuántico (OpenSSL ≥ 3.5):
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:secp384r1;
# Con versiones anteriores (sin PQC):
# ssl_ecdh_curve secp384r1:X25519;
ssl_prefer_server_ciphers on;
```

### Configurar SSH Seguro

```bash
# Editar /etc/ssh/sshd_config
# (requiere OpenSSH ≥ 10.6; los clientes sin PQC quedarán fuera, probar antes)
Protocol 2
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms mlkem768x25519-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com

# Reiniciar SSH
sudo sshd -t && sudo systemctl restart sshd

# Verificar configuración
ssh-audit tu-servidor.com
```

### auditoría de seguridad 

```bash
# Crear lista de servidores
echo "servidor1.empresa.com" > servidores.txt
echo "servidor2.empresa.com" >> servidores.txt
echo "db.empresa.com:3306" >> servidores.txt

# Escanear todos
for server in $(cat servidores.txt); do
    echo "Escaneando $server..."
    ./testssl.sh --jsonfile "$server.json" "$server"
done

# Analizar resultados
grep -lE '"severity" *: *"(HIGH|CRITICAL)"' *.json > fallos.txt
```

### migración a post-cuántico

```bash
# 1. Auditar algoritmos actuales
./testssl.sh tu-servidor.com | grep "Cipher"

# 2. Planificar migración
# - Fase 1 (ya): inventario criptográfico y TLS 1.3
# - Fase 2 (ya): híbridos X25519MLKEM768 / mlkem768x25519-sha256
# - Fase 3 (antes de 2030-2035): ML-KEM-1024 + ML-DSA / SLH-DSA

# 3. Implementar con OpenSSL ≥ 3.5 y OpenSSH ≥ 9.9 (soporte ML-KEM nativo)
openssl list -kem-algorithms | grep -i ml-kem
ssh -Q kex | grep mlkem
ssh -Q key | grep -i mldsa
openssl s_client -connect tu-servidor.com:443 -groups X25519MLKEM768 -brief </dev/null
```

---

### Resumen

### Por Tipo de Servicio

| Servicio | Protocolo | Cifrado | Key Exchange | Hash | Firma |
|----------|-----------|---------|--------------|------|-------|
| **HTTPS** | TLS 1.3 | AES-256-GCM | X25519MLKEM768 (híbrido) | SHA-384 | ECDSA-P384 → ML-DSA |
| **SSH** | SSH v2 | ChaCha20-Poly1305 | mlkem768x25519-sha256 | SHA-256 | ssh-mldsa44-ed25519 |
| **IPsec** | IKEv2 | AES-256-GCM | DH-21 + ML-KEM (híbrido) | SHA-512 | ECDSA-P384 → ML-DSA |
| **VPN** | WireGuard | ChaCha20-Poly1305 | X25519 + PSK (mitigación) | BLAKE2 | N/A |
| **WiFi** | WPA3 | AES-256-GCMP | SAE | SHA-384 | N/A |
| **Base de Datos** | TLS 1.3 | AES-256-GCM | X25519MLKEM768 (híbrido) | SHA-384 | ECDSA-P384 → ML-DSA |
| **Almacenamiento** | AES-256 | AES-256 (XTS) | Derivación clave | SHA-512 | N/A |
| **Correo** | TLS 1.3 | AES-256-GCM | X25519MLKEM768 (híbrido) | SHA-384 | ECDSA-P384 → ML-DSA |

### Por Nivel de Seguridad

```
🟢 SEGURIDAD ALTA (Recomendado para 2026-2030):
   - TLS 1.3 / SSH v2 / IKEv2
   - AES-256-GCM o ChaCha20-Poly1305
   - Híbridos post-cuánticos: SecP384r1MLKEM1024 o X25519MLKEM768
   - ML-KEM para claves; ML-DSA o SLH-DSA para firmas
   - SHA-256/384/512
   - ssh-mldsa44-ed25519 en SSH

🟠 SEGURIDAD MEDIA (Aceptable con cuidado):
   - TLS 1.2 con cifrados GCM
   - AES-128-GCM (no recomendado solo)
   - X25519MLKEM768 (respaldo: ECDHE-P384)
   - SHA-256 mínimo
   - ECDSA-P384 o RSA-3072+ (provisional)

🔴 SEGURIDAD BAJA (NO USAR):
   - SSLv3, TLS 1.0, TLS 1.1
   - DES, 3DES, RC2, RC4, IDEA, CAST5, Blowfish
   - Suites NULL / EXPORT / anónimas
   - RSA estático (sin PFS)
   - MD5, SHA-1
   - DH < 2048 bits
   - RSA < 2048 bits

🟣 SEGURIDAD MILITAR (referencia: CNSA 2.0):
   - AES-256, SHA-384/512
   - ECDH/ECDSA P-384 (CNSA 1.0, solo transición)
   - ML-KEM-1024, ML-DSA-87
   - LMS/XMSS para firmware
```

---

### Estructura del repositorio

```
cifrados/
├── README.md                      # Resumen: cifrados recomendados y no recomendados
├── LEEME.md                       # Este archivo (guía detallada)
├── CIFRADOS.md                    # Guía detallada de cifrados
├── AES-128.md                     # Ejemplos AES-128
├── SKILL.md
├── testssl.sh                     # Auditoría de TLS/SSL
├── scan_cifrados.sh               # Escaneo múltiples servidores
├── filtro.sh                      # Procesar resultados
├── cifrarfichero.sh               # Cifrar un fichero
├── seguridad_alta.txt             # Resultado: servidores seguros
├── seguridad_media.txt            # Resultado: seguridad media
├── seguridad_baja.txt             # Resultado: servidores inseguros
└── seguridad_militar.txt          # Resultado: máxima seguridad
```

---

### Referencias:

### Estándares Oficiales

- [NIST Special Publication 800-175B](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-175B.pdf) - Guía de Criptografía
- [RFC 8446 - TLS 1.3](https://tools.ietf.org/html/rfc8446)
- [RFC 8308 - Extension Negotiation en SSH](https://tools.ietf.org/html/rfc8308)
- [RFC 8439 - ChaCha20-Poly1305](https://tools.ietf.org/html/rfc8439) (obsoleta RFC 7539)
- [RFC 8996 - Deprecación de TLS 1.0 y 1.1](https://www.rfc-editor.org/rfc/rfc8996)
- [RFC 9180 - HPKE](https://www.rfc-editor.org/rfc/rfc9180)
- [RFC 9370 - Múltiples intercambios de claves en IKEv2](https://www.rfc-editor.org/rfc/rfc9370)
- [RFC 9580 - OpenPGP](https://www.rfc-editor.org/rfc/rfc9580)

### Documentación de Seguridad

- [OWASP - Cryptographic Failures](https://owasp.org/Top10/A02_2021-Cryptographic_Failures/)
- [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/)
- [SANS Top 25 Weaknesses](https://www.sans.org/top25/)
- [NIST PQC Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547 - Transición a criptografía post-cuántica](https://csrc.nist.gov/pubs/ir/8547/final)
- [RFC 10024 - Híbridos ML-KEM en TLS 1.3](https://datatracker.ietf.org/doc/rfc10024/)
- [Notas de versión de OpenSSH](https://www.openssh.org/releasenotes.html)
- [Terrapin Attack](https://terrapin-attack.com/)

### Herramientas Relacionadas

- [testssl.sh](https://github.com/drwetter/testssl.sh) - Auditoría TLS
- [ssh-audit](https://github.com/jtesta/ssh-audit) - Auditoría SSH
- [OpenSSL](https://www.openssl.org/) - Herramienta estándar
- [Wireshark](https://www.wireshark.org/) - Análisis de tráfico

### Artículos Técnicos

- Criptografía Post-Cuántica
- Vulnerabilidades TLS Históricas
- Migración de Algoritmos Legacy
- Gestión de Certificados

---

### Disclaimer

Este repositorio proporciona información sobre seguridad criptográfica. El uso de esta información es bajo tu responsabilidad. No nos hacemos responsables de:

- Daños causados por configuraciones incorrectas
- Pérdida de datos o sistemas
- Uso malintencionado de esta información
- Cambios en estándares de seguridad después de la publicación

---


#
http://www.hackingyseguridad.com/
#
