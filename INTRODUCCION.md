## Cifrados postcuánticos (PQC): config, compatibilidad y migración

> Seguridad para HTTPS/TLS, SSH, VPN e IPsec en arquitecturas empresariales y de operador.
>
> Versiones y compatibilidades revisadas a **19 de Febrero de 2027**.

### Indice

- [1. Objetivos](#1-objetivos)
- [2. Algoritmos recomendados](#2-algoritmos-recomendados)
- [3. HTTPS/TLS](#3-httpstls)
- [4. SSH](#4-ssh)
- [5. VPN e IPsec](#5-vpn-e-ipsec)
- [6. Certificados digitales PQC](#6-certificados-digitales-pqc)
- [7. Coexistencia y políticas de seguridad](#7-coexistencia-y-políticas-de-seguridad)
- [8. Migración en una TELCO](#8-migración-en-una-telco)
- [9. Referencias](#9-referencias)

### 1. Objetivos

Desplegar criptografía postcuántica (PQC) progresivamente, manteniendo la interoperabilidad y la continuidad de los servicios. Identificar versiones mínimas, configurar mecanismos híbridos, comprobar la negociación efectiva y planificar la evolución de la PKI.

La amenaza *Harvest Now, Decrypt Later* "guarda datos ahora y descifra luego",  justifica priorizar comunicaciones cuya confidencialidad deba mantenerse durante años. No existe una fecha demostrada para la ruptura cuántica de RSA o ECC.

### 2. Algoritmos recomendados


| Algoritmo | Evolucion | Funcion |
|---|---|---|
| RSA-2048 / RSA-4096 | ML-KEM | Clave |
| DH / DHE | ML-KEM o híbrido | Clave |
| ECDH / ECDHE | ML-KEM o híbrido | Clave |
| RSA, ECDSA, DSA | ML-DSA / SLH-DSA | Firma |
| Ed25519 / Ed448 | ML-DSA / SLH-DSA | Firma |
| AES-256 | Mantener | Cifrado simétrico |
| ChaCha20 | Mantener | Cifrado simétrico |
| SHA-256 / SHA-384 / SHA-512 | Mantener  | Hash |

| Familia | Parámetros | Categorías NIST |
|---|---|---|
| ML-KEM (FIPS 203) | 512 / 768 / 1024 | 1 / 3 / 5 |
| ML-DSA (FIPS 204) | 44 / 65 / 87 | 2 / 3 / 5 |
| SLH-DSA (FIPS 205) | 128 / 192 / 256, variantes SHA2 y SHAKE | 1 / 3 / 5 |


El intercambio híbrido protege el secreto compartido mediante componentes clásicos y PQC. No implica autenticación postcuántica. ML-KEM no sustituye al cifrado simétrico.

Orden de trabajo: primero el **intercambio de claves** (mitiga *Harvest Now, Decrypt Later*) y después la **autenticación** (certificados, claves de host y firmas).

### 3. HTTPS/TLS

TLS( Handshake( Intercambio de clave(ECDHE/ML-KEM) + Autenticación(Firma) ) + Registro(AES128GCM(Datos)) ) ------- // ------- TLS( Handshake( Intercambio de clave(ECDHE/ML-KEM) + Autenticación(Firma) ) + Registro(AES128GCM(Datos)) )

### Requisitos mínimos

| Componente | Requisito |
|---|---|
| OpenSSL | 3.5+ para soporte nativo de ML-KEM, ML-DSA y SLH-DSA; X25519MLKEM768 preferente por defecto. Usar el último parche de la rama (3.5 LTS: 3.5.10) |
| Nginx | Versión mantenida con ssl_conf_command (1.19.4+) y biblioteca TLS compatible |
| Apache | 2.4.8+ para SSLOpenSSLConfCmd (con OpenSSL 1.0.2+); para PQC, versión actualizada (2.4.72) enlazada con OpenSSL 3.5+ |
| IIS (Schannel) | Windows Server 2025 con [KB5099536](https://support.microsoft.com/en-us/help/5099536) (julio 2026) o posterior; Windows 11 24H2/25H2 build 26100.8514+. Grupos híbridos desactivados por defecto |
| Clientes | Biblioteca TLS compatible con los grupos negociados (OpenSSL 3.0 a 3.4 no incluye ML-KEM) |
| Protocolo | TLS 1.3 |

**Compatibilidad según distribución (paquetes oficiales):**

| Sistema | PQC en TLS con OpenSSL del sistema |
|---|---|
| Ubuntu 26.04, Debian 13, RHEL 10.1+ | Sí |
| RHEL 9 | Requiere cambio de configuración (política criptográfica) |
| Ubuntu 22.04 / 24.04, Debian 12, RHEL 8 | No: actualizar el sistema o terminar TLS en un proxy con OpenSSL 3.5+ |

Instalar OpenSSL 3.5 aparte no basta: Nginx o Apache deben estar enlazados con esa biblioteca (comprobar con `nginx -V` o `ldd` sobre `mod_ssl.so`).

**IIS / Schannel:** habilitar el grupo mediante la directiva *ECC Curve Order* (Configuración del equipo > Plantillas administrativas > Red > Opciones de configuración SSL) o con PowerShell, y reiniciar:

```powershell
Enable-TlsEccCurve -Name "x25519_mlkem768" -Position 0
Get-TlsEccCurve
```

Grupos híbridos disponibles: `x25519_mlkem768`, `secp256r1_mlkem768` y `secp384r1_mlkem1024`. No están disponibles en el modo FIPS heredado. No dar por supuesta la autenticación ML-DSA en Schannel TLS.



### Combinaciones objetivo

En TLS 1.3 la suite simétrica, el grupo de intercambio y la firma se negocian independientemente. Las siguientes combinaciones son objetivos de interoperabilidad, no garantías de soporte efectivo.

Los tres grupos híbridos están definidos en [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). `X25519MLKEM768` es el de mayor despliegue y el recomendado para empezar. Las firmas `mldsa65` / `mldsa87` requieren hoy una **PKI privada**: las CA públicas aún no emiten certificados ML-DSA para web. En portales públicos, usar KEX híbrido con certificado clásico (RSA/ECDSA).

| Cipher Suite | Intercambio de Clave | Firma |
|---|---|---|
| `TLS_AES_256_GCM_SHA384` | `X25519MLKEM768` | `mldsa65` |
| `TLS_AES_256_GCM_SHA384` | `X25519MLKEM768` | `mldsa87` |
| `TLS_AES_256_GCM_SHA384` | `SecP384r1MLKEM1024` | `mldsa65` |
| `TLS_AES_256_GCM_SHA384` | `SecP384r1MLKEM1024` | `mldsa87` |
| `TLS_AES_256_GCM_SHA384` | `SecP256r1MLKEM768` | `mldsa65` |
| `TLS_AES_256_GCM_SHA384` | `SecP256r1MLKEM768` | `mldsa87` |
| `TLS_CHACHA20_POLY1305_SHA256` | `X25519MLKEM768` | `mldsa65` |
| `TLS_CHACHA20_POLY1305_SHA256` | `X25519MLKEM768` | `mldsa87` |
| `TLS_CHACHA20_POLY1305_SHA256` | `SecP384r1MLKEM1024` | `mldsa65` |
| `TLS_CHACHA20_POLY1305_SHA256` | `SecP384r1MLKEM1024` | `mldsa87` |
| `TLS_CHACHA20_POLY1305_SHA256` | `SecP256r1MLKEM768` | `mldsa65` |
| `TLS_CHACHA20_POLY1305_SHA256` | `SecP256r1MLKEM768` | `mldsa87` |
| `TLS_AES_128_GCM_SHA256` | `X25519MLKEM768` | `mldsa65` |
| `TLS_AES_128_GCM_SHA256` | `X25519MLKEM768` | `mldsa87` |
| `TLS_AES_128_GCM_SHA256` | `SecP384r1MLKEM1024` | `mldsa65` |
| `TLS_AES_128_GCM_SHA256` | `SecP384r1MLKEM1024` | `mldsa87` |
| `TLS_AES_128_GCM_SHA256` | `SecP256r1MLKEM768` | `mldsa65` |
| `TLS_AES_128_GCM_SHA256` | `SecP256r1MLKEM768` | `mldsa87` |
| `TLS_AES_128_CCM_SHA256` | `X25519MLKEM768` | `mldsa65` |
| `TLS_AES_128_CCM_SHA256` | `X25519MLKEM768` | `mldsa87` |
| `TLS_AES_128_CCM_SHA256` | `SecP384r1MLKEM1024` | `mldsa65` |
| `TLS_AES_128_CCM_SHA256` | `SecP384r1MLKEM1024` | `mldsa87` |
| `TLS_AES_128_CCM_SHA256` | `SecP256r1MLKEM768` | `mldsa65` |
| `TLS_AES_128_CCM_SHA256` | `SecP256r1MLKEM768` | `mldsa87` |



### Nginx

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256;
ssl_conf_command Groups X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:secp384r1:secp256r1;
```

### Apache

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
SSLOpenSSLConfCmd Groups X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:secp384r1:secp256r1
```

Configurar por separado las suites TLS 1.2: ECDHE con AES-GCM o ChaCha20-Poly1305; evitar intercambio RSA estático, RC4, 3DES y protocolos obsoletos. En perfiles PQC obligatorios, permitir únicamente TLS 1.3 y grupos híbridos admitidos.

Si la biblioteca TLS es anterior a OpenSSL 3.5, los nombres `*MLKEM*` no se reconocen y la configuración fallará: validar siempre con `nginx -t` o `apachectl configtest` antes de recargar.

### Verificación

```bash
openssl version -a
openssl list -kem-algorithms
openssl list -signature-algorithms
openssl list -tls1_3 -tls-groups
nginx -V
nginx -t
apachectl configtest
```

```bash
openssl s_client -connect pqc.lab:443 -servername pqc.lab \
  -tls1_3 -groups X25519MLKEM768 -brief </dev/null
```

Repetir con `-groups X25519` para comprobar compatibilidad clásica. Revisar el grupo realmente negociado, la firma y la validación del certificado; no confundir la suite AES con soporte PQC. En producción comprobar también el nombre y la cadena de confianza mediante `-verify_hostname pqc.lab -verify_return_error`.

### 4. SSH

| OpenSSH | Funcionalidad de referencia |
|---|---|
| 8.5 – 8.9 | `sntrup761x25519-sha512@openssh.com` disponible, no activo por defecto |
| 9.0+ | SNTRUP761 híbrido preferente por defecto |
| 9.9+ | Soporte ML-KEM-768 híbrido y nombre `sntrup761x25519-sha512` sin sufijo |
| 10.0+ | ML-KEM híbrido preferente por defecto; DSA eliminado |
| 10.1+ | Advertencia del cliente ante intercambio no PQC (`WarnWeakCrypto`) |
| 10.4 – 10.5 | Firma `mldsa44-ed25519` **experimental**, desactivada por defecto e incompatible con 10.6 |
| 10.7+ | Firma híbrida PQC `ssh-mldsa44-ed25519` activa por defecto; `sshd` registra los intercambios no PQC |

| KexAlgorithms | Uso | Desde |
|---|---|---|
| `mlkem768x25519-sha256` | Preferente | 9.9 |
| `sntrup761x25519-sha512` | Híbrido alternativo | 9.9 |
| `sntrup761x25519-sha512@openssh.com` | Variante compatible | 8.5 |
| `curve25519-sha256` | Clásico transitorio | Anterior a 8.5 |

El intercambio híbrido SSH con ML-KEM está estandarizado en [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html).

**Versiones habituales por distribución** (los fabricantes pueden retroportar funciones: comprobar siempre con `ssh -Q kex`):

| Sistema | OpenSSH | ML-KEM | SNTRUP761 |
|---|---|---|---|
| Ubuntu 22.04 | 8.9 | No | Sí, activación manual |
| Debian 12 | 9.2 | No | Sí |
| Ubuntu 24.04 | 9.6 | No | Sí |
| RHEL 10 | 9.9 | Sí | Según política criptográfica |
| Debian 13 | 10.0 | Sí | Sí |
| Ubuntu 26.04 | 10.2 | Sí | Sí |

En RHEL 9 (base 8.7 con retroportes) el soporte depende de la versión menor y de la política criptográfica (`update-crypto-policies --set DEFAULT:PQ`).

### Configuración de /etc/ssh/sshd_config

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-gcm@openssh.com
```

La configuración anterior es válida para **OpenSSH 9.9+**. Con versiones anteriores, `sshd` rechaza los nombres que desconoce:

```text
# OpenSSH 8.5 a 9.8
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
```

Eliminar los nombres no soportados por la versión instalada. Para exigir PQC, retirar los KEX clásicos. En SSH la selección también depende del orden de preferencias del cliente; configurar ambos extremos cuando sea posible. Mantener una sesión administrativa abierta durante los cambios.

```bash
ssh -V
ssh -Q kex
sudo sshd -t
sudo sshd -T | grep kexalgorithms
ssh -vv -o KexAlgorithms=mlkem768x25519-sha256 usuario@pqc.lab
```

En la salida de `ssh -vv`, revisar la línea `kex: algorithm:`.

### Claves y firmas PQC (OpenSSH 10.7+ en ambos extremos)

```bash
# Clave de usuario
ssh-keygen -t mldsa44-ed25519 -C "usuario@pqc.lab"
# Crear las claves de host que falten
sudo ssh-keygen -A
```

Si `sshd_config` declara líneas `HostKey`, añadir `HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key`. Durante la transición, conservar las claves Ed25519: los servidores anteriores a 10.6 no reconocen el nuevo algoritmo. Las claves creadas con 10.4/10.5 (`@openssh.com`) deben regenerarse. Desde 10.6 la opción `Compression` es además menos eficaz.


### 5. VPN e IPsec

### Requisitos mínimos

| Componente | Requisito |
|---|---|
| strongSwan | 6.0+ con ML-KEM (plugin `ml`, `botan`, `wolfssl` u `openssl` con AWS-LC). Recomendado 6.2.0 por correcciones de seguridad |
| Backend OpenSSL | strongSwan 6.0.2+ y OpenSSL 3.5+ |
| Autenticación ML-DSA | strongSwan 6.2.0+ con certificados ML-DSA; compuestos mediante el plugin `compsigs` (RFC 10073) |
| Protocolo | IKEv2 con intercambios adicionales RFC 9370 |
| Firewalls hardware | Firmware, licencias y soporte interoperable en ambos extremos |

Si se usa el paquete de la distribución, confirmar que incorpora los parches de seguridad de 6.1.0 y 6.2.0.

### Propuestas IKEv2

| Propuesta | Perfil |
|---|---|
| `aes256gcm16-prfsha384-ecp384-ke1_mlkem1024` | Alta seguridad |
| `aes256gcm16-prfsha384-ecp384-ke1_mlkem768` | Equilibrado |
| `aes256gcm16-prfsha384-x25519-ke1_mlkem768` | Alternativo |
| `aes128gcm16-prfsha256-ecp256-ke1_mlkem512` | Interoperabilidad |
| `aes256gcm16-prfsha384-ecp384` | Clásico transitorio |

### swanctl.conf

Fragmento dentro de una conexión existente (no es un fichero completo):

```text
version = 2
proposals = aes256gcm16-prfsha384-ecp384-ke1_mlkem1024,aes256gcm16-prfsha384-ecp384-ke1_mlkem768,aes256gcm16-prfsha384-ecp384
```

Dentro de la configuración de la CHILD_SA:

```text
esp_proposals = aes256gcm16
```

Para renovar las CHILD_SA con secreto perfecto hacia adelante también híbrido: `esp_proposals = aes256gcm16-ecp384-ke1_mlkem768`.


```bash
swanctl --version
swanctl --list-algs
swanctl --list-sas
```

Comprobar el intercambio adicional realmente ejecutado, no solo el algoritmo configurado. Evaluar autenticación PQC de forma independiente: ML-KEM solo cubre el intercambio de claves y ML-DSA requiere strongSwan 6.2.0+ en ambos extremos (o un equipo interoperable). Si `swanctl --list-sas` no muestra `KE1_ML_KEM_*`, la sesión ha caído a la propuesta clásica. Revisar Cisco, Fortinet, Palo Alto y Check Point por modelo y firmware. Estas propuestas son para IPsec/IKEv2, no para OpenVPN o WireGuard.

### 6. Certificados digitales PQC

Laboratorio con OpenSSL 3.5+:

```bash
umask 077
# Generar clave privada ML-DSA-65
openssl genpkey -algorithm ML-DSA-65 -out certificado.key
# Generar certificado autofirmado para hackingyseguridad.com
openssl req -new -x509 -key certificado.key -out certificado.crt \
  -days 365 -subj '/CN=hackingyseguridad.com' \
  -addext 'subjectAltName=DNS:hackingyseguridad.com,DNS:www.hackingyseguridad.com'
# Ver el contenido del certificado
openssl x509 -in certificado.crt -text -noout
```

Un certificado autofirmado no es una PKI fiable de producción.

- Comprobar soporte de firmas TLS, clientes, CA raíz e intermedias, HSM, revocación, renovación y tamaño de cadenas.
- Las CA públicas aún no emiten certificados ML-DSA para web: limitar estos certificados a laboratorio y PKI privada.
- No publicar claves privadas (`certificado.key`) en GitHub.

### 7. Coexistencia y políticas de seguridad



| Parámetro | Alta seguridad | Transición | Legado |
|---|---|---|---|
| KEX PQC | Obligatorio | Preferente | No disponible |
| KEX clásico aislado | No | Excepción controlada | Permitido temporalmente |
| TLS 1.3 | Obligatorio | Preferente | Según soporte |
| TLS 1.2 | No | Temporal | Temporal |
| AES-256 | Preferente | Preferente | Según soporte |
| Firmas PQC | Objetivo cuando interoperables | Piloto | No |
| Firmas RSA/ECC | Excepción temporal | Temporal | Temporal |
| Monitorización | Obligatoria | Obligatoria | Obligatoria |

No utilizar reintentos inseguros automáticos. Registrar excepciones con responsable y fecha de retirada. Un perfil con autenticación clásica no es íntegramente postcuántico.

### 8. Migración en una TELCO

1. Inventariar algoritmos, certificados, librerías, appliances y dependencias (CBOM).
2. Priorizar información de larga confidencialidad y activos críticos.
3. Actualizar bibliotecas, sistemas operativos y firmware.
4. Activar intercambios híbridos en pilotos y medir interoperabilidad.
5. Monitorizar negociaciones reales, CPU, latencia, MTU, fragmentación y errores de handshake.
6. Evolucionar PKI, HSM y firmas digitales.
7. Retirar mecanismos clásicos vulnerables cuando la interoperabilidad y la política lo permitan.

**Versiones objetivo antes de activar PQC:**

| Tecnología | Mínimo para KEX PQC | Mínimo para firmas PQC |
|---|---|---|
| OpenSSL (TLS) | 3.5 | 3.5 (PKI privada) |
| OpenSSH | 9.9 (ML-KEM); 9.0 (SNTRUP761) | 10.6 |
| strongSwan (IPsec) | 6.0 | 6.2.0 |
| Windows Server (IIS) | 2025 con KB5099536 | No dar por supuesto |

**Puntos de atención:**

- Las claves ML-KEM agrandan el *ClientHello*: probar WAF, balanceadores, inspección TLS y equipos intermedios.
- En IPsec, mantener la fragmentación IKEv2 activa.
- Preparar marcha atrás: conservar la configuración anterior y validar antes de recargar.
- Referencia de plazos: [NIST IR 8547](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) (octubre de 2026) declara obsoletos RSA y ECC después de 2030 y los prohíbe después de 2035.

| Activo | Prioridad propuesta |
|---|---|
| VPN corporativas e interconexión | Muy alta |
| Datos de larga confidencialidad | Muy alta |
| Bastiones SSH y administración de red | Muy alta |
| PKI corporativa | Muy alta |
| APIs, microservicios e interfaces de gestión | Alta |
| WAF, balanceadores y proxies inversos | Alta |
| Cloud y portales públicos | Alta |
| Equipamiento legado | Según criticidad |


### 9. Referencias:

- [Cifrados recomendados](https://github.com/hackingyseguridad/cifrados)
- [Certificados digitales](https://github.com/hackingyseguridad/certificado)
- [OpenSSL](https://openssl-library.org/)
- [OpenSSH: Post-Quantum Cryptography](https://www.openssh.org/pq.html)
- [OpenSSH: notas de versión](https://www.openssh.org/releasenotes.html)
- [OpenSSH 10.6: notas de la versión](https://www.openssh.org/txt/release-10.6)
- [strongSwan 6.0: novedades](https://docs.strongswan.org/docs/6.0/news/whatsNew.html)
- [strongSwan: novedades de la versión actual](https://docs.strongswan.org/docs/latest/news/whatsNew.html)
- [RFC 10024: híbridos ML-KEM en TLS 1.3](https://www.rfc-editor.org/rfc/rfc10024.html)
- [RFC 10042: híbridos ML-KEM en SSH](https://www.rfc-editor.org/rfc/rfc10042.html)
- [RFC 9370: Multiple Key Exchanges in IKEv2](https://www.rfc-editor.org/rfc/rfc9370.html)
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547: transición a PQC](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
- [Nginx SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)
- [Apache mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)
- [Microsoft Schannel](https://learn.microsoft.com/en-us/windows-server/security/tls/tls-ssl-schannel-ssp-overview)
- [Microsoft: grupos TLS admitidos en Windows](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later)



# 
https://www.hackingyseguridad.com/
#


