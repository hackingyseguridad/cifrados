# Criptografía postcuántica (PQC): configuración, compatibilidad y migración

> Guía técnica de seguridad para HTTPS/TLS, SSH, VPN e IPsec en arquitecturas TELCO.

**Fecha de referencia:** 10 de diciembre de 2026 · **Estado:** guía de transición y laboratorio.

## Índice

- [1. Objetivos](#1-objetivos)
- [2. Algoritmos recomendados](#2-algoritmos-recomendados)
- [3. HTTPS/TLS](#3-httpstls)
- [4. SSH](#4-ssh)
- [5. VPN e IPsec](#5-vpn-e-ipsec)
- [6. Certificados digitales PQC](#6-certificados-digitales-pqc)
- [7. Coexistencia y políticas de seguridad](#7-coexistencia-y-políticas-de-seguridad)
- [8. Migración en una TELCO](#8-migración-en-una-telco)
- [9. Demostraciones](#9-demostraciones)
- [10. Referencias](#10-referencias)

## 1. Objetivos

Desplegar criptografía postcuántica (PQC) progresivamente, manteniendo la interoperabilidad y la continuidad de los servicios. Identificar versiones mínimas, configurar mecanismos híbridos, comprobar la negociación efectiva y planificar la evolución de la PKI.

La amenaza *Harvest Now, Decrypt Later* justifica priorizar comunicaciones cuya confidencialidad deba mantenerse durante años. No existe una fecha demostrada para la ruptura cuántica de RSA o ECC.

## 2. Algoritmos recomendados

| Algoritmo clásico | Evolución recomendada | Función |
|---|---|---|
| RSA-2048 / RSA-4096 | ML-KEM | Establecimiento de claves |
| DH / DHE | ML-KEM o híbrido | Establecimiento de claves |
| ECDH / ECDHE | ML-KEM o híbrido | Establecimiento de claves |
| RSA, ECDSA, DSA | ML-DSA / SLH-DSA | Firma digital |
| Ed25519 / Ed448 | ML-DSA / SLH-DSA | Firma digital |
| AES-256 | Mantener | Cifrado simétrico |
| ChaCha20 | Mantener | Cifrado simétrico |
| SHA-256 / SHA-384 / SHA-512 | Mantener según política | Hash |

| Familia | Parámetros | Categorías NIST |
|---|---|---|
| ML-KEM (FIPS 203) | 512 / 768 / 1024 | 1 / 3 / 5 |
| ML-DSA (FIPS 204) | 44 / 65 / 87 | 2 / 3 / 5 |
| SLH-DSA (FIPS 205) | 128 / 192 / 256, variantes SHA2 y SHAKE | 1 / 3 / 5 |

```mermaid
flowchart TD
 A[Establecimiento de claves: X25519 + ML-KEM-768] --> B[Autenticación: firma clásica o ML-DSA]
 B --> C[Cifrado simétrico: AES-GCM o ChaCha20-Poly1305]
```

El intercambio híbrido protege el secreto compartido mediante componentes clásicos y PQC. No implica autenticación postcuántica. ML-KEM no sustituye al cifrado simétrico.

## 3. HTTPS/TLS

### Requisitos mínimos

| Componente | Requisito de referencia |
|---|---|
| OpenSSL | 3.5+ para soporte nativo de ML-KEM y ML-DSA; X25519MLKEM768 preferente por defecto |
| Nginx | Versión mantenida con ssl_conf_command (1.19.4+) y biblioteca TLS compatible |
| Apache | 2.4.8+ para SSLOpenSSLConfCmd; utilizar una versión mantenida con OpenSSL 3.5+ |
| IIS | Schannel y compilación de Windows con soporte TLS ML-KEM; verificar documentación y política efectiva |
| Clientes | Biblioteca TLS compatible con los grupos negociados |
| Protocolo | TLS 1.3 |

Las versiones históricas de las directivas no son recomendaciones de instalación. Verificar el binario, la biblioteca enlazada y las actualizaciones del fabricante. IIS no utiliza OpenSSL como backend TLS habitual.

### Combinaciones objetivo

En TLS 1.3 la suite simétrica, el grupo de intercambio y la firma se negocian independientemente. Las siguientes combinaciones son objetivos de interoperabilidad, no garantías de soporte efectivo.

| Cipher Suite | Grupo híbrido | Firma objetivo |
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

Preferir AES-256-GCM y X25519MLKEM768 como perfil inicial. AES-128 y CCM pueden reservarse para necesidades de interoperabilidad; no todos los clientes soportan CCM. Las categorías de seguridad de cada componente no se suman.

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

## 4. SSH

| OpenSSH | Funcionalidad de referencia |
|---|---|
| 9.0+ | SNTRUP761 híbrido preferente por defecto |
| 9.9+ | Soporte ML-KEM-768 híbrido |
| 10.0+ | ML-KEM híbrido preferente por defecto |
| 10.1+ | Advertencia del cliente ante intercambio no PQC |

| KexAlgorithms | Uso |
|---|---|
| `mlkem768x25519-sha256` | Preferente |
| `sntrup761x25519-sha512` | Híbrido alternativo |
| `sntrup761x25519-sha512@openssh.com` | Variante compatible |
| `curve25519-sha256` | Clásico transitorio |

### Configuración de /etc/ssh/sshd_config

```text
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-gcm@openssh.com
```

Eliminar los nombres no soportados por la versión instalada. Para exigir PQC, retirar los KEX clásicos. En SSH la selección también depende del orden de preferencias del cliente; configurar ambos extremos cuando sea posible. Mantener una sesión administrativa abierta durante los cambios.

```bash
ssh -V
ssh -Q kex
sudo sshd -t
sudo sshd -T | grep kexalgorithms
ssh -vv -o KexAlgorithms=mlkem768x25519-sha256 usuario@pqc.lab
```

No asumir que OpenSSH 10.7 genera certificados o claves de host PQC automáticamente. Verificar soporte de firmas de host y usuario por separado. Un KEX híbrido no convierte una firma Ed25519 en postcuántica.

## 5. VPN e IPsec

### Requisitos mínimos

| Componente | Requisito |
|---|---|
| strongSwan | 6.0+ con plugin ML-KEM compatible |
| Backend OpenSSL | strongSwan 6.0.2+ y OpenSSL 3.5+ |
| Protocolo | IKEv2 con intercambios adicionales RFC 9370 |
| Firewalls hardware | Firmware, licencias y soporte interoperable en ambos extremos |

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

Esta propuesta ESP no exige un intercambio independiente para cada renovación CHILD_SA. Si se requiere PFS híbrida en renovaciones, evaluar `aes256gcm16-ecp384-ke1_mlkem768` y verificar su soporte en ambos extremos. La primera CHILD_SA deriva del intercambio IKE inicial.

```bash
swanctl --version
swanctl --list-algs
swanctl --list-sas
```

Comprobar el intercambio adicional realmente ejecutado, no solo el algoritmo configurado. Evaluar autenticación PQC de forma independiente; no se presupone disponible en la versión mínima indicada. Revisar Cisco, Fortinet, Palo Alto y Check Point por modelo y firmware. Estas propuestas son para IPsec/IKEv2, no para OpenVPN o WireGuard.

## 6. Certificados digitales PQC

Laboratorio con OpenSSL 3.5+:

```bash
umask 077
openssl genpkey -algorithm ML-DSA-65 -out servidor.key
openssl req -new -x509 -key servidor.key -out servidor.crt \
  -days 365 -subj '/CN=pqc.lab' \
  -addext 'subjectAltName=DNS:pqc.lab'
openssl x509 -in servidor.crt -text -noout
```

Un certificado autofirmado no es una PKI de producción. Comprobar soporte de firmas TLS, clientes, CA raíz e intermedias, HSM, revocación, renovación y tamaño de cadenas. No publicar claves privadas en GitHub. Utilizar certificados clásicos durante la transición si la interoperabilidad de ML-DSA no está garantizada.

## 7. Coexistencia y políticas de seguridad

```mermaid
flowchart TD
 A[Negociación TLS / SSH / IKEv2] --> B{Intercambio PQC disponible?}
 B -->|Sí| C[Intercambio híbrido]
 B -->|No| D{Política permite clásico?}
 D -->|Sí| E[Clásico seguro y excepción registrada]
 D -->|No| F[Rechazar conexión]
 C --> G[Monitorización]
 E --> G
 F --> G
```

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

## 8. Migración en una TELCO

1. Inventariar algoritmos, certificados, librerías, appliances y dependencias (CBOM).
2. Priorizar información de larga confidencialidad y activos críticos.
3. Actualizar bibliotecas, sistemas operativos y firmware.
4. Activar intercambios híbridos en pilotos y medir interoperabilidad.
5. Monitorizar negociaciones reales, CPU, latencia, MTU, fragmentación y errores de handshake.
6. Evolucionar PKI, HSM y firmas digitales.
7. Retirar mecanismos clásicos vulnerables cuando la interoperabilidad y la política lo permitan.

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

## 9. Demostraciones

| Demo | Objetivo |
|---|---|
| TLS | Negociar X25519MLKEM768 y comparar con X25519 |
| SSH | Comparar KEX clásico e híbrido mediante salida verbose |
| PKI | Generar e inspeccionar un certificado ML-DSA-65 |
| Coexistencia | Validar clientes modernos y antiguos; probar rechazo en perfil estricto |
| IPsec | Establecer túnel entre dos VMs strongSwan y verificar IKE y renovaciones |

### Propuesta de charla (60 minutos)

| Bloque | Minutos |
|---|---:|
| Contexto y algoritmos | 10 |
| HTTPS/TLS | 10 |
| SSH | 10 |
| VPN/IPsec | 10 |
| PKI | 5 |
| Coexistencia | 5 |
| Demostraciones y recomendaciones | 10 |

## 10. Referencias

- [Cifrados recomendados](https://github.com/hackingyseguridad/cifrados)
- [Certificados digitales](https://github.com/hackingyseguridad/certificado)
- [OpenSSL](https://openssl-library.org/)
- [OpenSSH: Post-Quantum Cryptography](https://www.openssh.org/pq.html)
- [OpenSSH: notas de versión](https://www.openssh.org/releasenotes.html)
- [strongSwan 6.0: novedades](https://docs.strongswan.org/docs/6.0/news/whatsNew.html)
- [RFC 9370: Multiple Key Exchanges in IKEv2](https://www.rfc-editor.org/rfc/rfc9370.html)
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- [Nginx SSL module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html)
- [Apache mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)
- [Microsoft Schannel](https://learn.microsoft.com/en-us/windows-server/security/tls/tls-ssl-schannel-ssp-overview)

> [!IMPORTANT]
> Documento de referencia basado en los requisitos y ejemplos de la charla. Las versiones y configuraciones no se han revalidado contra las últimas publicaciones de cada fabricante ni ejecutado en laboratorio para esta edición. Validar sintaxis, soporte efectivo, interoperabilidad y políticas antes de producción. Realizar pruebas únicamente sobre activos autorizados.
