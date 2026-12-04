#!/bin/bash

# Lee un fichero ip.txt con ip o fqdn 
# chquea el cifrado Postcuantico PQC en el puerto 443
# hackingyseguridad 2026
# Comprueba X25519MLKEM768 en varios puertos TLS
# Uso: bash testcifrados.sh [fichero_ips]
# Solo muestra los IP:puerto que completan el handshake TLS

PORTS="443 8443 10443"
OPENSSL=openssl
T=5
LISTA=${1-ip.txt}
SI=0
NO=0

[ -f "$LISTA" ] || { echo "No existe $LISTA"; exit 1; }

# Sin soporte PQC local, todo saldria como NO
$OPENSSL list -kem-algorithms 2>/dev/null | grep MLKEM768 >/dev/null ||
    echo "AVISO: este openssl no soporta ML-KEM (requiere 3.5+), el resultado PQC no es valido"

TO=
type timeout >/dev/null 2>&1 && TO=1

# s_client con limite de tiempo, con o sin el comando timeout
tls() {
    if [ -n "$TO" ]; then
        timeout $T $OPENSSL s_client "$@" </dev/null 2>&1
    else
        $OPENSSL s_client "$@" </dev/null 2>&1 &
        PID=$!
        ( sleep $T; kill $PID ) >/dev/null 2>&1 &
        VIG=$!
        wait $PID 2>/dev/null
        kill $VIG 2>/dev/null
    fi
}

while read IP RESTO || [ -n "$IP" ]
do
    IP=`echo "$IP" | tr -d '\015'`
    case "$IP" in
        ""|\#*) continue ;;
    esac

    for P in $PORTS
    do
        # 1) Responde TLS?
        R=`tls -connect "$IP:$P"`
        C=`echo "$R" | sed -n 's/.*Cipher is //p' | head -n 1`
        case "$C" in
            ""|*NONE*) continue ;;
        esac

        # 2) Acepta el grupo hibrido PQC?
        Q=`tls -connect "$IP:$P" -tls1_3 -groups X25519MLKEM768`
        case "$Q" in
            *"group: X25519MLKEM768"*)
                printf '\033[32m%-22s SI  X25519MLKEM768\033[0m\n' "$IP:$P"
                SI=`expr $SI + 1`
                ;;
            *)
                G=`echo "$R" | sed -n -e 's/.*Temp Key: //p' -e 's/.*TLS1.3 group: //p' | head -n 1`
                printf '\033[31m%-22s NO  %s | %s\033[0m\n' "$IP:$P" "${G:-grupo desconocido}" "$C"
                NO=`expr $NO + 1`
                ;;
        esac
    done
done < "$LISTA"

echo "------------------------------------------------"
echo "Responden     : `expr $SI + $NO`"
echo "SI  (PQC)     : $SI"
echo "NO  (clasico) : $NO"
