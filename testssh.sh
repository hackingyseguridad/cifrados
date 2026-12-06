#!/bin/bash
#  Comprueba intercambio de claves PQC en servidores SSH
# Uso: bash pqcssh.sh [fichero_ips]
# Solo muestra los IP:puerto que responden SSH

PORTS="22 2222"
SSH=ssh
T=5
LISTA=${1-ip.txt}
SI=0
NO=0

[ -f "$LISTA" ] || { echo "No existe $LISTA"; exit 1; }

while read IP RESTO || [ -n "$IP" ]
do
    IP=`echo "$IP" | tr -d '\015'`
    case "$IP" in
        ""|\#*) continue ;;
    esac

    for P in $PORTS
    do
        # No inicia sesion: solo negocia y lee la propuesta del servidor
        R=`$SSH -vv -F /dev/null -p $P \
            -o BatchMode=yes -o ConnectTimeout=$T \
            -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o PreferredAuthentications=none \
            "audit@$IP" exit </dev/null 2>&1 | tr -d '\015'`

        K=`echo "$R" | sed -n '/peer server KEXINIT proposal/,$p' |
            sed -n 's/^debug2: KEX algorithms: //p' | head -n 1`
        [ -z "$K" ] && continue

        # Algoritmos hibridos PQC anunciados
        PQ=`echo "$K" | tr ',' '\012' | egrep 'mlkem|sntrup' | tr '\012' ' '`

        if [ -n "$PQ" ]
        then
            printf '\033[32m%-22s SI  %s\033[0m\n' "$IP:$P" "$PQ"
            SI=`expr $SI + 1`
        else
            printf '\033[31m%-22s NO  %s\033[0m\n' "$IP:$P" "`echo "$K" | cut -d, -f1`"
            NO=`expr $NO + 1`
        fi
    done
done < "$LISTA"

echo "------------------------------------------------"
echo "Responden     : `expr $SI + $NO`"
echo "SI  (PQC)     : $SI"
echo "NO  (clasico) : $NO"
