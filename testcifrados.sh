#!/bin/bash

# Lee un fichero ip.txt con ip o fqdn 
# chquea el cifrado Postcuantico PQC en el puerto 443
# hackingyseguridad 2026


PORT=443
OPENSSL=openssl
TOTAL=0
SI=0
NO=0
ERR=0

while read IP
do
    [ -z "$IP" ] && continue

    TOTAL=`expr $TOTAL + 1`

    R=`timeout 5 $OPENSSL s_client \
        -connect "$IP:$PORT" \
        -tls1_3 \
        -groups X25519MLKEM768 \
        -brief </dev/null 2>&1`

    if echo "$R" | grep -q "X25519MLKEM768" &&
       echo "$R" | grep -q "CONNECTION ESTABLISHED"
    then
        printf "\033[32m%-18s SI  -> X25519MLKEM768\033[0m\n" "$IP"
        SI=`expr $SI + 1`
    else
        R=`timeout 5 $OPENSSL s_client \
            -connect "$IP:$PORT" \
            -brief </dev/null 2>&1`

        if echo "$R" | grep -q "CONNECTION ESTABLISHED"
        then
            G=`echo "$R" | grep -E "Negotiated TLS1.3 group:|Peer Temp Key:|Server Temp Key:" | head -1 | cut -d: -f2-`

            C=`echo "$R" | grep "Ciphersuite:" | head -1 | cut -d: -f2-`

            [ -z "$G" ] && G="Grupo desconocido"

            printf "\033[31m%-18s NO  -> %s | %s\033[0m\n" "$IP" "$G" "$C"

            NO=`expr $NO + 1`
        else
            printf "\033[33m%-18s ERR -> Sin conexion TLS\033[0m\n" "$IP"
            ERR=`expr $ERR + 1`
        fi
    fi

done < ip.txt

echo "------------------------------------------------"
echo "Total activos : $TOTAL"
echo "SI  (PQC)     : $SI"
echo "NO  (clasico) : $NO"
echo "ERR (sin dato): $ERR"

