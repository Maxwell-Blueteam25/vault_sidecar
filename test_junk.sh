#!/bin/bash
# Test 3: Junk Data & Resilience
# Sends random binary data to see if the daemon crashes.

SOCKET="/tmp/bw_vault.sock"

echo "--- Sending Random Bytes (Fuzzing) ---"
for i in {1..5}
do
    echo "Fuzzing attempt $i..."
    head -c 512 /dev/urandom | nc -U $SOCKET
    sleep 0.5
done

echo -e "\n--- Sending Large Payload ---"
head -c 2048 /dev/urandom | nc -U $SOCKET

echo -e "\n--- Checking if Daemon is still alive ---"
if printf "\x01" | nc -U $SOCKET | grep -q "Error"; then
    echo "Result: Daemon survived and responded with expected Error (Key size mismatch/Invalid Key)."
else
    echo "Result: Daemon might have crashed or behaved unexpectedly."
fi
