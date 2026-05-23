#!/bin/bash
# Test 2: Full Flow (Unlock + Store + Sync)
# Requires the daemon to be running and locked.

SOCKET="/tmp/bw_vault.sock"
PASS="my_32_byte_very_secure_password_!" # Exactly 32 bytes

echo "--- Unlocking Vault ---"
# CMD_UNLOCK (0x01) + 32 byte key
printf "\x01$PASS" | nc -U $SOCKET
echo -e "\n"

echo "--- Storing a Secret ---"
# CMD_STORE (0x02) + SecretRecord (457 bytes)
# We'll construct a dummy record using printf padding
CMD="\x02"
ORG=$(printf 'org_id_1%.s' {1..8})      # 64 bytes
KEY=$(printf 'api_key_1%.s' {1..16})    # 128 bytes
URL=$(printf 'api_url_1%.s' {1..32})    # 256 bytes
TIME="\x00\x00\x00\x00\x00\x00\x00\x01" # 8 bytes (uint64_t)
ACTIVE="\x01"                           # 1 byte

echo -e "${CMD}${ORG}${KEY}${URL}${TIME}${ACTIVE}" | nc -U $SOCKET
echo -e "\n"

echo "--- Syncing to Disk ---"
printf "\x03" | nc -U $SOCKET
echo -e "\n"
