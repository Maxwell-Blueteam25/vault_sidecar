#!/bin/bash
# Test 1: Locked State Enforcement
# Verifies that the daemon rejects commands before being unlocked.

SOCKET="/tmp/bw_vault.sock"

if [ ! -S "$SOCKET" ]; then
    echo "Error: Daemon is not running or socket not found."
    exit 1
fi

echo "--- Testing STORE while LOCKED ---"
# Sending CMD_STORE (0x02) + some dummy data
printf "\x02dummy_data" | nc -U $SOCKET
echo -e "\n"

echo "--- Testing SYNC while LOCKED ---"
# Sending CMD_SYNC (0x03)
printf "\x03" | nc -U $SOCKET
echo -e "\n"
