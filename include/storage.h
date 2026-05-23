#ifndef STORAGE_H
#define STORAGE_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <pthread.h>

#define VAULT_FILE_PATH "secrets.dat"
#define VAULT_MAGIC 0x5641554C
#define VAULT_VERSION_1 1
#define CURRENT_VERSION VAULT_VERSION_1

#define NONCE_SIZE 12
#define TAG_SIZE 16

#define CMD_UNLOCK 0x01
#define CMD_STORE  0x02
#define CMD_SYNC   0x03
#define CMD_DELETE 0x04

#define MAX_API_KEY_LEN 128
#define MAX_API_URL_LEN 256
#define MAX_ORG_ID_LEN 64

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t record_count;
  uint8_t nonce[NONCE_SIZE];
  uint8_t tag[TAG_SIZE];
} VaultHeader;

typedef struct {
  char organization_id[MAX_ORG_ID_LEN];
  char api_key[MAX_API_KEY_LEN];
  char api_url[MAX_API_URL_LEN];
  uint64_t created_at;
  uint8_t is_active;
} SecretRecord;

typedef struct {
  SecretRecord *records;
  size_t records_count;
  size_t records_capacity;
} VaultContext;

extern pthread_mutex_t vault_mutex;

int storage_init(const unsigned char *key);
int storage_store(SecretRecord *new_record);
int storage_sync(void);
int storage_delete(SecretRecord secret);
void storage_shutdown(void);

#endif
