#include "../include/storage.h"
#include "../include/crypto.h"
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>

VaultContext vault = {NULL, 0, 0};
VaultHeader vault_header_buf[1];
pthread_mutex_t vault_mutex = PTHREAD_MUTEX_INITIALIZER;

int storage_init(const unsigned char *key) {
  if (crypto_init(key, KEY_SIZE) != 0) {
    return 1;
  }

  FILE *file = fopen(VAULT_FILE_PATH, "rb");
  if (file == NULL) {
    file = fopen(VAULT_FILE_PATH, "wb");
    if (file == NULL) {
      perror("fopen");
      return 1;
    }

    VaultHeader vault_header = {VAULT_MAGIC, VAULT_VERSION_1, 0, {0}, {0}};
    fseek(file, 0, SEEK_SET);
    fwrite(&vault_header, sizeof(VaultHeader), 1, file);
    fclose(file);
    
    memcpy(vault_header_buf, &vault_header, sizeof(VaultHeader));
  } else {
    fseek(file, 0, SEEK_SET);
    size_t bytes_read = fread(vault_header_buf, sizeof(VaultHeader), 1, file);
    if (bytes_read < 1) {
      perror("fread header");
      fclose(file);
      return 1;
    }

    if (vault_header_buf[0].magic != VAULT_MAGIC ||
        vault_header_buf[0].version != VAULT_VERSION_1) {
      fprintf(stderr, "invalid vault format\n");
      fclose(file);
      return 1;
    }

    if (vault_header_buf[0].record_count > 0) {
      vault.records = (SecretRecord *)malloc(sizeof(SecretRecord) *
                                             vault_header_buf[0].record_count);
      if (vault.records == NULL) {
        perror("malloc records");
        fclose(file);
        return 1;
      }
      mlock(vault.records, sizeof(SecretRecord) * vault_header_buf[0].record_count);
      vault.records_capacity = vault_header_buf[0].record_count;
      vault.records_count = vault_header_buf[0].record_count;

      fseek(file, 0, SEEK_END);
      long file_bytes = ftell(file);
      size_t ciphertext_len = file_bytes - sizeof(VaultHeader);
      fseek(file, sizeof(VaultHeader), SEEK_SET);

      unsigned char *ciphertext_buffer = (unsigned char *)malloc(ciphertext_len);
      if (ciphertext_buffer == NULL) {
        perror("malloc ciphertext");
        free(vault.records);
        fclose(file);
        return 1;
      }

      bytes_read = fread(ciphertext_buffer, 1, ciphertext_len, file);
      fclose(file);

      size_t bytes_decrypted = 0;
      if (crypto_decrypt(ciphertext_buffer, ciphertext_len,
                         vault_header_buf[0].nonce, vault_header_buf[0].tag,
                         (unsigned char *)vault.records,
                         &bytes_decrypted) != 0) {
        fprintf(stderr, "decryption failed\n");
        explicit_bzero(ciphertext_buffer, ciphertext_len);
        free(ciphertext_buffer);
        return 1;
      }
      explicit_bzero(ciphertext_buffer, ciphertext_len);
      free(ciphertext_buffer);
    } else {
      fclose(file);
    }
  }

  return 0;
}

int storage_store(SecretRecord *new_record) {
  if (vault.records_count >= vault.records_capacity) {
    size_t new_records_capacity =
        (vault.records_capacity == 0) ? 4 : vault.records_capacity * 2;
    if (vault.records != NULL)
        munlock(vault.records, vault.records_capacity * sizeof(SecretRecord));
    
    SecretRecord *new_ptr = realloc(vault.records, sizeof(SecretRecord) * new_records_capacity);
    if (new_ptr == NULL) {
      perror("realloc");
      return 1;
    }
    vault.records = new_ptr;
    vault.records_capacity = new_records_capacity;
    mlock(vault.records, vault.records_capacity * sizeof(SecretRecord));
  }
  memcpy(&vault.records[vault.records_count], new_record, sizeof(SecretRecord));
  vault.records_count++;
  vault_header_buf[0].record_count = vault.records_count;

  return 0;
}

int storage_sync(void) {
  if (vault.records_count == 0) return 0;

  unsigned char *ciphertext;
  size_t ciphertext_len = 0;
  unsigned char new_nonce[NONCE_SIZE];
  unsigned char new_tag[TAG_SIZE];

  if (crypto_encrypt((unsigned char *)vault.records,
                     sizeof(SecretRecord) * vault.records_count, NULL,
                     &ciphertext_len, new_nonce, new_tag) != 0) {
    return 1;
  }

  ciphertext = (unsigned char *)malloc(ciphertext_len);
  if (ciphertext == NULL) return 1;

  if (crypto_encrypt((unsigned char *)vault.records,
                     sizeof(SecretRecord) * vault.records_count, ciphertext,
                     &ciphertext_len, new_nonce, new_tag) != 0) {
    free(ciphertext);
    return 1;
  }

  memcpy(vault_header_buf[0].nonce, new_nonce, NONCE_SIZE);
  memcpy(vault_header_buf[0].tag, new_tag, TAG_SIZE);

  FILE *tempFile = fopen("./secrets.dat.tmp", "wb");
  if (tempFile == NULL) {
    free(ciphertext);
    return 1;
  }

  fwrite(vault_header_buf, sizeof(VaultHeader), 1, tempFile);
  fwrite(ciphertext, 1, ciphertext_len, tempFile);

  int fd = fileno(tempFile);
  fsync(fd);
  fclose(tempFile);
  rename("./secrets.dat.tmp", VAULT_FILE_PATH);

  explicit_bzero(ciphertext, ciphertext_len);
  free(ciphertext);

  return 0;
}

int storage_delete(SecretRecord secret) {
  for (size_t i = 0; i < vault.records_count; i++) {
    SecretRecord *current = &vault.records[i];

    if (strcmp(current->organization_id, secret.organization_id) == 0 &&
        strcmp(current->api_url, secret.api_url) == 0 &&
        current->created_at == secret.created_at) {
      
      for (size_t j = i; j < vault.records_count - 1; j++) {
        vault.records[j] = vault.records[j + 1];
      }
      vault.records_count--;
      vault_header_buf[0].record_count = vault.records_count;
      storage_sync();
      return 0;
    }
  }
  return 1;
}

void storage_shutdown(void) {
  storage_sync();
  if (vault.records != NULL) {
    explicit_bzero(vault.records, sizeof(SecretRecord) * vault.records_capacity);
    munlock(vault.records, sizeof(SecretRecord) * vault.records_capacity);
    free(vault.records);
    vault.records = NULL;
  }
  crypto_clean();
}
