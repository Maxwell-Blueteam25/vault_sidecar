#include <openssl/aes.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/macros.h>
#include <openssl/rand.h>
#include <openssl/types.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>

#define KEY_SIZE 32
#define NONCE_SIZE 12
#define TAG_SIZE 16
#define MAX_PLAINTEXT_SIZE 4096

typedef struct {
  unsigned char key[KEY_SIZE];
  size_t key_len;
} MasterKey;

static MasterKey master_key = {0};

int crypto_init(const unsigned char *key, size_t key_len) {
  if (key_len != KEY_SIZE) {
    return -1;
  }
  if (mlock(&master_key, sizeof(MasterKey)) != 0)
    return 1;
  memcpy(master_key.key, key, KEY_SIZE);
  master_key.key_len = KEY_SIZE;
  return 0;
}

int crypto_encrypt(const unsigned char *plaintext, size_t plaintext_len,
                   unsigned char *ciphertext, size_t *ciphertext_len,
                   unsigned char *nonce, unsigned char *tag) {
  if (plaintext_len > MAX_PLAINTEXT_SIZE)
    return -1;
  if (!RAND_bytes(nonce, NONCE_SIZE))
    return -1;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return -1;

  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, master_key.key, nonce) !=
      1) {
    EVP_CIPHER_CTX_free(ctx);
    return -1;
  }

  int len;
  if (EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, (int)plaintext_len) !=
      1) {
    EVP_CIPHER_CTX_free(ctx);
    return -1;
  }
  *ciphertext_len = len;

  if (EVP_EncryptFinal_ex(ctx, ciphertext + len, &len) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    return -1;
  }
  *ciphertext_len += len;

  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    return -1;
  }

  EVP_CIPHER_CTX_free(ctx);
  return 0;
}

int crypto_decrypt(const unsigned char *ciphertext, size_t ciphertext_len,
                   const unsigned char *nonce, const unsigned char *tag,
                   unsigned char *plaintext, size_t *plaintext_len) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx)
    return -1;

  if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, master_key.key, nonce) !=
      1) {
    EVP_CIPHER_CTX_free(ctx);
    return -1;
  }

  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE, (void *)tag) !=
      1) {
    EVP_CIPHER_CTX_free(ctx);
    return -1;
  }

  int len;
  if (EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext,
                        (int)ciphertext_len) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    return -1;
  }
  *plaintext_len = len;

  if (EVP_DecryptFinal_ex(ctx, plaintext + len, &len) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    return -1;
  }
  *plaintext_len += len;

  EVP_CIPHER_CTX_free(ctx);
  return 0;
}

void crypto_clean(void) {
  explicit_bzero(master_key.key, KEY_SIZE);
  munlock(&master_key, sizeof(MasterKey));
}
