#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>

#define KEY_SIZE 32

int crypto_init(const unsigned char *key, size_t key_len);
int crypto_encrypt(const unsigned char *plaintext, size_t plaintext_len,
                   unsigned char *ciphertext, size_t *ciphertext_len,
                   unsigned char *nonce, unsigned char *tag);
int crypto_decrypt(const unsigned char *ciphertext, size_t ciphertext_len,
                   const unsigned char *nonce, const unsigned char *tag,
                   unsigned char *plaintext, size_t *plaintext_len);
void crypto_clean(void);

typedef struct MasterKey {
  unsigned char key[KEY_SIZE];
  size_t key_len;
} MasterKey;

#endif
