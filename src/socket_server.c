#include "../include/storage.h"
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define MY_SOCK_PATH "/tmp/bw_vault.sock"

int sock_fd;
int vault_unlocked = 0;

void handle_shutdown(int sig) {
  (void)sig;
  printf("\nShutting Down...\n");
  pthread_mutex_lock(&vault_mutex);
  storage_shutdown();
  pthread_mutex_unlock(&vault_mutex);
  close(sock_fd);
  unlink(MY_SOCK_PATH);
  exit(EXIT_SUCCESS);
}

void *handle_client(void *arg) {
  int cfd = *((int *)arg);
  free(arg);

  unsigned char buffer[1024];
  explicit_bzero(buffer, sizeof(buffer));
  ssize_t num_bytes = read(cfd, buffer, sizeof(buffer));
  if (num_bytes <= 0) {
    close(cfd);
    return NULL;
  }

  uint8_t command = buffer[0];
  char *response = "Unknown Error";

  pthread_mutex_lock(&vault_mutex);

  if (command == CMD_UNLOCK) {
    if (vault_unlocked) {
      response = "Error: Already Unlocked";
    } else {
      if (storage_init(buffer + 1) == 0) {
        vault_unlocked = 1;
        response = "Success: Vault Unlocked";
      } else {
        response = "Error: Invalid Master Key";
      }
    }
  } else if (command == CMD_STORE) {
    if (!vault_unlocked) {
      response = "Error: Vault Locked";
    } else {
      if ((size_t)num_bytes >= (1 + sizeof(SecretRecord))) {
        if (storage_store((SecretRecord *)(buffer + 1)) == 0) {
          response = "Success: Record Stored";
        } else {
          response = "Error: Store Failed";
        }
      } else {
        response = "Error: Invalid Data Size";
      }
    }
  } else if (command == CMD_SYNC) {
    if (!vault_unlocked) {
      response = "Error: Vault Locked";
    } else {
      if (storage_sync() == 0) {
        response = "Success: Sync Complete";
      } else {
        response = "Error: Sync Failed";
      }
    }
  }

  pthread_mutex_unlock(&vault_mutex);

  send(cfd, response, strlen(response), 0);
  explicit_bzero(buffer, sizeof(buffer));
  close(cfd);
  return NULL;
}
