#include "../include/storage.h"
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

extern int sock_fd;
extern void handle_shutdown(int sig);
extern int create_socket(void);
extern void accept_loop(void);

int main(void) {
  signal(SIGINT, handle_shutdown);
  signal(SIGTERM, handle_shutdown);

  struct sockaddr_un my_addr;
  sock_fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (sock_fd == -1) {
    perror("socket");
    exit(EXIT_FAILURE);
  }

  memset(&my_addr, 0, sizeof(my_addr));
  my_addr.sun_family = AF_UNIX;
  strncpy(my_addr.sun_path, "/tmp/bw_vault.sock", sizeof(my_addr.sun_path) - 1);

  unlink("/tmp/bw_vault.sock");
  if (bind(sock_fd, (struct sockaddr *)&my_addr, sizeof(my_addr)) == -1) {
    perror("bind");
    exit(EXIT_FAILURE);
  }

  if (listen(sock_fd, 50) == -1) {
    perror("listen");
    exit(EXIT_FAILURE);
  }

  printf("Vault Daemon Listening on: /tmp/bw_vault.sock\n");

  while (1) {
    struct sockaddr_un peer_addr;
    socklen_t peer_addr_size = sizeof(peer_addr);
    int cfd = accept(sock_fd, (struct sockaddr *)&peer_addr, &peer_addr_size);
    if (cfd == -1) {
      perror("accept");
      continue;
    }

    extern void *handle_client(void *arg);
    int *arg = malloc(sizeof(int));
    *arg = cfd;
    handle_client(arg);
  }

  return 0;
}
