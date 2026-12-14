#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef AUTOREVERSE_REPO_DIR
#error "AUTOREVERSE_REPO_DIR must be defined at compile time"
#endif

int main(int argc, char *argv[]) {
    const char *home = getenv("HOME");
    const char *old_path = getenv("PATH");
    char new_path[8192];

    if (home != NULL) {
        snprintf(
            new_path,
            sizeof(new_path),
            "%s/.nvm/versions/node/v24.19.0/bin:%s/.local/bin:%s",
            home,
            home,
            old_path ? old_path : "/usr/local/bin:/usr/bin:/bin"
        );
        setenv("PATH", new_path, 1);
    }

    if (chdir(AUTOREVERSE_REPO_DIR) != 0) {
        perror("AutoReverse: failed to chdir to repo");
        return 1;
    }

    char electron_bin[4096];
    snprintf(electron_bin, sizeof(electron_bin), "%s/node_modules/.bin/electron", AUTOREVERSE_REPO_DIR);

    char **exec_argv = (char **)calloc((size_t)argc + 2, sizeof(char *));
    if (!exec_argv) {
        perror("AutoReverse: calloc failed");
        return 1;
    }
    exec_argv[0] = electron_bin;
    exec_argv[1] = ".";
    for (int i = 1; i < argc; i++) {
        exec_argv[i + 1] = argv[i];
    }
    exec_argv[argc + 1] = NULL;

    execv(electron_bin, exec_argv);
    perror("AutoReverse: failed to exec electron");
    free(exec_argv);
    return 1;
}
