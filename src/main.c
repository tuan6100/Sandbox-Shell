#include "tokenizer.h"
#include "parser.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/types.h>
#include <pwd.h>

static char *get_prompt() {
    static char prompt[2048];
    char username[512];
    char hostname[512];
    char cwd[512];

    // if (getlogin_r(username, sizeof(username)) != 0) {
    //     strncpy(username, "<unknown>", sizeof(username));
    //     // perror("getlogin_r() error");
    //     // exit(EXIT_FAILURE);
    // }
    struct passwd *pw = getpwuid(getuid());
    if (pw) {
        strncpy(username, pw->pw_name, sizeof(username));
    } else {
        strncpy(username, "<unknown>", sizeof(username));
    }

    if (gethostname(hostname, sizeof(hostname)) != 0) {
        perror("gethostname() error");
        exit(EXIT_FAILURE);
    }

    if (getcwd(cwd, sizeof(cwd)) == 0) {
        perror("getcwd() error");
        exit(EXIT_FAILURE);
    }

    snprintf(prompt, sizeof(prompt), "[%s@%s %s]> ", username, hostname, cwd);

    return prompt;
}

static void handle_sigint(int sig) {
    printf("\nUse 'exit' or Ctrl+D to quit the shell.\n%s", get_prompt());
    fflush(stdout);
}

int main() {
    signal(SIGINT, handle_sigint);

    char input[1024];
    pid_t pid;

    while (1) {
        printf("%s", get_prompt());

        if (fgets(input, sizeof(input), stdin) == NULL) {
            break;
        }
        input[strcspn(input, "\n")] = '\0';

        if (strcmp(input, "exit") == 0) {
            printf("Bye!");
            exit(1);
        }

        Tokenizer tokenizer = Tokenizer_new(input);
        Command *commands = parse_commands(&tokenizer);

        // Execute all commands in the linked list
        Command *cmd = commands;
        while (cmd != NULL && cmd->argc > 0) {
            // Handle built-in commands
            if (strcmp(cmd->args[0], "cd") == 0) {
                if (cmd->argc < 2) {
                    fprintf(stderr, "cd: missing argument\n");
                } else if (chdir(cmd->args[1]) != 0) {
                    perror("cd");
                }
            } else {
                switch (pid = fork()) {
                case 0: {
                    execvp(cmd->args[0], (char *const *)cmd->args);
                    perror("execvp");
                    exit(EXIT_FAILURE);
                }

                default:
                    waitpid(pid, NULL, 0);
                }
            }
            cmd = cmd->next;
        }
    }

    return 0;
}
