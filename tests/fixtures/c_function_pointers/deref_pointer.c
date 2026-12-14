#include <stdio.h>
#include <stdlib.h>

/* A typedef'd pointer set to the same function on every write, tested
   and called through an explicit dereference. */

typedef void (*line_fn)(char *);

static void exec_line(char *line)
{
    system(line);
}

int main(int argc, char **argv)
{
    char buf[256];
    line_fn handler = &exec_line;
    int i;
    for (i = 1; i < argc; i++)
        handler = exec_line;
    (void)argv;
    if (fgets(buf, sizeof buf, stdin) == NULL)
        return 1;
    if (handler != NULL)
        (*handler)(buf); /* VULN */
    return 0;
}
