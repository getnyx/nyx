#include <stdio.h>

/* The handler holds a function defined in cross_file_callee.c. */

void fnptr_remote_run(char *line);

int main(void)
{
    char buf[256];
    void (*handler)(char *) = fnptr_remote_run;
    if (fgets(buf, sizeof buf, stdin) == NULL)
        return 1;
    handler(buf);
    return 0;
}
