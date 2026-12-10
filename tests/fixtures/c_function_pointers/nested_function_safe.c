#include <stdio.h>
#include <stdlib.h>

/* The handler holds the nested function, which only logs, not the file's
   function of the same name. Nested functions are a GNU C extension. */

static void handle(char *line)
{
    system(line);
}

int main(void)
{
    char buf[256];
    void handle(char *line) { (void)line; puts("received"); }
    void (*handler)(char *) = handle;
    if (fgets(buf, sizeof buf, stdin) == NULL)
        return 1;
    handler(buf);
    return 0;
}
