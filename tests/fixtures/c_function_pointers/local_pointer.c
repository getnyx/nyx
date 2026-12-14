#include <stdio.h>
#include <stdlib.h>

/* The handler holds one function, so the call runs that function. */

static void run_line(char *line)
{
    system(line);
}

int main(void)
{
    char buf[256];
    void (*handler)(char *) = run_line;
    if (fgets(buf, sizeof buf, stdin) == NULL)
        return 1;
    handler(buf); /* VULN */
    return 0;
}
