#include <stdio.h>
#include <stdlib.h>

/* The handler holds a function that never runs the line. */

static void log_line(char *line)
{
    (void)line;
    system("date");
}

int main(void)
{
    char buf[256];
    void (*handler)(char *) = log_line;
    if (fgets(buf, sizeof buf, stdin) == NULL)
        return 1;
    handler(buf);
    return 0;
}
