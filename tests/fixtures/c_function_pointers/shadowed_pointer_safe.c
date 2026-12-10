#include <stdio.h>
#include <stdlib.h>

/* The first call reads the file-scope handler, which only logs. The local
   handler declared after it runs a fixed command. */

static void log_line(char *line)
{
    (void)line;
    puts("received");
}

static void run_line(char *line)
{
    system(line);
}

void (*handler)(char *) = log_line;

int main(void)
{
    char buf[256];
    if (fgets(buf, sizeof buf, stdin) == NULL)
        return 1;
    handler(buf);
    void (*handler)(char *) = run_line;
    handler("date");
    return 0;
}
