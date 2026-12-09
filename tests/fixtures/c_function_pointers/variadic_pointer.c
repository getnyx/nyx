#include <stdarg.h>
#include <stdio.h>

/* The pointer holds a variadic function; the line becomes its format. */

static void log_text(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
}

int main(void)
{
    char buf[256];
    void (*logger)(const char *, ...) = log_text;
    if (fgets(buf, sizeof buf, stdin) == NULL)
        return 1;
    logger(buf); /* VULN */
    return 0;
}
