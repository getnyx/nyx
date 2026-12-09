#include <stdarg.h>
#include <stdio.h>

/* The line is an argument for a fixed format, not the format. */

static void note_text(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
}

int main(void)
{
    char buf[256];
    void (*logger)(const char *, ...) = note_text;
    if (fgets(buf, sizeof buf, stdin) == NULL)
        return 1;
    logger("%s", buf);
    return 0;
}
