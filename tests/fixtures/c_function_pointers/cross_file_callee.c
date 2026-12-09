#include <stdlib.h>

void fnptr_remote_run(char *line)
{
    system(line); /* VULN */
}
