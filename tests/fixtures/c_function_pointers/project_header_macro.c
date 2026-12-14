#include <stdio.h>
#include <stdlib.h>
#include "project_callback.h"

static void first(char *line)
{
    system(line);
}

static void display(char *line)
{
    puts(line);
}

static void second(char *line)
{
    system(line);
}

int main(void)
{
    char input[256];
    void (*choice)(char *) = first;
    void (*selected)(char *) = second;
    if (!fgets(input, sizeof input, stdin))
        return 1;
    PICK_DISPLAY();
    choice(input);
    selected(input); /* VULN */
    return 0;
}
