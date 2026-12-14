#include <cstdio>
#include <cstdlib>

namespace lines {

static void spawn_line(char *line)
{
    std::system(line);
}

void serve()
{
    char buf[256];
    auto handler = &spawn_line;
    if (std::fgets(buf, sizeof buf, stdin) == nullptr)
        return;
    handler(buf); /* VULN */
}

}
