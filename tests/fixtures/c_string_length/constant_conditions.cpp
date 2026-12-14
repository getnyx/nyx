#include <cstdlib>
#include <cstring>

static const int MODE_OFF = 0;
static const bool PLAIN = false;
static int trace_off = 0;
static int reset_flag = 0;
static int streamed = 0;

static int idle() { return 0; }

void reset_value(int &value);

void clear_flag() { reset_value(reset_flag); }

namespace relay
{

void heap_const_false_arm()
{
    char *name = new char[100];
    char copy[50];
    if (MODE_OFF) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
    delete[] name;
}

void heap_bool_false_arm()
{
    char *name = new char[100];
    char copy[50];
    if (PLAIN) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
    delete[] name;
}

void heap_unwritten_false_arm()
{
    char *name = new char[100];
    char copy[50];
    if (trace_off) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
    delete[] name;
}

void heap_returned_false()
{
    char *name = new char[100];
    char copy[50];
    if (idle()) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
    delete[] name;
}

void heap_unwritten_true_arm()
{
    char *name = new char[100];
    char copy[50];
    if (!trace_off) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
    delete[] name;
}

void heap_bound_by_reference()
{
    char *name = new char[100];
    char copy[50];
    if (reset_flag) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
    delete[] name;
}

int &stream_target() { return streamed; }

void heap_returned_reference()
{
    char *name = new char[100];
    char copy[50];
    if (streamed) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
    delete[] name;
}

}

struct Panel {
    int trace_off;
    void member_shadow();
};

void Panel::member_shadow()
{
    char *name = new char[100];
    char copy[50];
    if (trace_off) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
    delete[] name;
}

template <int MODE_OFF>
void template_shadow()
{
    char *name = new char[100];
    char copy[50];
    if (MODE_OFF) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
    delete[] name;
}
