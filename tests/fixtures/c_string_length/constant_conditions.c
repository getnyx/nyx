#include <stdlib.h>
#include <string.h>

static const int MODE_ON = 1;
static const int MODE_OFF = 0;
static const int LEVEL = 5;
static int trace_on = 1;
static int trace_off = 0;
static int depth = 5;
static int toggled = 0;
static int armed = 0;
static volatile int stopping = 0;
static int published = 0;
static int counted = 0;
static int primed = 0;
static int wrapped = 0;
static int measured = 0;

#define ARM() (armed = 1)

#ifdef FAST_PATH
static const int TUNED = 1;
#else
static const int TUNED = 0;
#endif

static int ready(void) { return 1; }
static int idle(void) { return 0; }
static int sometimes(void) {
    if (getenv("ROUTE_HINT"))
        return 1;
    return 0;
}

void register_flag(int *);
void note_progress(void);
void set_toggled(void) { toggled = 1; }
void bump_counted(void) { counted++; }
void publish_flag(void) { register_flag(&published); }
void arm_flag(void) { ARM(); }
void prime_flag(void) { HEADER_SET(primed); }
void wrap_flag(void) { (wrapped) = 1; }
int measured_width(void) { return (measured) + 1; }

void const_false_arm(void) {
    char name[100];
    char copy[50];
    if (MODE_OFF) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
}

void const_true_arm(void) {
    char name[100];
    char copy[50];
    if (MODE_ON) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void const_true_small(void) {
    char name[100];
    char copy[50];
    if (MODE_ON) {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
}

void unwritten_false_arm(void) {
    char name[100];
    char copy[50];
    copy[0] = 0;
    if (trace_off) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcat(copy, name);
}

void unwritten_true_arm(void) {
    char name[100];
    char copy[50];
    if (!trace_on) {
        memset(name, 'n', 49);
        name[49] = 0;
    } else {
        memset(name, 'n', 99);
        name[99] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void compared_level(void) {
    char name[100];
    char copy[50];
    if (LEVEL == 5) {
        memset(name, 'n', 49);
        name[49] = 0;
    } else {
        memset(name, 'n', 99);
        name[99] = 0;
    }
    strcpy(copy, name);
}

void compared_depth(void) {
    char name[100];
    char copy[50];
    if (depth != 5) {
        memset(name, 'n', 49);
        name[49] = 0;
    } else {
        memset(name, 'n', 99);
        name[99] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void returned_false(void) {
    char name[100];
    char copy[50];
    if (idle()) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
}

void returned_true(void) {
    char name[100];
    char copy[50];
    if (ready()) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void selected_default(void) {
    char name[100];
    char copy[50];
    switch (4) {
    case 7:
        memset(name, 'n', 99);
        name[99] = 0;
        break;
    default:
        memset(name, 'n', 49);
        name[49] = 0;
        break;
    }
    strcpy(copy, name);
}

void selected_case(void) {
    char name[100];
    char copy[50];
    switch (7) {
    case 7:
        memset(name, 'n', 99);
        name[99] = 0;
        break;
    default:
        memset(name, 'n', 49);
        name[49] = 0;
        break;
    }
    strcpy(copy, name); /* KEEP */
}

void selected_falls_through(void) {
    char name[100];
    char copy[50];
    switch (4) {
    case 4:
        memset(name, 'n', 49);
        name[49] = 0;
    case 7:
        memset(name, 'n', 99);
        name[99] = 0;
        break;
    default:
        name[0] = 0;
        break;
    }
    strcpy(copy, name); /* KEEP */
}

void endless_once(void) {
    char name[100];
    char copy[50];
    while (1) {
        memset(name, 'n', 49);
        name[49] = 0;
        break;
    }
    strcpy(copy, name);
}

void endless_once_large(void) {
    char name[100];
    char copy[50];
    while (MODE_ON) {
        memset(name, 'n', 99);
        name[99] = 0;
        break;
    }
    strcpy(copy, name); /* KEEP */
}

void counted_once(void) {
    int k;
    char name[100];
    char copy[50];
    for (k = 0; k < 1; k++) {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
}

void counted_once_large(void) {
    int k;
    char name[100];
    char copy[50];
    for (k = 0; k < 1; k++) {
        memset(name, 'n', 99);
        name[99] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void counted_once_noted(void) {
    int k;
    char name[100];
    char copy[50];
    for (k = 0; k < 1; k++) {
        memset(name, 'n', 49);
        name[49] = 0;
        note_progress();
    }
    strcpy(copy, name);
}

void counted_once_noted_large(void) {
    int k;
    char name[100];
    char copy[50];
    for (k = 0; k < 1; k++) {
        memset(name, 'n', 99);
        name[99] = 0;
        note_progress();
    }
    strcpy(copy, name); /* KEEP */
}

void counted_never(void) {
    int k;
    char name[100];
    char copy[50];
    for (k = 0; k < 0; k++) {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void counted_maybe(int limit) {
    int k;
    char name[100];
    char copy[50];
    for (k = 0; k < limit; k++) {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void shadowed_by_parameter(int trace_off) {
    char name[100];
    char copy[50];
    if (trace_off) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void shadowed_by_local(void) {
    int trace_off = rand();
    char name[100];
    char copy[50];
    if (trace_off) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void written_elsewhere(void) {
    char name[100];
    char copy[50];
    if (toggled) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void incremented_elsewhere(void) {
    char name[100];
    char copy[50];
    if (counted) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void written_by_macro(void) {
    char name[100];
    char copy[50];
    if (armed) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void written_by_header_macro(void) {
    char name[100];
    char copy[50];
    if (primed) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void volatile_flag(void) {
    char name[100];
    char copy[50];
    if (stopping) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void address_taken(void) {
    char name[100];
    char copy[50];
    if (published) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void configured_value(void) {
    char name[100];
    char copy[50];
    if (TUNED) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void varying_result(void) {
    char name[100];
    char copy[50];
    if (sometimes()) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void written_in_parentheses(void) {
    char name[100];
    char copy[50];
    if (wrapped) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name); /* KEEP */
}

void read_in_parentheses(void) {
    char name[100];
    char copy[50];
    if (measured) {
        memset(name, 'n', 99);
        name[99] = 0;
    } else {
        memset(name, 'n', 49);
        name[49] = 0;
    }
    strcpy(copy, name);
}
