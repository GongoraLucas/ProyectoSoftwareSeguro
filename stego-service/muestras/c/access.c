#include <stdlib.h>

unsigned int issue_access_code(void) {
    return 100000u + (unsigned int)rand() % 900000u;
}
