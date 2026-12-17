#include <stdio.h>
#include <string.h>

void print_label(const char *label) {
    char buffer[32];
    strcpy(buffer, label);
    puts(buffer);
}
