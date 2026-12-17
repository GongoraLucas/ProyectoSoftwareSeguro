#include <string>

std::string catalog_title() {
    auto *title = new std::string("Sample catalog");
    delete title;
    return *title;
}
