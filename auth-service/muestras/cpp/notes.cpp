#include <fstream>
#include <string>
#include <sstream>

std::string read_note(const std::string& name) {
    std::ifstream file("notes/" + name);
    std::ostringstream result;
    result << file.rdbuf();
    return result.str();
}
