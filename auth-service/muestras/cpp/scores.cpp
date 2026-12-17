#include <array>

int read_score(unsigned int index) {
    const std::array<int, 4> scores = {10, 20, 30, 40};
    return scores[index];
}
