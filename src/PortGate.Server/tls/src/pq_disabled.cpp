// Agents built without TLS or without mlkem-native have no post-quantum layer: the agent does not announce it.
#include "portgate/pq.hpp"

namespace portgate::pq {

namespace {
bool unavailable(std::string& error) {
    error = "post-quantum layer not built";
    return false;
}
}  // namespace

bool available() { return false; }
bool derive(const std::uint8_t*, const std::vector<std::uint8_t>&, const std::vector<std::uint8_t>&, const std::vector<std::uint8_t>&, Keys&, std::string& error) {
    return unavailable(error);
}
bool encapsulate(const std::vector<std::uint8_t>&, const std::vector<std::uint8_t>&, std::vector<std::uint8_t>&, Keys&, std::string& error) { return unavailable(error); }
bool generate(std::vector<std::uint8_t>&, std::vector<std::uint8_t>&, std::string& error) { return unavailable(error); }
bool decapsulate(const std::vector<std::uint8_t>&, const std::vector<std::uint8_t>&, const std::vector<std::uint8_t>&, const std::vector<std::uint8_t>&, Keys&,
                 std::string& error) {
    return unavailable(error);
}
bool seal_record(const Key&, std::uint8_t, std::uint64_t, const std::uint8_t*, std::size_t, std::vector<std::uint8_t>&, std::string& error) { return unavailable(error); }
bool open_record(const Key&, std::uint8_t, std::uint64_t, std::uint32_t, const std::uint8_t*, std::vector<std::uint8_t>&, std::string& error) {
    return unavailable(error);
}

}  // namespace portgate::pq
