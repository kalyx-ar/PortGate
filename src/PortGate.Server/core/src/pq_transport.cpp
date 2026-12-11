// The transport decorator of the post-quantum layer (EDC #712, PortGate #3): crypto-agnostic, over pq::seal_record/open_record.
#include "portgate/pq.hpp"

#include <algorithm>
#include <cstring>

namespace portgate::pq {

namespace {
void wipe(Key& key) {
    volatile std::uint8_t* p = key.data();
    for (std::size_t i = 0; i < key.size(); ++i) p[i] = 0;
}
}  // namespace

LayeredTransport::~LayeredTransport() {
    wipe(send_key_);
    wipe(receive_key_);
}

void LayeredTransport::arm(const Keys& keys, std::vector<std::uint8_t> accept_unit) {
    {
        std::lock_guard<std::mutex> lock(send_mutex_);
        send_key_ = keys.agent_to_controller;
        trigger_ = std::move(accept_unit);
        send_armed_ = true;
    }
    receive_key_ = keys.controller_to_agent;
    receive_active_ = true;
}

bool LayeredTransport::active() const {
    std::lock_guard<std::mutex> lock(send_mutex_);
    return send_active_ && receive_active_;
}

bool LayeredTransport::send_all(const std::uint8_t* data, std::size_t size) {
    std::lock_guard<std::mutex> lock(send_mutex_);
    if (!send_active_) {
        const bool trigger = send_armed_ && size == trigger_.size() && std::memcmp(data, trigger_.data(), size) == 0;
        if (!inner_->send_all(data, size)) return false;
        if (trigger) {
            send_active_ = true;
            trigger_.clear();
        }
        return true;
    }
    std::string error;
    std::vector<std::uint8_t> record;
    for (std::size_t offset = 0; offset < size;) {
        const std::size_t chunk = std::min(kMaxRecordPlain, size - offset);
        if (send_sequence_ == UINT64_MAX || !seal_record(send_key_, 1, send_sequence_++, data + offset, chunk, record, error)) return false;
        if (!inner_->send_all(record.data(), record.size())) return false;
        offset += chunk;
    }
    return true;
}

int LayeredTransport::receive(std::uint8_t* buffer, std::size_t size, int timeout_ms) {
    if (!receive_active_) return inner_->receive(buffer, size, timeout_ms);
    for (;;) {
        if (plain_offset_ < plain_.size()) {
            const std::size_t take = std::min(size, plain_.size() - plain_offset_);
            std::memcpy(buffer, plain_.data() + plain_offset_, take);
            plain_offset_ += take;
            return static_cast<int>(take);
        }
        if (wire_.size() >= 4) {
            const std::uint32_t length = static_cast<std::uint32_t>(wire_[0]) << 24 | static_cast<std::uint32_t>(wire_[1]) << 16 |
                                         static_cast<std::uint32_t>(wire_[2]) << 8 | wire_[3];
            if (length <= kTagBytes || length > kMaxRecordPlain + kTagBytes) return -1;
            if (wire_.size() >= 4u + length) {
                std::string error;
                if (receive_sequence_ == UINT64_MAX || !open_record(receive_key_, 0, receive_sequence_++, length, wire_.data() + 4, plain_, error)) return -1;
                plain_offset_ = 0;
                wire_.erase(wire_.begin(), wire_.begin() + 4 + length);
                continue;
            }
        }
        std::uint8_t chunk[16 * 1024];
        const int n = inner_->receive(chunk, sizeof(chunk), timeout_ms);
        if (n <= 0) return n;
        wire_.insert(wire_.end(), chunk, chunk + n);
    }
}

}  // namespace portgate::pq
