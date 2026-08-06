#pragma once

#include <cstdint>

struct Packet {
    uint32_t type = 0;
    uint32_t value = 0;
};

namespace protocol {
constexpr uint32_t kCmdPing = 1;
constexpr uint32_t kCmdConnect = 2;
constexpr uint32_t kCmdPong = 3;
}
