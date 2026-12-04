#pragma once

#include "common.h"

#include <array>

namespace ncg::crypto {
    Bytes blake2s(std::span<const Byte> in, std::span<const Byte> key = {}, std::size_t out_len = 32);
    void aes128_ctr_xor(std::span<Byte> data, std::span<const Byte> key, const std::array<Byte, 16>& iv);
}
