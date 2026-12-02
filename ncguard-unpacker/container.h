#pragma once

#include "common.h"

#include <optional>

namespace ncg {
    constexpr U64 kPayloadDelta = 0x600;
    constexpr U32 kContainerTrailer = 0xffffffffu;
    constexpr std::size_t kFrameHeader = 12;

    struct Row {
        Byte tag;
        U32 ptr, len, hash;
        std::string name;
    };

    std::vector<Row> find_records_table(const Bytes& data);
    std::optional<std::span<const Byte>> payload_of(const Bytes& data, const Row& row);

    struct Frame {
        U32 decomp_size;
        std::span<const Byte> body;
    };

    struct FrameChain {
        std::vector<Frame> frames;
        std::size_t consumed = 0;
    };

    FrameChain split_frames(std::span<Byte> buf);
    void xor_frame_body(std::span<Byte> body, U32 key);
}
