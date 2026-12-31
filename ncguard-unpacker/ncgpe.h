#pragma once

#include "chacha.h"
#include "container.h"

#include <array>

namespace ncg::ncgpe {
    struct Carrier {
        std::vector<Row> rows;
        std::vector<chacha::Stream> streams;
        std::vector<U32> stream_records;
        U32 anchor_rva = 0, state_rva = 0, getter_rva = 0, table_rva = 0;
    };

    const char* slot_kind(Byte tag, const std::vector<Bytes>& bodies);

    Carrier find_records_table(const Bytes& data);

    // Streaming SHA-256 (x86 SHA extensions when present, scalar compression otherwise).
    struct Sha256 {
        Sha256() : state_{ 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 } {}

        void update(std::span<const Byte> data);
        Bytes finish();

    private:
        void compress(const Byte* block);

        std::array<U32, 8> state_;
        std::array<Byte, 64> tail_ = {};
        std::size_t buffered_ = 0;
        U64 total_ = 0;
    };

    Bytes sha256(std::span<const Byte> data);

    struct ImageRecord {
        U64 offset;
        U32 csize, usize, seed;
    };

    std::optional<std::vector<ImageRecord>> find_packed_image(std::span<const Byte> raw);
    std::vector<Bytes> decode_packed_image(std::span<const Byte> raw, const std::vector<ImageRecord>& records);
}
