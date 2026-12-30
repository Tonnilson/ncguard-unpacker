#pragma once

#include "chacha.h"
#include "container.h"

namespace ncg::ncgpe {
    struct Carrier {
        std::vector<Row> rows;
        std::vector<chacha::Stream> streams;
        std::vector<U32> stream_records;
        U32 anchor_rva = 0, state_rva = 0, getter_rva = 0, table_rva = 0;
    };

    const char* slot_kind(Byte tag, const std::vector<Bytes>& bodies);

    Carrier find_records_table(const Bytes& data);
    Bytes sha256(std::span<const Byte> data);

    struct ImageRecord {
        U64 offset;
        U32 csize, usize, seed;
    };

    std::optional<std::vector<ImageRecord>> find_packed_image(std::span<const Byte> raw);
    std::vector<Bytes> decode_packed_image(std::span<const Byte> raw, const std::vector<ImageRecord>& records);
}
