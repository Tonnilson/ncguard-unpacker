#pragma once

#include "chacha.h"
#include "container.h"

namespace ncg::fullslot {
    struct Carrier {
        std::vector<Row> rows;
        chacha::Streams streams;
        chacha::Stream inner{};
        bool has_inner = false;
        U32 anchor = 0, state = 0, callback = 0, array_rva = 0, masks_rva = 0;
        U32 key_at = 0, nonce_at = 0;
        std::size_t count = 0;
    };

    Carrier find_records_table(const Bytes& data);
}
