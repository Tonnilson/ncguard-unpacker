#pragma once

#include "container.h"

#include <array>

namespace ncg::legacy {
    // Outer XOR keys: KEY0 for record 0, KEYN for every later record.
    using Key = std::array<Byte, 48>;

    struct Keys {
        Key key0, keyn;
    };

    // Recovers both keys from the packer stub; throws if they can't be found.
    Keys extract_keys(const Bytes& data, const std::vector<Row>& rows);

    void strip(std::span<Byte> payload, const Keys& keys, std::size_t idx);
    Bytes lzss_decompress(std::span<const Byte> in, U32 expected_size);
}
