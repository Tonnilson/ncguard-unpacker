#pragma once

#include "chacha.h"
#include "container.h"

namespace ncg::stub {
    // Recovers a carrier's two outer ChaCha streams (record 0, and every other slot) from its stub.
    // Returns false when either is not found unambiguously. `inner` is the carrier's inner stream of record 0,
    // null when it has none; its counter is found as well, and it is updated only once both streams were found.
    bool recover_streams(const Bytes& data, const std::vector<Row>& rows, chacha::Stream* inner, chacha::Streams& out);
}
