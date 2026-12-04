#pragma once

#include "chacha.h"
#include "container.h"
#include "pe.h"

namespace ncg::masked {
    struct Envelope {
        std::size_t blob = 0, block = 0;
        U32 key_offset = 0, nonce_offset = 0;
        chacha::Stream inner;
    };

    std::vector<Row> find_records_table(const Bytes& data, Envelope& env);

    // `stream` has both ChaCha layers removed. With `bbt`, the AES-CTR entry key is recovered from the module instead of using the built-in one; `note` receives a line saying which it was.
    chacha::CodeBlock decode_code_block(Bytes stream, const pe::Module* bbt, std::string* note);
}
