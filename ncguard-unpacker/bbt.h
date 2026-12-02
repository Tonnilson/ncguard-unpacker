#pragma once

#include "chacha.h"
#include "pe.h"

namespace ncg::bbt {
    // Emulates the bbt module's key-installation routine up to its ChaCha wrapper call and
    // captures the per-file code-block key, nonce and counter.
    chacha::KeyMaterial derive_key(const pe::Module& bbt);
}
