#pragma once

#include "chacha.h"
#include "pe.h"

namespace ncg::bbt {
    // Emulates the bbt module's key-installation routine up to its cipher call and captures the per-file
    // code-block key, nonce, counter and (2026-12) ChaCha constants. Both generations' cipher ABIs are known.
    chacha::KeyMaterial derive_key(const pe::Module& bbt);
}
