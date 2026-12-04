#pragma once

#include "container.h"

#include <array>
#include <string>

namespace ncg::pe {
    struct Module;
}

namespace ncg::chacha {
    // The ChaCha20 constants of the 2026-11 generation: every stream of a file shares them.
    inline constexpr std::array<U32, 4> kConstants = { 0x1a3f91c6, 0xe2b84d17, 0x5c09a3ef, 0xa7e4195c };

    constexpr std::string_view kCodeBlockLabel = "code-block";
    constexpr std::string_view kBbtLabel = "bbt";
    constexpr Byte kCodeBlockTag = 2;

    enum class Variant { Layered, OuterOnly };

    // One ChaCha20 stream. counter0 is the counter of the block that covers stream offset 0.
    struct Stream {
        std::array<U32, 4> constants = kConstants;
        std::array<U32, 8> key{};
        std::array<U32, 3> nonce{};
        U32 counter0 = 1;

        bool operator==(const Stream&) const = default;
    };

    // A carrier's outer streams: the one of record 0 and the one of every other slot.
    struct Streams {
        Stream primary, secondary;
    };

    Stream make_stream(std::span<const Byte> constants, std::span<const Byte> key, std::span<const Byte> nonce, U32 counter0);

    std::size_t key_set_count();
    std::string_view key_set_name(std::size_t set);
    bool inner_from_file(std::size_t set);
    bool has_code_block_stream(std::size_t set);

    struct Selection {
        Variant variant;
        std::size_t set;
    };

    const char* variant_name(Variant v);
    Streams streams_of(const Selection& sel);

    // The inner stream of record 0 of a built-in selection: null for outer-only primaries and when the
    // carrier's own bytes provide the inner stream (masked::Envelope).
    const Stream* inner_of(const Selection& sel);

    // Removes the outer ChaCha layer(s) of record idx in place. `inner` is the carrier's inner stream of
    // record 0, present for layered primaries.
    void strip(std::span<Byte> data, std::size_t idx, U64 pos, const Streams& streams, const Stream* inner);

    // The last four bytes of a container decode to FF FF FF FF under this stream (and `inner`, if given).
    bool trailer_decodes(std::span<const Byte> payload, const Stream& outer, const Stream* inner);

    // `payload` is a container under these streams: trailer, sane first record header, first record inflates.
    bool fits(std::span<const Byte> payload, const Streams& streams, const Stream* inner);

    Bytes inflate(std::span<const Byte> in, U32 expected_size);
    std::optional<Selection> detect(const Bytes& data, const Row& row0, const Stream* inner = nullptr);

    struct KeyMaterial {
        std::array<Byte, 32> key;
        std::array<Byte, 12> nonce;
        U32 counter;
        std::array<U32, 4> constants = kConstants;
    };

    struct CodeEntry {
        U32 rva;
        std::span<const Byte> bytes;
    };

    struct CodeBlock {
        Bytes stream;    // the table with both layers removed; holds the entry bytes of the clear layout
        std::vector<CodeEntry> entries;
        Bytes decoded;   // holds the entry bytes of the AES-CTR layout (2026-12), else empty
    };

    // Both record layouts: clear entries (2026-11 and earlier) and AES-CTR entries (2026-12).
    // `bbt` lets the AES-CTR entry key be recovered from the module instead of using the built-in one.
    CodeBlock parse_code_block(const std::vector<Bytes>& regions, std::size_t set, const pe::Module* bbt, std::string* note);
    CodeBlock parse_code_block(const std::vector<Bytes>& regions, const KeyMaterial& km, const pe::Module* bbt, std::string* note);
}
