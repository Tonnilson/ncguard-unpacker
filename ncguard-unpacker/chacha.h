#pragma once

#include "container.h"

#include <array>

namespace ncg::chacha {
    inline constexpr std::array<U32, 4> kConstants = { 0x1a3f91c6, 0xe2b84d17, 0x5c09a3ef, 0xa7e4195c };

    constexpr std::string_view kCodeBlockLabel = "code-block";
    constexpr std::string_view kBbtLabel = "bbt";
    constexpr Byte kCodeBlockTag = 2;

    enum class Variant { Layered, OuterOnly };

    std::size_t key_set_count();
    std::string_view key_set_name(std::size_t set);

    struct Selection {
        Variant variant;
        std::size_t set;
    };

    const char* variant_name(Variant v);
    void strip(std::span<Byte> data, std::size_t idx, U64 pos, Variant v, std::size_t set);
    Bytes inflate(std::span<const Byte> in, U32 expected_size);
    std::optional<Selection> detect(const Bytes& data, const Row& row0);

    struct KeyMaterial {
        std::array<Byte, 32> key;
        std::array<Byte, 12> nonce;
        U32 counter;
    };

    struct CodeEntry {
        U32 rva;
        std::span<const Byte> bytes;
    };

    struct CodeBlock {
        Bytes stream;
        std::vector<CodeEntry> entries;
    };

    CodeBlock parse_code_block(const std::vector<Bytes>& regions, std::size_t set);
    CodeBlock parse_code_block(const std::vector<Bytes>& regions, const KeyMaterial& km);
}
