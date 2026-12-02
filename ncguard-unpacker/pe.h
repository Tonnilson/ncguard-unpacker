#pragma once

#include "common.h"
#include <optional>

namespace ncg::pe {
    constexpr U32 kScnExecute = 0x20000000;

    struct Section {
        U32 rva, vsize, chars;
        Bytes storage;
        static constexpr std::size_t kHeader = 12;

        std::span<Byte> body() { return std::span<Byte>(storage).subspan(kHeader); }
        std::span<const Byte> body() const { return std::span<const Byte>(storage).subspan(kHeader); }
    };

    using Sections = std::vector<Section>;

    struct Module {
        std::size_t idx;
        Bytes header;
        Sections sections;

        U64 weight() const;
    };

    std::optional<Module> extract_module(std::size_t idx, std::vector<Bytes>& regions);

    struct Patch {
        U32 rva;
        std::span<const Byte> bytes;
    };

    void apply_patches(Sections& sections, std::span<const Patch> patches);

    struct PackedHeaders {
        Bytes prefix;
        std::size_t coff, opt;
    };

    PackedHeaders parse_packed_headers(const Bytes& data);

    struct Rebuilt {
        Bytes file;
        std::optional<std::string> version;
    };

    Rebuilt rebuild(const Module& mod, const PackedHeaders& packed);
}
