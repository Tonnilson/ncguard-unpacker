// ncguard-unpacker: recovers the original AMD64 PE image from an ncguard-packed executable.
// Records are framed the same way for every generation; the slot table, the outer layer and the
// compressor differ:
//   legacy:            plain slot table, 48-byte XOR keys recovered from the stub + LZSS
//   chacha, g38:       slot table under per-slot keys, one set of ChaCha constants for every stream,
//                      clear code-block entries + raw DEFLATE
//   chacha, 2026-12:   slot table with masked labels and a key block, a constant set per stream, an
//                      inner stream of record 0 built from the carrier itself, AES-CTR code-block entries
//   chacha, 2026-12-09: "masked slots" table behind the relocation directory (a full mask per slot), the
//                      stream parameters in inline data records behind backward calls, AES-CTR code-block
//                      entries with a 4-byte decrypted prefix
// Legacy and the older ChaCha carriers give up their keys: the stub's stack frames (legacy XOR keys,
// 2026-12 stream parameters), the carrier's own bytes and the bbt module (code-block keys) are read from
// the file and validated; the built-in key sets in chacha.cpp and the built-in entry keys in masked.cpp
// are fallbacks and are reported as such.

#include "bbt.h"
#include "chacha.h"
#include "fullslot.h"
#include "legacy.h"
#include "masked.h"
#include "pe.h"
#include "stub.h"

#include <iomanip>
#include <iostream>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <conio.h>

namespace ncg {
    namespace {
        enum class Codec { Legacy, ChaCha };

        template <class Words>
        Bytes little_endian(const Words& words)
        {
            Bytes b(4 * std::size(words));
            for (std::size_t i = 0; i < std::size(words); ++i)
                store_le(b.data() + 4 * i, words[i], 4);
            return b;
        }

        struct Decoder {
            const Bytes& data;
            Codec codec;
            chacha::Streams streams;
            std::optional<std::size_t> set;
            const chacha::Stream* inner;
            legacy::Keys keys;

            std::vector<Bytes> decode(const Row& row, std::size_t idx) const
            {
                const std::string tag = "  [rec" + std::to_string(idx) + "] ";
                const auto payload = payload_of(data, row);

                if (!payload) {
                    std::cout << tag << "payload " << hex(U64(row.ptr) + kPayloadDelta) << "+" << hex(row.len)
                              << " out of range, skipped\n";
                    return {};
                }

                const bool is_chacha = codec == Codec::ChaCha;
                std::cout << tag << "payload @" << hex(U64(row.ptr) + kPayloadDelta) << " len " << hex(row.len)
                          << " name " << std::quoted(row.name) << '\n';

                Bytes buf(payload->begin(), payload->end());

                if (is_chacha)
                    chacha::strip(buf, idx, 0, streams, inner);
                else
                    legacy::strip(buf, keys, idx);

                const FrameChain chain = split_frames(buf);
                if (chain.frames.empty() || chain.consumed < buf.size() / 2)
                    throw FormatError("rec" + std::to_string(idx) + ": frame chain consumed " + hex(chain.consumed) + "/" +
                                      hex(buf.size()) + " bytes - " + (is_chacha ? "ChaCha parameters changed?" : "wrong KEY0/KEYN for this build?"));

                if (is_chacha && (buf.size() - chain.consumed != 4 || load_u32(&buf[chain.consumed]) != kContainerTrailer))
                    std::cout << tag << "[warn] container trailer missing after " << hex(chain.consumed) << " bytes\n";

                std::vector<Bytes> out(chain.frames.size());
                std::vector<std::string> warnings(chain.frames.size());

                parallel_for(chain.frames.size(), [&](std::size_t j) {
                    const Frame& fr = chain.frames[j];
                    try {
                        out[j] = is_chacha ? chacha::inflate(fr.body, fr.decomp_size) : legacy::lzss_decompress(fr.body, fr.decomp_size);
                        if (out[j].size() != fr.decomp_size)
                            warnings[j] = "size " + hex(out[j].size()) + " != header " + hex(fr.decomp_size);
                    } catch (const FormatError& e) {
                        warnings[j] = e.what();
                        out[j].clear();
                    }
                });

                U64 total = 0;

                for (std::size_t j = 0; j < out.size(); ++j) {
                    total += out[j].size();

                    if (!warnings[j].empty())
                        std::cout << tag << "[warn] region " << j << ": " << warnings[j] << '\n';
                }

                std::cout << tag << out.size() << " regions, " << hex(row.len) << " -> " << hex(total) << " bytes\n";
                return out;
            }
        };

        int run(int argc, char** argv)
        {
            if (argc < 2 || argc > 3) {
                std::cout << "Usage: ncguard-unpacker <packed.exe> [outdir]\n"
                             "Default outdir: directory containing the unpacker executable.\n"
                             "The generation (legacy XOR/LZSS, ChaCha20/raw-DEFLATE g38, 2026-12 or 2026-12-09) is detected automatically.\n";
                return 2;
            }

            const fs::path exe_dir = fs::absolute(argv[0]).parent_path();
            const fs::path path = fs::absolute(argv[1]);
            const fs::path outdir = argc > 2 ? fs::absolute(argv[2]) : exe_dir;
            fs::create_directories(outdir);

            const Bytes data = read_file(path);
            const pe::PackedHeaders packed = pe::parse_packed_headers(data);
            std::cout << "packed: " << path.string() << " (" << hex(data.size()) << " bytes)\n";

            // Slot table. The plain and per-slot-key layouts are located by scanning for rows; the masked-labels
            // envelope of the 2026-12 generation leaves no periodic row bytes to find, so it is read from its
            // locator gadget and key block; the masked-slots table of 2026-12-09 sits behind the relocation
            // directory and is read from the TLS runtime state and the loader's inline records.
            std::vector<Row> rows;
            masked::Envelope envelope;
            std::optional<fullslot::Carrier> fslot;
            bool masked_table = false;

            try {
                rows = find_records_table(data);
            } catch (const FormatError& scan_error) {
                try {
                    rows = masked::find_records_table(data, envelope);
                    masked_table = true;
                } catch (const FormatError& envelope_error) {
                    try {
                        fslot = fullslot::find_records_table(data);
                        rows = fslot->rows;
                    } catch (const FormatError& fullslot_error) {
                        throw FormatError(std::string(scan_error.what()) + "; no masked-labels envelope either (" +
                                          envelope_error.what() + "); no masked-slots table either (" + fullslot_error.what() + ")");
                    }
                }
            }

            std::cout << "records table: " << rows.size() << " rows";

            if (masked_table)
                std::cout << " (masked labels: envelope at " << hex(envelope.blob) << ", key block at " << hex(envelope.block) << ")";

            if (fslot)
                std::cout << " (masked slots: anchor " << hex(fslot->anchor) << ", runtime state " << hex(fslot->state)
                          << ", descriptor array " << hex(fslot->array_rva) << ", slot masks " << hex(fslot->masks_rva) << ")";

            std::cout << '\n';

            for (std::size_t i = 0; i < rows.size(); ++i)
                std::cout << "  [" << i << "] tag " << unsigned(rows[i].tag) << " ptr " << hex(rows[i].ptr) << " len "
                          << hex(rows[i].len) << " hash " << hex(rows[i].hash) << " name " << std::quoted(rows[i].name) << '\n';

            // Record 0's inner stream of the masked generations is built from the carrier's own bytes.
            const bool has_inner = masked_table && (envelope.key_offset || envelope.nonce_offset);
            const chacha::Stream* inner = has_inner ? &envelope.inner : nullptr;

            // Stream parameters: read from the carrier (masked slots: the inline records, already validated),
            // recovered from the stub of a 2026-12 carrier, or a built-in key set.
            chacha::Streams streams;
            std::optional<chacha::Selection> sel;
            bool recovered = false;

            if (fslot) {
                streams = fslot->streams;
                inner = fslot->has_inner ? &fslot->inner : nullptr;
                recovered = true;
            } else if (masked_table) {
                try {
                    recovered = stub::recover_streams(data, rows, has_inner ? &envelope.inner : nullptr, streams);
                } catch (const std::exception& e) {
                    std::cout << "  [warn] stream recovery failed: " << e.what() << '\n';
                }

                if (!recovered)
                    std::cout << "  [warn] stream parameters not recoverable from the stub; trying the built-in key sets\n";
            }

            if (!recovered) {
                sel = chacha::detect(data, rows[0], inner);

                // g38: the inner stream of record 0 belongs to the key set
                const chacha::Stream* built_in = sel ? chacha::inner_of(*sel) : nullptr;

                if (built_in)
                    inner = built_in;
            }

            const Codec codec = recovered || sel ? Codec::ChaCha : Codec::Legacy;

            if (fslot) {
                if (inner)
                    std::cout << "primary inner stream from the carrier: material at section " << hex(fslot->key_at) << "/"
                              << hex(fslot->nonce_at) << ", constants " << hex_bytes(little_endian(inner->constants)) << ", key "
                              << hex_bytes(little_endian(inner->key)) << ", nonce " << hex_bytes(little_endian(inner->nonce))
                              << ", counter " << inner->counter0 << '\n';
                else
                    std::cout << "the carrier declares no inner stream for the primary\n";
            } else if (masked_table) {
                if (inner)
                    std::cout << "primary inner stream from the carrier: material at " << hex(envelope.key_offset) << "/"
                              << hex(envelope.nonce_offset) << ", constants " << hex_bytes(little_endian(inner->constants))
                              << ", key " << hex_bytes(little_endian(inner->key)) << ", nonce "
                              << hex_bytes(little_endian(inner->nonce)) << ", counter " << inner->counter0 << '\n';
                else
                    std::cout << "the carrier declares no inner stream for the primary\n";
            }

            if (recovered) {
                if (fslot)
                    std::cout << "payload codec: chacha20/raw-deflate; stream parameters read from the carrier's inline "
                                 "parameter records, validated against the containers\n";
                else
                    std::cout << "payload codec: chacha20/raw-deflate; stream parameters recovered from the stub, "
                                 "validated against the containers\n";

                for (const char* slot : { "record 0 outer", "other slots" }) {
                    const chacha::Stream& s = slot[0] == 'r' ? streams.primary : streams.secondary;
                    std::cout << "  " << slot << ": counter " << s.counter0 << ", constants " << hex_bytes(little_endian(s.constants))
                              << ", key " << hex_bytes(little_endian(s.key)) << ", nonce " << hex_bytes(little_endian(s.nonce)) << '\n';
                }
            } else if (sel) {
                std::cout << "payload codec: chacha20/raw-deflate, key-set " << chacha::key_set_name(sel->set)
                          << ", primary " << chacha::variant_name(sel->variant) << '\n';
                streams = chacha::streams_of(*sel);
            } else {
                // The record names are visible without the slot0 cipher, and the code-block slot
                // is the legacy/modern discriminator: modern builds carry one, legacy builds (which
                // may still have a bbt slot) do not. A code-block record we cannot decode means the
                // stream parameters are neither recoverable from the stub nor built in.
                const bool modern = std::any_of(rows.begin(), rows.end(), [](const Row& r) {
                    return r.name == chacha::kCodeBlockLabel;
                });

                if (modern) {
                    std::string why = "records include a modern '" + std::string(chacha::kCodeBlockLabel) +
                                      "' slot but its stream parameters are not recoverable from the stub or the inline "
                                      "parameter records, and none of the " + std::to_string(chacha::key_set_count()) +
                                      " built-in ChaCha key-set(s) decodes record 0";

                    if (inner)     // a masked-labels carrier: record 0's inner stream came from the file itself
                        why += "; its inner stream, built from the first section at " + hex(envelope.key_offset) + "/" +
                               hex(envelope.nonce_offset) + ", does not decode record 0 either";

                    throw FormatError(why);
                }

                std::cout << "payload codec: xor/lzss (legacy)\n";
            }

            const Decoder decoder{ data, codec, streams, sel ? std::optional<std::size_t>(sel->set) : std::nullopt, inner,
                                   codec == Codec::Legacy ? legacy::extract_keys(data, rows) : legacy::Keys{} };

            std::vector<pe::Module> modules;
            std::optional<std::vector<Bytes>> code_block;
            std::optional<pe::Module> bbt_module;
            for (std::size_t i = 0; i < rows.size(); ++i) {
                auto regions = decoder.decode(rows[i], i);

                if (codec == Codec::ChaCha && rows[i].name == chacha::kCodeBlockLabel) {
                    if (code_block || rows[i].tag != chacha::kCodeBlockTag)
                        throw FormatError("code-block: expected a unique type-2 record");

                    code_block = std::move(regions);
                } else if (codec == Codec::ChaCha && rows[i].name == chacha::kBbtLabel) {
                    if (bbt_module)
                        throw FormatError("bbt: expected a unique record");

                    auto mod = pe::extract_module(i, regions);
                    if (!mod)
                        throw FormatError("bbt: record is not a compact module");

                    bbt_module = std::move(*mod);
                } else if (auto mod = pe::extract_module(i, regions)) {
                    modules.push_back(std::move(*mod));
                }
            }

            if (modules.empty())
                throw FormatError("no module records identified");

            auto& main_module = *std::max_element(modules.begin(), modules.end(), [](const pe::Module& a, const pe::Module& b) {
                return a.weight() < b.weight();
            });

            std::cout << "main module: rec" << main_module.idx << ", " << main_module.sections.size() << " sections\n";

            if (code_block) {
                std::optional<chacha::KeyMaterial> km;

                if (bbt_module) {
                    try {
                        km = bbt::derive_key(*bbt_module);
                        std::cout << "  code-block key derived from bbt: key " << hex_bytes(km->key) << " nonce "
                                  << hex_bytes(km->nonce) << " counter " << km->counter;

                        if (km->constants != chacha::kConstants)     // 2026-12: the constants are a cipher parameter
                            std::cout << ", constants " << hex_bytes(little_endian(km->constants));

                        std::cout << '\n';
                    } catch (const std::exception& e) {
                        std::cout << "  [warn] bbt key derivation failed: " << e.what() << '\n';
                    }
                }

                if (!km)
                    std::cout << "  [warn] falling back to the built-in code-block key\n";

                // The entry key of the AES-CTR layout comes from the bbt module when there is one.
                const pe::Module* bbt = bbt_module ? &*bbt_module : nullptr;
                std::string note;
                std::optional<chacha::CodeBlock> cb;

                if (km) {
                    cb = chacha::parse_code_block(*code_block, *km, bbt, &note);
                } else {
                    for (std::size_t set = 0; set < chacha::key_set_count() && !cb; ++set) {
                        if (!chacha::has_code_block_stream(set))
                            continue;

                        try {
                            cb = chacha::parse_code_block(*code_block, set, bbt, &note);
                        } catch (const FormatError&) {}
                    }

                    if (!cb)
                        throw FormatError("code-block: no built-in key set decodes the table");
                }

                if (!note.empty())
                    std::cout << "  " << note << '\n';

                std::vector<pe::Patch> patches;
                patches.reserve(cb->entries.size());

                for (const auto& e : cb->entries)
                    patches.push_back({ e.rva, e.bytes });

                pe::apply_patches(main_module.sections, patches);
                std::cout << "  code-block: restored " << patches.size() << " function entries"
                          << (cb->decoded.empty() ? "" : " (AES-CTR entries)") << '\n';
            } else if (codec == Codec::ChaCha && decoder.inner) {
                throw FormatError("code-block: layered ChaCha carrier has no code-block record");
            }

            const auto out = pe::rebuild(main_module, packed);

            if (!out.version)
                std::cout << "[warn] no VS_VERSION_INFO resource, naming output _unpacked\n";

            const auto out_path = outdir / (path.stem().string() + "_" + out.version.value_or("unpacked") + ".exe");
            write_file(out_path, out.file);
            std::cout << "wrote " << out_path.string() << " (" << hex(out.file.size()) << " bytes)\n";
            return 0;
        }
    }
}

int main(int argc, char** argv)
{
    int rc;

    try {
        rc = ncg::run(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "FATAL: " << e.what() << '\n';
        rc = 1;
    }

    if (rc != 0) {
        DWORD pids[2];
        if (GetConsoleProcessList(pids, 2) <= 1) {
            std::cerr << "\nUnpacking failed. Press any key to close...";
            (void)_getch();
        }
    }

    return rc;
}
