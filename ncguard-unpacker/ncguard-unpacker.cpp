// ncguard-unpacker: recovers the original AMD64 PE image from an ncguard-packed executable.
// Records are framed the same way for both codecs; only the outer layer and compressor differ:
//   legacy: 48-byte XOR keys recovered from the stub + LZSS
//   chacha: fixed ChaCha layers (primary layered or outer only) + raw DEFLATE

#include "bbt.h"
#include "chacha.h"
#include "legacy.h"
#include "pe.h"

#include <iomanip>
#include <iostream>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <conio.h>

namespace ncg {
    namespace {
        enum class Codec { Legacy, ChaCha };

        struct Decoder {
            const Bytes& data;
            Codec codec;
            chacha::Variant variant;
            std::size_t set;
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
                    chacha::strip(buf, idx, 0, variant, set);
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
                             "The payload codec (legacy XOR/LZSS or ChaCha20/raw-DEFLATE) is detected automatically.\n";
                return 2;
            }

            const fs::path exe_dir = fs::absolute(argv[0]).parent_path();
            const fs::path path = fs::absolute(argv[1]);
            const fs::path outdir = argc > 2 ? fs::absolute(argv[2]) : exe_dir;
            fs::create_directories(outdir);

            const Bytes data = read_file(path);
            const pe::PackedHeaders packed = pe::parse_packed_headers(data);
            std::cout << "packed: " << path.string() << " (" << hex(data.size()) << " bytes)\n";

            const auto rows = find_records_table(data);
            std::cout << "records table: " << rows.size() << " rows\n";

            for (std::size_t i = 0; i < rows.size(); ++i)
                std::cout << "  [" << i << "] tag " << unsigned(rows[i].tag) << " ptr " << hex(rows[i].ptr) << " len "
                          << hex(rows[i].len) << " hash " << hex(rows[i].hash) << " name " << std::quoted(rows[i].name) << '\n';

            const auto sel = chacha::detect(data, rows[0]);
            const Codec codec = sel ? Codec::ChaCha : Codec::Legacy;

            if (sel) {
                std::cout << "payload codec: chacha20/raw-deflate, key-set " << chacha::key_set_name(sel->set)
                          << ", primary " << chacha::variant_name(sel->variant) << '\n';
            } else {
                // The record names are visible without the slot0 cipher, and the code-block slot
                // is the legacy/modern discriminator: modern builds carry one, legacy builds (which
                // may still have a bbt slot) do not. A code-block record we cannot decode means the
                // packer-wide whole-image keys changed.
                const bool modern = std::any_of(rows.begin(), rows.end(), [](const Row& r) {
                    return r.name == chacha::kCodeBlockLabel;
                });

                if (modern)
                    throw FormatError("records include a modern '" + std::string(chacha::kCodeBlockLabel) +
                                      "' slot but none of the " + std::to_string(chacha::key_set_count()) +
                                      " built-in ChaCha key-set(s) decode record 0 - the packer-wide whole-image keys "
                                      "changed; add the new set to kKeySets in chacha.cpp (recovering them requires stub emulation)");

                std::cout << "payload codec: xor/lzss (legacy)\n";
            }

            const Decoder decoder{ data, codec, sel ? sel->variant : chacha::Variant::Layered, sel ? sel->set : 0,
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
                                  << hex_bytes(km->nonce) << " counter " << km->counter << '\n';
                    } catch (const std::exception& e) {
                        std::cout << "  [warn] bbt key derivation failed: " << e.what() << '\n';
                    }
                }

                if (!km)
                    std::cout << "  [warn] falling back to the built-in code-block key\n";

                const auto cb = km ? chacha::parse_code_block(*code_block, *km) : chacha::parse_code_block(*code_block, decoder.set);
                std::vector<pe::Patch> patches;
                patches.reserve(cb.entries.size());

                for (const auto& e : cb.entries)
                    patches.push_back({ e.rva, e.bytes });

                pe::apply_patches(main_module.sections, patches);
                std::cout << "  code-block: restored " << patches.size() << " function entries\n";
            } else if (codec == Codec::ChaCha && decoder.variant == chacha::Variant::Layered) {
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
