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
//   chacha, 2026-12-16: the same carrier (labels NUL-terminated since 2026-12-11); code-block entries
//                      with 32 metadata bytes instead of 48, under a new table stream and entry key
// Legacy and the older ChaCha carriers give up their keys: the stub's stack frames (legacy XOR keys,
// 2026-12 stream parameters), the carrier's own bytes and the bbt module (code-block keys) are read from
// the file and validated; the built-in key sets in chacha.cpp and the built-in entry keys in masked.cpp
// are fallbacks and are reported as such.

#include "bbt.h"
#include "chacha.h"
#include "fullslot.h"
#include "legacy.h"
#include "masked.h"
#include "ncgpe.h"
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
                             "The generation (legacy XOR/LZSS, ChaCha20/raw-DEFLATE g38, 2026-12, 2026-12-09, 2026-12-16 or NCGPE 261218) is detected automatically.\n";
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
                        // ---- NCGPE 261218: the newest generation.  The carrier (outer descriptors and the per-row
                        // stream records) is read by ncgpe::find_records_table; every row decodes under its own
                        // stream like the other ChaCha generations.  One compact-pe row is the "image carrier": a
                        // section record's raw data holds the packed game image [preface][directory record][section
                        // records][FFFFFFFF], whose decode gives the main module; the tag-1 row beside it is the
                        // guard (bbt) module, and the one plain row that parses as a code-block table restores the
                        // function entries.  Without an image carrier the tag-0 module is the primary (a sub-carrier
                        // such as bb64.dll).
                        try {
                            const ncgpe::Carrier carrier = ncgpe::find_records_table(data);
                            std::cout << "records table: " << carrier.rows.size() << " rows (NCGPE 261218: anchor "
                                      << hex(carrier.anchor_rva) << ", runtime state " << hex(carrier.state_rva)
                                      << ", record getter " << hex(carrier.getter_rva) << ", stream table " << hex(carrier.table_rva)
                                      << ", one decrypt wrapper per stream record)\n";

                            for (std::size_t i = 0; i < carrier.rows.size(); ++i)
                                std::cout << "  [" << i << "] tag " << unsigned(carrier.rows[i].tag) << " ptr " << hex(carrier.rows[i].ptr)
                                          << " len " << hex(carrier.rows[i].len) << " hash " << hex(carrier.rows[i].hash)
                                          << " name " << std::quoted(carrier.rows[i].name)
                                          << " stream K[" << carrier.stream_records[i] << "]\n";

                            std::cout << "payload codec: chacha20/raw-deflate; every row decodes under its own stream "
                                         "record from the carrier's stream table, validated against the runtime-state mirrors\n";

                            // ---- every row: decode under its stream, then classify into the image carrier,
                            // compact-PE modules and plain files
                            std::vector<std::vector<Bytes>> decoded(carrier.rows.size());
                            std::optional<std::size_t> image_carrier, image_section;
                            std::vector<std::size_t> module_rows, file_rows;

                            for (std::size_t i = 0; i < carrier.rows.size(); ++i) {
                                const Decoder decoder{ data, Codec::ChaCha, chacha::Streams{ carrier.streams[i], carrier.streams[i] },
                                                       std::nullopt, nullptr, legacy::Keys{} };
                                decoded[i] = decoder.decode(carrier.rows[i], i);
                                const std::string_view kind = ncgpe::slot_kind(carrier.rows[i].tag, decoded[i]);

                                U64 blob_size = 0;
                                ncgpe::Sha256 sha;
                                for (const auto& r : decoded[i]) {
                                    blob_size += r.size();
                                    sha.update(r);
                                }

                                std::cout << "  slot " << i << " K[" << carrier.stream_records[i] << "] " << kind << ": "
                                          << decoded[i].size() << " records, " << blob_size << " bytes, sha256 "
                                          << hex_bytes(sha.finish()) << '\n';

                                const Row& row = carrier.rows[i];
                                std::optional<std::size_t> image;

                                if ((row.tag == 0 || row.tag == 1) && kind == "compact-pe") {
                                    for (std::size_t j = 1; j < decoded[i].size(); ++j) {
                                        const Bytes& section = decoded[i][j];
                                        if (section.size() > 12 && ncgpe::find_packed_image(std::span<const Byte>(section).subspan(12))) {
                                            if (image || image_carrier)
                                                throw FormatError("ncgpe: more than one slot carries a packed image");
                                            image = j;
                                        }
                                    }

                                    if (image) {
                                        image_carrier = i;
                                        image_section = image;
                                        continue;
                                    }

                                    module_rows.push_back(i);
                                    continue;
                                }

                                file_rows.push_back(i);
                            }

                            std::optional<std::size_t> primary_row;
                            for (const std::size_t i : module_rows)
                                if (carrier.rows[i].tag == 0) {
                                    if (image_carrier)
                                        throw FormatError("ncgpe: both an image carrier and a tag-0 primary module");
                                    if (primary_row)
                                        throw FormatError("ncgpe: tag-0 compact-pe rows " + std::to_string(*primary_row) + " and " +
                                                          std::to_string(i) + ": only one primary module is supported");
                                    primary_row = i;
                                }

                            if (!image_carrier && !primary_row)
                                throw FormatError("ncgpe: no packed image and no tag-0 primary module");

                            // ---- the modules: the tag-0 row is the primary without an image carrier; the one tag-1
                            // row beside the image carrier is the guard (bbt) module
                            std::vector<std::pair<std::size_t, pe::Module>> modules;
                            std::optional<pe::Module> bbt_module;
                            std::optional<std::size_t> bbt_row;

                            for (const std::size_t i : module_rows) {
                                auto mod = pe::extract_module(i, decoded[i]);
                                if (!mod)
                                    throw FormatError("ncgpe: compact-pe row " + std::to_string(i) + " is not a compact module");

                                if (carrier.rows[i].tag == 0) {
                                    modules.emplace_back(i, std::move(*mod));
                                } else if (!bbt_module) {
                                    bbt_module = std::move(*mod);
                                    bbt_row = i;
                                } else {
                                    throw FormatError("ncgpe: tag-1 compact-pe rows " + std::to_string(*bbt_row) + " and " +
                                                      std::to_string(i) + ": only one guard module is supported");
                                }
                            }

                            // ---- the main module: the decoded packed image, else the tag-0 module
                            std::optional<pe::Module> main_module;
                            std::size_t main_row = 0;

                            if (image_carrier) {
                                const Bytes& section = decoded[*image_carrier][*image_section];
                                const auto raw = std::span<const Byte>(section).subspan(12);
                                const auto records = ncgpe::find_packed_image(raw);     // the scan above found it here
                                if (!records)
                                    throw FormatError("ncgpe: the packed image of section " + std::to_string(*image_section) +
                                                      " did not survive the second pass");

                                std::cout << "image carrier: rec" << *image_carrier << ", " << decoded[*image_carrier].size() - 1
                                          << " sections, packed image in section " << *image_section - 1 << " (record "
                                          << *image_section << ")\n";
                                std::cout << "packed image: chain starts at section+" << hex(records->front().offset) << " ("
                                          << records->front().offset << " bytes in), " << records->size() << " records, trailer at section+"
                                          << hex(records->back().offset + 12 + records->back().csize) << '\n';

                                std::vector<Bytes> image_regions = ncgpe::decode_packed_image(raw, *records);
                                main_module = pe::extract_module(*image_carrier, image_regions);
                                main_row = *image_carrier;

                                if (!main_module)
                                    throw FormatError("ncgpe: the decoded packed image is not a compact module");
                            } else {
                                main_module = std::move(modules.front().second);
                                main_row = modules.front().first;
                            }

                            std::cout << "main module: rec" << main_row << ", " << main_module->sections.size() << " sections\n";

                            // ---- the code-block: the one plain row that parses as a code-block table (the key derived
                            // from the bbt module, else the built-in table streams)
                            const pe::Module* bbt = bbt_module ? &*bbt_module : nullptr;

                            if (bbt)
                                std::cout << "bbt module: rec" << *bbt_row << ", " << bbt->sections.size() << " sections\n";

                            // only a row of an unknown kind can be the code-block table; the key is derived from the
                            // bbt module when there is one, else the built-in table streams are tried
                            const auto may_be_code_block = [&](std::size_t i) {
                                const std::string_view kind = ncgpe::slot_kind(carrier.rows[i].tag, decoded[i]);
                                return kind != "compact-pe" && kind != "logo" && kind != "bb64" && kind != "option" &&
                                       kind != "date" && kind != "tag4-text" && kind != "table";
                            };

                            std::optional<chacha::KeyMaterial> km;

                            if (bbt_module && std::any_of(file_rows.begin(), file_rows.end(), may_be_code_block)) {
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

                                if (!km)
                                    std::cout << "  [warn] falling back to the built-in code-block key\n";
                            }

                            std::optional<chacha::CodeBlock> cb;
                            std::string note;
                            std::size_t cb_row = 0;

                            for (const std::size_t i : file_rows) {
                                if (!may_be_code_block(i))
                                    continue;

                                std::optional<chacha::CodeBlock> cand;
                                std::string cand_note;

                                if (km) {
                                    try {
                                        cand = chacha::parse_code_block(decoded[i], *km, bbt, &cand_note);
                                    } catch (const FormatError&) {}
                                }

                                for (std::size_t t = 0; t < chacha::code_block_table_count() && !cand; ++t) {
                                    try {
                                        cand = chacha::parse_code_block(decoded[i], chacha::code_block_table(t), bbt, &cand_note);
                                    } catch (const FormatError&) {}
                                }

                                if (cand) {
                                    if (cb)
                                        throw FormatError("ncgpe: more than one slot decodes as a code-block");

                                    cb = std::move(*cand);
                                    note = std::move(cand_note);
                                    cb_row = i;
                                } else {
                                    // a record of no known kind that is not a code-block table either: damaged
                                    // data or a content type this tool does not know - never drop it silently
                                    std::size_t total = 0;
                                    for (const auto& r : decoded[i])
                                        total += r.size();

                                    throw FormatError("ncgpe: record " + std::to_string(i) + " (" + std::to_string(decoded[i].size()) +
                                                      " records, " + std::to_string(total) + " bytes) is neither a known file type "
                                                      "nor a code-block table" + (total == 0 ? " (its container did not decode)" : ""));
                                }
                            }

                            if (cb) {
                                if (!note.empty())
                                    std::cout << "  " << note << '\n';

                                std::vector<pe::Patch> patches;
                                patches.reserve(cb->entries.size());

                                for (const auto& e : cb->entries)
                                    patches.push_back({ e.rva, e.bytes });

                                pe::apply_patches(main_module->sections, patches);
                                std::cout << "  code-block: rec" << cb_row << ", restored " << patches.size() << " function entries"
                                          << (cb->decoded.empty() ? "" : " (AES-CTR entries)") << '\n';
                            }

                            const auto out = pe::rebuild(*main_module, packed);

                            if (!out.version)
                                std::cout << "[warn] no VS_VERSION_INFO resource, naming output _unpacked\n";

                            const auto out_path = outdir / (path.stem().string() + "_" + out.version.value_or("unpacked") + ".exe");
                            write_file(out_path, out.file);
                            std::cout << "wrote " << out_path.string() << " (" << hex(out.file.size()) << " bytes)\n";
                            return 0;
                        } catch (const FormatError& ncgpe_error) {
                            throw FormatError(std::string(scan_error.what()) + "; no masked-labels envelope either (" +
                                              envelope_error.what() + "); no masked-slots table either (" + fullslot_error.what() +
                                              "); no NCGPE 261218 carrier either (" + ncgpe_error.what() + ")");
                        }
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
                    for (std::size_t table = 0; table < chacha::code_block_table_count() && !cb; ++table) {
                        try {
                            cb = chacha::parse_code_block(*code_block, chacha::code_block_table(table), bbt, &note);
                        } catch (const FormatError&) {}
                    }

                    if (!cb)
                        throw FormatError("code-block: no built-in table stream decodes the table");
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
