#include "masked.h"

#include "crypto.h"

#include <algorithm>
#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace ncg::masked {
    namespace {
        struct Record {
            U32 rva;
            std::size_t offset;
        };

        struct ByteStore {
            U32 rva, disp;
            Byte value;
        };

        std::vector<ByteStore> byte_stores(const pe::Module& mod)
        {
            std::vector<ByteStore> out;

            for (const auto& s : mod.sections) {
                if (!(s.chars & pe::kScnExecute))
                    continue;

                const auto d = s.body();

                for (std::size_t i = 0; i + 3 <= d.size(); ++i) {
                    const Byte modrm = d[i + 1];

                    if (d[i] != 0xc6 || modrm >= 0xc0 || (modrm >> 3) & 7)
                        continue;

                    std::size_t at = i + 2;
                    U32 disp = 0;

                    if ((modrm & 7) == 4) {
                        if (d[at] != 0x24)
                            continue;

                        ++at;
                    } else if (modrm == 0x05) {
                        continue;
                    }

                    switch (modrm >> 6) {
                        case 1:
                            disp = U32(std::int8_t(d[at++]));
                            break;
                        case 2:
                            disp = load_u32(&d[at]);
                            at += 4;
                            break;
                        default:
                            break;
                    }

                    if (at < d.size())
                        out.push_back({ s.rva + U32(i), disp, d[at] });
                }
            }

            return out;
        }

        // 32 stores whose displacements rise by one, stores in between that do not continue the run are skipped.
        std::vector<Bytes> key_candidates(const std::vector<ByteStore>& stores)
        {
            constexpr std::size_t kKeyBytes = 32;
            constexpr U32 kRunGap = 0x2000;
            std::vector<Bytes> out;

            for (std::size_t i = 0; i < stores.size(); ++i) {
                Bytes raw{ stores[i].value };
                U32 expect = stores[i].disp + 1, rva = stores[i].rva;

                for (std::size_t j = i + 1; j < stores.size() && raw.size() < kKeyBytes && stores[j].rva - rva <= kRunGap; ++j)
                    if (stores[j].disp == expect) {
                        raw.push_back(stores[j].value);
                        ++expect;
                        rva = stores[j].rva;
                    }

                if (raw.size() == kKeyBytes && std::find(out.begin(), out.end(), raw) == out.end())
                    out.push_back(std::move(raw));
            }

            return out;
        }

        struct Layout {
            std::size_t prefix, meta_size, payload_at, pad_size, terminator;

            std::size_t image_len(U32 len) const
            {
                return std::size_t(len) - prefix;
            }

            bool len_ok(U32 len) const
            {
                const U64 image = U64(len) - prefix;
                return len >= prefix && 16 <= image && image <= 24;
            }
        };

        constexpr Layout kClassic{ 0, 50, 62, 2, 64 }, kFull{ 4, 48, 60, 4, 68 }, kPrefixed44{ 4, 32, 44, 4, 52 };

        struct Profile {
            std::string_view layout, generation;
            Layout lay;
            const char* entry_key_hex;
        };

        constexpr std::array<Profile, 3> kProfiles = { {
            { "classic", "2026-12", kClassic, "c9a147bef577f6e7cb7adfc5795b06a02ab0212eacb63d6b02b919ac62086513" },
            { "prefixed-60", "2026-12-09", kFull, "c186602b6e9959a41b076e2a6e477bb75422cce1d3fed3a46229a9fde8f57e32" },
            { "prefixed-44", "2026-12-16", kPrefixed44, "89c6f0be9e103d5bd68c44ab5a5f3a61d495a9a9c07286d45621418e03507a2b" },
        } };

        // First byte of a record's entry under a candidate entry key.
        Byte first_entry_byte(const Bytes& entry_key, const Bytes& stream, const Record& r, const Layout& lay)
        {
            const Byte* meta = stream.data() + r.offset + 12;
            const Bytes digest = crypto::blake2s({ meta, lay.meta_size }, entry_key);
            std::array<Byte, 16> iv, block;
            std::copy_n(meta + lay.meta_size - 16, iv.size(), iv.begin());
            std::copy_n(stream.data() + r.offset + lay.payload_at, block.size(), block.begin());
            crypto::aes128_ctr_xor(block, std::span<const Byte>(digest).first(16), iv);
            return block[0];
        }

        bool is_rex(Byte b)
        {
            return (b & 0xf0) == 0x40;
        }

        bool entry_key_fits(const Bytes& key, const Bytes& stream, const std::vector<Record>& records, const Layout& lay)
        {
            const std::size_t quick = std::min<std::size_t>(8, records.size()), full = std::min<std::size_t>(64, records.size());
            const std::size_t quick_limit = quick * 3 / 8, full_limit = full / 4;
            std::size_t plain = 0;

            for (std::size_t i = 0; i < full; ++i) {
                plain += !is_rex(first_entry_byte(key, stream, records[i], lay));

                if (plain > (i < quick ? quick_limit : full_limit))
                    return false;
            }

            return true;
        }

        std::optional<Bytes> recover_entry_key(const pe::Module& bbt, const Bytes& stream, const std::vector<Record>& records,
                                               const Layout& lay)
        {
            const std::vector<Bytes> raws = key_candidates(byte_stores(bbt));
            std::vector<std::vector<Bytes>> passed(raws.size());

            // Slots in task order, masks in mask order: the same hits list as the sequential scan.
            ncg::parallel_for(raws.size(), [&](std::size_t i) {
                for (U32 mask = 0; mask < 256; ++mask) {
                    Bytes key(raws[i]);

                    for (Byte& b : key)
                        b ^= Byte(mask);

                    if (entry_key_fits(key, stream, records, lay))
                        passed[i].push_back(std::move(key));
                }
            });

            std::vector<Bytes> hits;

            for (const auto& slot : passed)
                for (const auto& key : slot)
                    if (std::find(hits.begin(), hits.end(), key) == hits.end())
                        hits.push_back(key);

            if (hits.size() == 1)
                return hits.front();

            return std::nullopt;
        }

        constexpr std::size_t kDescriptorSize = 0x21, kDescriptorLabel = 13, kDescriptors = 0xb8, kSlotCapacity = 10;
        constexpr std::size_t kEnvelopeEnd = 0x232, kBlockSize = 0x128;
        constexpr std::size_t kCount = 0xa0, kCountKey = 0x14, kSlotKeys = 0x18, kNameMasks = 0x58;
        constexpr std::size_t kKeyOffset = 0x21e, kKeyOffsetKey = 0x120, kNonceOffset = 0x22e, kNonceOffsetKey = 0x124;
        constexpr std::array<std::size_t, 3> kProbed = { 0x2c, 0x3c, 0x54 };
        constexpr std::array<Byte, 13> kLocator = { 0xe8, 0, 0, 0, 0, 0x58, 0x48, 0x05, 8, 0, 0, 0, 0xc3 };

        struct Section {
            U32 vsize, rva, raw_size, raw;
        };

        struct Packed {
            U64 base;
            std::vector<Section> sections;
        };

        Packed packed_layout(const Bytes& data)
        {
            const View p(data);
            const std::size_t nt = std::size_t(p.d(0x3c)), table = nt + 24 + p.w(nt + 20), count = p.w(nt + 6);
            p.require(0, table + count * 40);

            Packed out{ p.q(nt + 24 + 0x18), {} };

            for (std::size_t k = 0; k < count; ++k) {
                const std::size_t at = table + k * 40;
                out.sections.push_back({ p.d(at + 8), p.d(at + 12), p.d(at + 16), p.d(at + 20) });
            }

            return out;
        }

        std::optional<std::size_t> file_offset(const Packed& pe, U64 rva)
        {
            for (const auto& s : pe.sections)
                if (rva >= s.rva && rva - s.rva < s.raw_size)
                    return std::size_t(s.raw + (rva - s.rva));

            return {};
        }

        std::span<const Byte> raw_of(const Bytes& data, const Section& s)
        {
            if (s.raw > data.size())
                throw FormatError("the first section starts past the end of the file");

            return std::span<const Byte>(data).subspan(s.raw, std::min<U64>(s.raw_size, data.size() - s.raw));
        }

        template <std::size_t N>
        std::vector<std::size_t> find_all(std::span<const Byte> hay, const std::array<Byte, N>& needle, std::size_t from = 0)
        {
            std::vector<std::size_t> hits;
            const auto begin = hay.begin() + std::min(from, hay.size());

            for (auto it = std::search(begin, hay.end(), needle.begin(), needle.end()); it != hay.end();
                 it = std::search(std::next(it), hay.end(), needle.begin(), needle.end()))
                hits.push_back(std::size_t(it - hay.begin()));

            return hits;
        }

        // RVA of the first TLS callback: one of the values the key block's first words are tied to.
        std::optional<U32> tls_callback_rva(const Bytes& data, const Packed& pe)
        {
            try {
                const View p(data);
                const std::size_t opt = std::size_t(p.d(0x3c)) + 24;
                const U32 directory = p.d(opt + 0x70 + 9 * 8);
                if (!directory)
                    return {};

                const auto tls = file_offset(pe, directory);
                if (!tls)
                    return {};

                const auto list = file_offset(pe, p.q(*tls + 24) - pe.base);
                if (!list)
                    return {};

                const U64 callback = p.q(*list) - pe.base;
                return callback <= 0xffffffffu ? std::optional<U32>(U32(callback)) : std::nullopt;
            } catch (const FormatError&) {
                return {};
            }
        }

        U32 name_hash(std::string_view name)
        {
            U32 crc = 0x75d48dde;
            for (const char c : name) {
                crc ^= U32(Byte(c)) << 24;

                for (int bit = 0; bit < 8; ++bit)
                    crc = crc & 0x80000000u ? (crc << 1) ^ 0x04c11db7u : crc << 1;
            }

            return crc;
        }

        Envelope locate(const Bytes& data, const Packed& pe)
        {
            if (pe.sections.empty())
                throw FormatError("the file has no sections");

            const Section& first = pe.sections.front();
            const auto section = raw_of(data, first);
            Envelope env;

            for (const std::size_t off : find_all(section, kLocator)) {
                if (off + kLocator.size() + 8 <= section.size() && load_le(section.data() + off + kLocator.size(), 8) == pe.base) {
                    env.blob = first.raw + off + kLocator.size();
                    break;
                }
            }

            if (!env.blob)
                throw FormatError("no locator gadget followed by the image base");

            const View v(data);
            v.require(env.blob, kEnvelopeEnd);

            // The key block begins with (envelope field ^ known value ^ 0xffffffff) for three fields whose values the PE header gives, which identifies it independently of any second gadget.
            std::vector<std::size_t> blocks;
            if (const auto callback = tls_callback_rva(data, pe); callback && *callback > first.rva) {
                std::array<Byte, 12> probe{};
                const U32 known[3] = { first.rva, first.vsize, *callback - first.rva };

                for (std::size_t k = 0; k < kProbed.size(); ++k)
                    store_le(probe.data() + 4 * k, v.d(env.blob + kProbed[k]) ^ known[k] ^ 0xffffffffu, 4);

                for (const std::size_t off : find_all(section, probe, env.blob - first.raw + kEnvelopeEnd - 4))
                    blocks.push_back(first.raw + off - 4);
            }

            if (blocks.empty())
                for (const std::size_t off : find_all(section, kLocator))
                    if (first.raw + off + kLocator.size() > env.blob) {
                        blocks.push_back(first.raw + off + kLocator.size());
                        break;
                    }

            if (blocks.size() != 1)
                throw FormatError("no unique key block for the envelope at " + hex(env.blob));

            env.block = blocks[0];
            v.require(env.block, kBlockSize);

            const auto field = [&](std::size_t at, std::size_t key) { return v.d(env.blob + at) ^ v.d(env.block + key) ^ 0xffffffffu; };
            env.key_offset = field(kKeyOffset, kKeyOffsetKey);
            env.nonce_offset = field(kNonceOffset, kNonceOffsetKey);
            return env;
        }

        std::vector<Row> read_table(const Bytes& data, const Envelope& env, const Section& first)
        {
            const View v(data);
            const auto field = [&](std::size_t at, std::size_t key) { return v.d(env.blob + at) ^ v.d(env.block + key) ^ 0xffffffffu; };
            const U32 count = field(kCount, kCountKey);

            if (count < 1 || count > kSlotCapacity)
                throw FormatError("key block: descriptor count " + std::to_string(count) + " outside 1.." + std::to_string(kSlotCapacity));

            constexpr std::size_t kLabelSize = kDescriptorSize - kDescriptorLabel;
            std::vector<Row> rows;

            for (U32 i = 0; i < count; ++i) {
                const std::size_t at = env.blob + kDescriptors + i * kDescriptorSize;
                const U32 key = v.d(env.block + kSlotKeys + 4 * i) ^ 0xffffffffu;
                std::array<Byte, kDescriptorSize> row{};

                for (std::size_t j = 0; j < kDescriptorSize; ++j)
                    row[j] = Byte(data[at + j] ^ Byte(key >> (8 * (j % 4))));

                for (std::size_t j = 0; j < kLabelSize; ++j)
                    row[kDescriptorLabel + j] ^= data[env.block + kNameMasks + i * kLabelSize + j];

                Row r{ row[0], load_u32(&row[1]), load_u32(&row[5]), load_u32(&row[9]), {} };
                std::size_t j = kDescriptorLabel;

                for (; j < kDescriptorSize && row[j] >= 0x20 && row[j] < 0x7f; ++j)
                    r.name.push_back(static_cast<char>(row[j]));

                const bool padded = std::all_of(row.begin() + std::ptrdiff_t(j), row.end(), [](Byte b) { return !b; });
                const bool hash_ok = r.hash == (r.name.empty() ? 0 : name_hash(r.name));
                const bool inside = U64(r.ptr) + r.len <= first.raw_size;

                if (r.tag > 4 || r.len < 4 || !padded || !hash_ok || !inside)
                    throw FormatError("key block: slot " + std::to_string(i) + " does not decode to a valid descriptor");

                if (U64(first.raw) + r.ptr < kPayloadDelta)
                    throw FormatError("key block: slot " + std::to_string(i) + " starts inside the headers");

                r.ptr = U32(U64(first.raw) + r.ptr - kPayloadDelta);
                rows.push_back(std::move(r));
            }

            return rows;
        }

        Bytes mixed(std::span<const Byte> section, std::size_t source, std::size_t mask, std::size_t width, std::size_t length)
        {
            if (std::max(source, mask) > section.size() || width > section.size() - std::max(source, mask))
                throw FormatError("the primary's inner stream material lies outside the first section's raw data");

            Bytes m(width);
            for (std::size_t i = 0; i < width; ++i)
                m[i] = Byte(section[source + i] ^ section[mask + i]);

            if (m[0] % 15 + length > width)
                throw FormatError("the primary's inner stream material is inconsistent");

            return Bytes(m.begin() + m[0] % 15, m.begin() + m[0] % 15 + length);
        }

        void read_inner_stream(Envelope& env, std::span<const Byte> section)
        {
            if (!env.key_offset && !env.nonce_offset)
                return;

            if (!env.key_offset || !env.nonce_offset || env.key_offset > section.size() || section.size() - env.key_offset < 16)
                throw FormatError("the primary's inner stream offsets are inconsistent");

            const U32 key_at = env.key_offset, nonce_at = env.nonce_offset;
            env.inner = chacha::make_stream(section.subspan(key_at, 16), mixed(section, key_at, 0x60, 50, 32),
                                            mixed(section, nonce_at, 0x120, 30, 12), 2);
        }
    }

    std::vector<Row> find_records_table(const Bytes& data, Envelope& env)
    {
        const Packed pe = packed_layout(data);
        Envelope found = locate(data, pe);
        auto rows = read_table(data, found, pe.sections.front());
        read_inner_stream(found, raw_of(data, pe.sections.front()));
        env = std::move(found);
        return rows;
    }

    chacha::CodeBlock decode_code_block(Bytes stream, const pe::Module* bbt, std::string* note)
    {
        const View v(stream);

        const auto parse = [&](const Layout& lay) -> std::optional<std::vector<Record>> {
            const std::size_t stride = lay.payload_at + lay.pad_size;
            std::vector<Record> records;
            std::size_t cursor = 0;

            while (cursor + stride <= stream.size()) {
                const U32 rva = v.d(cursor), len = v.d(cursor + 4);
                if (!rva)
                    break;

                if (!lay.len_ok(len) || cursor + lay.payload_at + len + lay.pad_size > stream.size() ||
                    v.get(cursor + lay.payload_at + len, lay.pad_size))
                    return {};

                records.push_back({ rva, cursor });
                cursor += stride + len;
            }

            if (records.empty() || stream.size() - cursor != lay.terminator ||
                std::any_of(stream.begin() + std::ptrdiff_t(cursor), stream.end(), [](Byte b) { return b != 0; }))
                return {};

            return records;
        };

        std::array<std::optional<std::vector<Record>>, kProfiles.size()> parsed;
        std::vector<std::size_t> fits;

        for (std::size_t i = 0; i < kProfiles.size(); ++i) {
            parsed[i] = parse(kProfiles[i].lay);

            if (parsed[i])
                fits.push_back(i);
        }

        if (fits.empty())
            throw FormatError("code-block: no record layout parses");

        if (fits.size() > 1) {
            std::vector<std::size_t> plausible;

            for (const std::size_t i : fits) {
                const Byte b = first_entry_byte(from_hex(kProfiles[i].entry_key_hex), stream, { v.d(0), 0 }, kProfiles[i].lay);

                if (is_rex(b) || (b & 0xf8) == 0x50)
                    plausible.push_back(i);
            }

            if (plausible.size() != 1)
                throw FormatError("code-block: ambiguous record layout");

            fits = plausible;
        }

        const Profile& profile = kProfiles[fits.front()];
        const Layout& lay = profile.lay;
        std::vector<Record> records = std::move(*parsed[fits.front()]);
        std::sort(records.begin(), records.end(), [](const Record& a, const Record& b) { return a.rva < b.rva; });

        for (std::size_t k = 1; k < records.size(); ++k)
            if (records[k].rva < U64(records[k - 1].rva) + lay.image_len(v.d(records[k - 1].offset + 4)))
                throw FormatError("code-block: overlapping entry at " + hex(records[k].rva));

        Bytes entry_key = from_hex(profile.entry_key_hex);
        const std::optional<Bytes> recovered = bbt ? recover_entry_key(*bbt, stream, records, lay) : std::nullopt;

        if (recovered)
            entry_key = *recovered;

        if (note) {
            if (recovered)
                *note = "code-block entry key recovered from the bbt module";
            else if (profile.lay.prefix == 0)     // the classic layout is the only one without a prefix
                *note = bbt ? "[warn] code-block entry key not recoverable from the bbt module; using the built-in one"
                            : "code-block entry key: built-in (the carrier has no bbt module)";
            else
                *note = std::string("[warn] code-block entry key: built-in constant of the ") + std::string(profile.generation) +
                        " record layout " + std::string(profile.layout) + " (no recovery from the module yet)";
        }

        chacha::CodeBlock cb;
        std::vector<std::size_t> offsets;
        cb.decoded.reserve(records.size() * 24);

        for (const auto& r : records) {
            const Byte* meta = stream.data() + r.offset + 12;
            const std::size_t stored = v.d(r.offset + 4), len = lay.image_len(v.d(r.offset + 4)), at = cb.decoded.size();

            // The cipher runs over the whole length field (the prefixed layouts: including the prefix), then the prefix goes.
            const Bytes digest = crypto::blake2s({ meta, lay.meta_size }, entry_key);
            std::array<Byte, 16> iv;
            std::copy_n(meta + lay.meta_size - 16, iv.size(), iv.begin());

            cb.decoded.resize(at + stored);
            std::copy_n(stream.data() + r.offset + lay.payload_at, stored, cb.decoded.begin() + std::ptrdiff_t(at));
            crypto::aes128_ctr_xor(std::span<Byte>(cb.decoded).subspan(at, stored), std::span<const Byte>(digest).first(16), iv);
            std::move(cb.decoded.begin() + std::ptrdiff_t(at + lay.prefix), cb.decoded.begin() + std::ptrdiff_t(at + stored),
                      cb.decoded.begin() + std::ptrdiff_t(at));
            cb.decoded.resize(at + len);
            offsets.push_back(at);
        }

        for (std::size_t k = 0; k < records.size(); ++k)
            cb.entries.push_back({ records[k].rva,
                                   std::span<const Byte>(cb.decoded).subspan(offsets[k], lay.image_len(v.d(records[k].offset + 4))) });

        cb.stream = std::move(stream);
        return cb;
    }
}
