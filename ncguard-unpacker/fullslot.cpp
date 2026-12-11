#include "fullslot.h"

#include <algorithm>
#include <array>
#include <bit>
#include <map>
#include <optional>
#include <set>
#include <utility>

namespace ncg::fullslot {
    namespace {
        constexpr std::size_t kSlots = 10, kRecordSize = 0x21, kLabelOff = 0x0d, kMirrorSize = 0x19e;
        constexpr std::size_t kLabelMasks = 0x159;
        constexpr std::size_t kArrayOff = 0x2c;

        struct Sec {
            U32 rva, vsize, raw, raw_size, chars;
        };

        std::vector<Sec> sections(const Bytes& data)
        {
            const View p(data);
            const std::size_t nt = std::size_t(p.d(0x3c)), table = nt + 24 + p.w(nt + 20), count = p.w(nt + 6);
            p.require(0, table + count * 40);

            std::vector<Sec> out;
            for (std::size_t k = 0; k < count; ++k) {
                const std::size_t at = table + k * 40;
                out.push_back({ p.d(at + 12), p.d(at + 8), p.d(at + 20), p.d(at + 16), p.d(at + 36) });
            }

            return out;
        }

        const Sec* owner(const std::vector<Sec>& secs, U64 rva)
        {
            for (const auto& s : secs)
                if (rva >= s.rva && rva - s.rva < std::max<U64>(s.vsize, s.raw_size))
                    return &s;

            return nullptr;
        }

        // File offset of rva, demanding raw backing for the whole range (the loader reads it from the file too).
        std::optional<std::size_t> raw_at(const std::vector<Sec>& secs, const Bytes& data, U64 rva, U64 n)
        {
            for (const auto& s : secs) {
                if (s.raw_size && rva >= s.rva && rva - s.rva < s.raw_size && n <= s.raw_size - (rva - s.rva)) {
                    const std::size_t at = std::size_t(s.raw + (rva - s.rva));
                    if (at <= data.size() && n <= data.size() - at)
                        return at;
                }
            }

            return {};
        }

        std::size_t need_raw(const std::vector<Sec>& secs, const Bytes& data, U64 rva, U64 n, const char* what)
        {
            const auto at = raw_at(secs, data, rva, n);
            if (!at)
                throw FormatError(std::string("fullslot: ") + what + " rva " + hex(rva) + " has no raw backing");

            return *at;
        }

        std::optional<std::size_t> find_span(const Bytes& hay, std::span<const Byte> needle, std::size_t from, std::size_t to)
        {
            if (from > hay.size())
                return {};

            to = std::min(to, hay.size());
            if (needle.size() > to || from + needle.size() > to)
                return {};

            const auto it = std::search(hay.begin() + std::ptrdiff_t(from), hay.begin() + std::ptrdiff_t(to),
                                        needle.begin(), needle.end());
            return it == hay.begin() + std::ptrdiff_t(to) ? std::optional<std::size_t>() : std::optional<std::size_t>(std::size_t(it - hay.begin()));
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

        Bytes derive(std::span<const Byte> sec, U64 source, U64 mask, std::size_t width, std::size_t size)
        {
            if (std::max(source, mask) + width > sec.size())
                throw FormatError("fullslot: the primary's inner material lies outside the first section");

            const auto rot = [](U32 v, unsigned s) { return std::rotl(v, s); };
            const auto window = sec.subspan(mask, width);
            U32 acc = 0;

            for (std::size_t i = 0; i < width; ++i)
                acc = rot(acc ^ (U32(window[i]) << (8 * (i % 4))), 7);

            const U32 seed = acc ^ U32(width * 0x9e3779b1u), add = rot(seed, 11) | 1, multiply = rot(seed, 27) | 1;

            for (std::size_t i = 0; i < width; ++i) {
                acc = rot((acc ^ (U32(window[i]) << (8 * (i % 4)))) + add, 13);
                acc ^= acc >> 16;
            }

            Bytes mixed(sec.begin() + std::ptrdiff_t(source), sec.begin() + std::ptrdiff_t(source + width));

            for (std::size_t i = 0; i < width; i += 4) {
                U32 word = rot((acc ^ U32(i / 4)) + add, 13) * multiply;
                word ^= word >> 15;

                for (std::size_t j = 0; j < std::min<std::size_t>(4, width - i); ++j)
                    mixed[i + j] ^= Byte(word >> (8 * j));
            }

            const std::size_t start = mixed[0] % 15;
            if (start + size > width)
                throw FormatError("fullslot: the primary's inner material is inconsistent");

            return Bytes(mixed.begin() + std::ptrdiff_t(start), mixed.begin() + std::ptrdiff_t(start + size));
        }

        chacha::Stream record_state(const Bytes& data, std::size_t base)
        {
            return chacha::make_stream(std::span<const Byte>(data).subspan(base, 16),
                                       std::span<const Byte>(data).subspan(base + 40, 32),
                                       std::span<const Byte>(data).subspan(base + 70, 12), 1);
        }

        struct InlineCall {
            std::size_t site, base, target;
        };

        std::vector<InlineCall> inline_calls(const Bytes& data, std::size_t lo, std::size_t hi)
        {
            std::vector<InlineCall> out;

            for (std::size_t pos = lo; pos + 5 <= hi; ++pos) {
                if (data[pos] != 0xe8)
                    continue;

                const std::size_t target = std::size_t(std::int64_t(pos) + 5 + load_i32(&data[pos + 1]));
                if (lo <= target && target < pos)
                    out.push_back({ pos, pos + 5, target });
            }

            return out;
        }

        bool secondary_fits(std::span<const Byte> payload, const chacha::Stream& outer)
        {
            if (payload.size() < kFrameHeader + 4 || !chacha::trailer_decodes(payload, outer, nullptr))
                return false;

            const chacha::Streams streams{ outer, outer };
            Bytes part(payload.begin(), payload.begin() + std::ptrdiff_t(kFrameHeader));
            chacha::strip(part, 1, 0, streams, nullptr);
            const U32 comp = load_u32(&part[0]), decomp = load_u32(&part[4]), seed = load_u32(&part[8]);

            if (!comp || !decomp || comp > payload.size() - kFrameHeader - 4)
                return false;

            part.assign(payload.begin() + std::ptrdiff_t(kFrameHeader), payload.begin() + std::ptrdiff_t(kFrameHeader + comp));
            chacha::strip(part, 1, kFrameHeader, streams, nullptr);
            xor_frame_body(part, comp ^ decomp ^ seed);

            try {
                chacha::inflate(part, decomp);
                return true;
            } catch (const FormatError&) {
                return false;
            }
        }
    }

    Carrier find_records_table(const Bytes& data)
    {
        const View p(data);
        const std::size_t nt = std::size_t(p.d(0x3c)), opt = nt + 24;
        const U64 base = p.q(opt + 24);
        const auto secs = sections(data);
        if (secs.empty())
            throw FormatError("fullslot: the file has no sections");

        const Sec& s0 = secs.front();
        const std::size_t sec_lo = s0.raw, sec_hi = std::min(sec_lo + std::size_t(s0.raw_size), data.size());
        if (sec_lo > data.size() || sec_lo + std::size_t(s0.raw_size) > data.size())
            throw FormatError("fullslot: the first section has no complete raw backing");

        // ---- TLS directory, the single import and the runtime state behind the IAT
        const U32 tls_rva = p.d(opt + 112 + 9 * 8);
        if (!tls_rva || p.d(opt + 116 + 9 * 8) != 40)
            throw FormatError("fullslot: unsupported TLS directory");

        const std::size_t tls_at = need_raw(secs, data, tls_rva, 40, "TLS directory");
        U64 start = p.q(tls_at), end = p.q(tls_at + 8), index = p.q(tls_at + 16), callbacks = p.q(tls_at + 24);
        const U32 zero_fill = p.d(tls_at + 32), tls_chars = p.d(tls_at + 36);
        start -= base, end -= base, index -= base, callbacks -= base;

        if (zero_fill || tls_chars & ~0x00f00000u || (tls_chars >> 20) == 15)
            throw FormatError("fullslot: unsupported TLS flags/zero-fill");

        const Sec* tls_owner = owner(secs, tls_rva);
        if (!tls_owner || !(tls_owner->chars & 0x80000000u) || tls_owner->chars & 0x20000000u)
            throw FormatError("fullslot: the TLS owner must be writable and non-executable");

        if (start != tls_rva + 40 || end < start || index != end + 8 || callbacks != index + 8)
            throw FormatError("fullslot: unsupported TLS layout");

        const U32 cb = U32(p.q(need_raw(secs, data, callbacks, 8, "TLS callback array")) - base);
        const Sec* cb_owner = owner(secs, cb);
        if (!cb_owner || !(cb_owner->chars & 0x20000000u))
            throw FormatError("fullslot: the TLS callback is not executable");

        {
            const auto at = need_raw(secs, data, callbacks + 8, 0x100 - 8, "TLS callback array");
            if (std::any_of(data.begin() + std::ptrdiff_t(at), data.begin() + std::ptrdiff_t(at + 0x100 - 8), [](Byte b) { return b; }))
                throw FormatError("fullslot: unsupported callback array/reserved tail");
        }

        const U32 imp = p.d(opt + 112 + 1 * 8);
        if (!imp || p.d(opt + 116 + 1 * 8) != 40)
            throw FormatError("fullslot: requires one import descriptor");

        const std::size_t imp_at = need_raw(secs, data, imp, 40, "import directory");
        if (p.d(imp_at) || p.d(imp_at + 4) || p.d(imp_at + 8))
            throw FormatError("fullslot: unsupported import descriptor layout");

        const U32 name = p.d(imp_at + 12), iat = p.d(imp_at + 16);
        if (name != callbacks + 0x100 || iat != imp + 40 ||
            std::any_of(data.begin() + std::ptrdiff_t(imp_at + 20), data.begin() + std::ptrdiff_t(imp_at + 40), [](Byte b) { return b; }))
            throw FormatError("fullslot: unsupported import descriptor layout");

        std::size_t at = need_raw(secs, data, name, 1, "import name");
        std::size_t dll_len = 0;
        while (data[at + dll_len])
            ++dll_len;

        const U32 hint = p.d(need_raw(secs, data, iat, 8, "import hint/name"));
        if (hint != name + U32(dll_len) + 1)
            throw FormatError("fullslot: unsupported hint/name placement");

        at = need_raw(secs, data, hint + 2, 1, "import function name");
        std::size_t func_len = 0;
        while (data[at + func_len])
            ++func_len;
        if (hint + 2 + func_len + 1 != imp)
            throw FormatError("fullslot: import names do not end at the directory");

        {
            const auto term = need_raw(secs, data, iat + 8, 8, "IAT terminator");
            if (std::any_of(data.begin() + std::ptrdiff_t(term), data.begin() + std::ptrdiff_t(term + 8), [](Byte b) { return b; }))
                throw FormatError("fullslot: nonzero IAT terminator/reservation");
        }

        const U32 state = iat + 16;
        if (state < tls_owner->rva || state + 0x1160 > tls_owner->rva + tls_owner->vsize)
            throw FormatError("fullslot: the runtime state lies outside the TLS section");

        need_raw(secs, data, state, 0x1160, "runtime state");
        {
            const auto head = need_raw(secs, data, state, 8, "runtime state");
            if (std::any_of(data.begin() + std::ptrdiff_t(head), data.begin() + std::ptrdiff_t(head + 8), [](Byte b) { return b; }))
                throw FormatError("fullslot: the runtime state is not pristine");
        }
        {
            const auto z = need_raw(secs, data, state + 0x1034, 0x12c, "runtime state");
            if (std::any_of(data.begin() + std::ptrdiff_t(z), data.begin() + std::ptrdiff_t(z + 0x12c), [](Byte b) { return b; }))
                throw FormatError("fullslot: the runtime state is not pristine");
        }

        const U32 rel_rva = p.d(opt + 112 + 5 * 8), rel_size = p.d(opt + 116 + 5 * 8);
        if (!rel_rva || rel_size < 8)
            throw FormatError("fullslot: no base relocation directory");

        std::map<U32, U64> relocs;
        {
            std::size_t consumed = 0;
            const std::size_t dir_at = need_raw(secs, data, rel_rva, rel_size, "relocation directory");

            while (consumed < rel_size) {
                const std::size_t block = dir_at + consumed;
                const U32 page = p.d(block), size = p.d(block + 4);
                if (size < 8 || size % 2 || consumed + size > rel_size)
                    throw FormatError("fullslot: invalid relocation block");

                for (U32 off = 8; off < size; off += 2) {
                    const U16 e = p.w(block + off);

                    if (e >> 12 != 10)
                        continue;

                    const U32 slot = page + (e & 0x0fff);
                    const auto at2 = raw_at(secs, data, slot, 8);
                    if (!at2)
                        throw FormatError("fullslot: relocation slot " + hex(slot) + " has no raw backing");

                    if (!relocs.emplace(slot, p.q(*at2)).second)
                        throw FormatError("fullslot: duplicate relocation slot");
                }

                consumed += size;
            }
        }

        const std::map<U32, U32> required = { { tls_rva, U32(start) }, { U32(tls_rva + 8), U32(end) },
                                              { U32(tls_rva + 16), U32(index) }, { U32(tls_rva + 24), U32(callbacks) },
                                              { U32(callbacks), cb } };

        for (const auto& [slot, dest] : required) {
            const auto it = relocs.find(slot);
            if (it == relocs.end() || it->second != base + dest)
                throw FormatError("fullslot: missing or mismatched TLS relocation");
        }

        std::vector<U32> anchors;
        for (const auto& [slot, value] : relocs) {
            if (value != base || required.count(slot))
                continue;

            const Sec* o = owner(secs, slot);
            if (o && o->chars & 0x20000000u)
                anchors.push_back(slot);
        }

        if (anchors.size() != 1)
            throw FormatError("fullslot: expected one relocated image-base slot in an executable section, found " +
                              std::to_string(anchors.size()));

        const U32 anchor = anchors[0];

        for (const auto& [slot, value] : relocs) {
            if (required.count(slot) || slot == anchor)
                continue;

            if (slot < start || slot + 8 > end)
                throw FormatError("fullslot: unexplained relocation outside the TLS template");
        }

        std::vector<std::array<Byte, kRecordSize>> slots;
        for (std::size_t i = 0; i < kSlots; ++i) {
            const std::size_t at2 = need_raw(secs, data, state + 8 + i * kMirrorSize, kMirrorSize, "runtime state");
            std::array<Byte, kRecordSize> row;
            std::copy_n(data.begin() + std::ptrdiff_t(at2), kRecordSize, row.begin());

            for (std::size_t j = kRecordSize; j < kMirrorSize; ++j)
                if (data[at2 + j] != row[j % kRecordSize])
                    throw FormatError("fullslot: runtime-state slot " + std::to_string(i) + " does not repeat a descriptor");

            slots.push_back(row);
        }

        Bytes rows;
        rows.reserve(kSlots * kRecordSize);
        for (const auto& s : slots)
            rows.insert(rows.end(), s.begin(), s.end());

        const std::size_t array_at = [&] {
            const auto first = find_span(data, rows, std::size_t(need_raw(secs, data, anchor, 8, "anchor")) + 8, sec_hi);
            if (!first || *first < sec_lo + kArrayOff)
                throw FormatError("fullslot: descriptor array not found");

            if (find_span(data, rows, *first + 1, sec_hi))
                throw FormatError("fullslot: descriptor array is not unique");

            return *first;
        }();

        const U32 enc_count = p.d(array_at - 0x21);
        const std::size_t extent = kLabelMasks + 20 * kSlots;
        const std::size_t rows_at = array_at + rows.size();

        struct Table {
            std::size_t mask;
            U32 count, first_payload;
        };

        std::vector<Table> tables;
        std::size_t scan = rows_at + 15;

        while (scan < sec_hi) {
            const auto hit = find_span(data, std::span<const Byte>(rows).subspan(9, 4), scan, sec_hi);
            if (!hit)
                break;

            scan = *hit + 1;
            const std::size_t mask = *hit - 9;
            if (mask < rows_at + 15 || mask + extent > sec_hi || data[mask] != rows[0])
                continue;

            const U32 count = enc_count ^ p.d(mask - 15) ^ 0xffffffffu;
            if (!count || count > kSlots)
                continue;

            const U32 first_payload = load_u32(&rows[1]) ^ p.d(mask + 1);
            if (sec_lo + first_payload < mask + extent || sec_lo + first_payload >= sec_hi)
                continue;

            tables.push_back({ mask, count, first_payload });
        }

        struct Desc {
            Byte tag;
            U32 off, size, hash;
            std::string name;
        };

        std::vector<Desc> active;
        std::optional<Table> table;
        for (const auto& t : tables) {
            bool ok = true;
            std::vector<Desc> mine;

            for (std::size_t i = 0; i < t.count && ok; ++i) {
                std::array<Byte, kRecordSize> plain, smask;
                std::copy_n(data.begin() + std::ptrdiff_t(array_at + i * kRecordSize), kRecordSize, plain.begin());
                std::copy_n(data.begin() + std::ptrdiff_t(t.mask + i * kRecordSize), kRecordSize, smask.begin());

                for (std::size_t j = kLabelOff; j < kRecordSize; ++j)
                    smask[j] ^= data[t.mask + kLabelMasks + 20 * i + j - kLabelOff];

                for (std::size_t j = 0; j < kRecordSize; ++j)
                    plain[j] ^= smask[j];

                // Since 2026-12-11 the label is NUL-terminated before the 0x90 padding (one optional NUL).
                std::size_t len = kRecordSize - kLabelOff;
                while (len > 0 && plain[kLabelOff + len - 1] == 0x90)
                    --len;
                const bool nul_terminated = len > 0 && plain[kLabelOff + len - 1] == 0;
                if (nul_terminated)
                    --len;

                for (std::size_t j = kLabelOff + len + (nul_terminated ? 1u : 0u); j < kRecordSize && ok; ++j)
                    ok = plain[j] == 0x90;
                for (std::size_t j = 0; j < len && ok; ++j)
                    ok = plain[kLabelOff + j] != 0x90;

                const std::string label(plain.begin() + std::ptrdiff_t(kLabelOff),
                                        plain.begin() + std::ptrdiff_t(kLabelOff + len));
                ok = ok && std::all_of(label.begin(), label.end(), [](char c) { return c >= 0x20 && c < 0x7f; });

                const Desc d{ plain[0], load_u32(&plain[1]), load_u32(&plain[5]), load_u32(&plain[9]), label };
                ok = ok && d.tag <= 4;
                ok = ok && d.hash == (d.name.empty() ? 0u : name_hash(d.name));
                ok = ok && d.off > 0 && d.size > 4 && d.off <= s0.raw_size && d.size <= s0.raw_size - d.off;

                if (ok)
                    mine.push_back(d);
            }

            if (!ok)
                continue;

            std::sort(mine.begin(), mine.end(), [](const Desc& a, const Desc& b) { return a.off < b.off; });
            U64 reach = t.first_payload;

            for (std::size_t i = 0; i < t.count && ok; ++i) {
                ok = mine[i].off >= reach;
                reach = U64(mine[i].off) + mine[i].size;
            }

            if (!ok)
                continue;

            if (table)
                throw FormatError("fullslot: ambiguous slot-mask table");

            table = t;
            active = std::move(mine);
        }

        if (!table)
            throw FormatError("fullslot: no valid slot-mask table");

        const auto payload = [&](const Desc& d) {
            return std::span<const Byte>(data).subspan(sec_lo + d.off, d.size);
        };

        const std::size_t outer_lo = table->mask + extent, outer_hi = sec_lo + table->first_payload;
        std::vector<chacha::Stream> outer;
        std::vector<std::pair<chacha::Stream, chacha::Stream>> outer_pairs;

        for (const auto& c : inline_calls(data, outer_lo, outer_hi)) {
            if (c.base + 382 > outer_hi)
                break;

            const auto primary = record_state(data, c.base + 100), secondary = record_state(data, c.base + 300);
            if (std::all_of(active.begin() + 1, active.end(),
                            [&](const Desc& d) { return secondary_fits(payload(d), secondary); }))
                outer_pairs.emplace_back(primary, secondary);
        }

        if (outer_pairs.empty())
            throw FormatError("fullslot: no parameter records whose secondary state decodes the slots");

        std::map<std::pair<U32, U32>, std::set<std::pair<U32, U32>>> fields;
        std::vector<std::pair<U32, U32>> inner_sources;

        for (const auto& c : inline_calls(data, rows_at, table->mask)) {
            if (c.base + 0x34 > table->mask)
                break;

            const std::pair<U32, U32> high{ p.d(c.base + 0x20) ^ 0xffffffffu, p.d(c.base + 0x28) ^ 0xffffffffu };
            const auto known = fields.find(high);

            if (known != fields.end())
                for (const auto& [kf, nf] : known->second) {
                    const U32 key_at = kf ^ p.d(c.base + 0x2c) ^ 0xffffffffu, nonce_at = nf ^ p.d(c.base + 0x30) ^ 0xffffffffu;
                    if (key_at + 50 <= s0.raw_size && nonce_at + 30 <= s0.raw_size)
                        inner_sources.emplace_back(key_at, nonce_at);
                }

            if (c.base + 0xcc <= table->mask)
                fields[{ p.d(c.base + 0x60), p.d(c.base + 0x68) }].emplace(p.d(c.base + 0xb8), p.d(c.base + 0xc8));
        }

        const auto primary_span = payload(active.front());
        const chacha::Stream* no_inner = nullptr;
        std::optional<Carrier> found;

        for (const auto& [primary, secondary] : outer_pairs) {
            const auto try_inner = [&](const chacha::Stream* inner) {
                return chacha::fits(primary_span, chacha::Streams{ primary, secondary }, inner);
            };

            for (const auto& [key_at, nonce_at] : inner_sources) {
                const chacha::Stream inner = chacha::make_stream(
                    std::span<const Byte>(data).subspan(sec_lo + key_at, 16),
                    derive(std::span<const Byte>(data).subspan(sec_lo, s0.raw_size), key_at, 0x203, 50, 32),
                    derive(std::span<const Byte>(data).subspan(sec_lo, s0.raw_size), nonce_at, 0x137, 30, 12), 1);

                if (try_inner(&inner)) {
                    if (found)
                        throw FormatError("fullslot: ambiguous stream parameters");

                    found = Carrier{ {}, { primary, secondary }, inner, true, anchor, state, cb,
                                     s0.rva + U32(array_at - sec_lo), s0.rva + U32(table->mask - sec_lo), key_at, nonce_at, table->count };
                }
            }

            if (try_inner(no_inner)) {
                if (found)
                    throw FormatError("fullslot: ambiguous stream parameters");

                found = Carrier{ {}, { primary, secondary }, {}, false, anchor, state, cb,
                                 s0.rva + U32(array_at - sec_lo), s0.rva + U32(table->mask - sec_lo), 0, 0, table->count };
            }
        }

        if (!found)
            throw FormatError("fullslot: no stream parameter set decodes the primary");

        for (const auto& d : active) {
            const U64 start_at = sec_lo + d.off;
            if (start_at < kPayloadDelta)
                throw FormatError("fullslot: a payload starts inside the headers");

            found->rows.push_back({ d.tag, U32(start_at - kPayloadDelta), d.size, d.hash, d.name });
        }

        return *found;
    }
}
