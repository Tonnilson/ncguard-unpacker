#include "container.h"

#include <array>
#include <map>

namespace ncg {
    namespace {

        constexpr std::size_t kRowSize = 33, kRowKey = 28, kRowLabel = 13;

        std::optional<Row> try_row(const Bytes& data, std::size_t pos)
        {
            if (pos > data.size() || data.size() - pos < kRowSize)
                return {};

            const Byte* enc = data.data() + pos;
            const Byte* key = enc + kRowKey;
            std::array<Byte, kRowSize> row;

            for (std::size_t j = 0; j < kRowSize; ++j)
                row[j] = static_cast<Byte>(enc[j] ^ key[j % 4]);

            Row r{ row[0], load_u32(&row[1]), load_u32(&row[5]), load_u32(&row[9]), {} };

            if (r.tag > 8 || r.ptr < 0x400 || r.len < 0x10 || r.ptr >= data.size() || r.len >= data.size() || U64(r.ptr) + r.len > data.size())
                return {};

            std::size_t j = kRowLabel;

            for (; j < kRowSize && row[j] >= 0x20 && row[j] < 0x7f; ++j)
                r.name.push_back(static_cast<char>(row[j]));

            for (; j < kRowSize; ++j)
                if (row[j])
                    return {};

            return r;
        }
    }

    std::vector<Row> find_records_table(const Bytes& data)
    {
        if (data.size() < kRowSize)
            throw FormatError("records table chain too short (0 rows)");

        std::map<std::size_t, Row> rows;
        const std::size_t last_start = data.size() - kRowSize;
        std::size_t probed = 0, run = 0;

        for (std::size_t i = 0; i + 4 < data.size(); ++i) {
            run = data[i] == data[i + 4] ? run + 1 : 0;

            if (run < 8)
                continue;

            run = 0;
            const std::size_t pos = i - 7;
            const std::size_t hi = std::min(pos + 1, last_start);

            for (std::size_t p = std::max(probed, pos > 32 ? pos - 32 : 0); p < hi; ++p)
                if (auto r = try_row(data, p))
                    rows.emplace(p, std::move(*r));

            probed = std::max(probed, hi);
        }

        std::vector<std::size_t> seeds;

        for (const auto& [p, r] : rows)
            seeds.push_back(p);

        for (std::size_t p : seeds) {
            for (std::size_t q = p + kRowSize; !rows.count(q); q += kRowSize) {
                auto r = try_row(data, q);

                if (!r)
                    break;

                rows.emplace(q, std::move(*r));
            }

            for (std::size_t q = p; q >= kRowSize && !rows.count(q - kRowSize); q -= kRowSize) {
                auto r = try_row(data, q - kRowSize);

                if (!r)
                    break;

                rows.emplace(q - kRowSize, std::move(*r));
            }
        }

        // Chain lengths, computed back to front.
        std::map<std::size_t, std::size_t> chain;
        for (auto it = rows.rbegin(); it != rows.rend(); ++it) {
            const auto next = rows.find(it->first + kRowSize);
            chain[it->first] = next != rows.end() && next->second.ptr > it->second.ptr ? chain[next->first] + 1 : 1;
        }

        std::size_t best = 0, best_len = 0;

        for (const auto& [p, len] : chain)
            if (len > best_len) {
                best = p;
                best_len = len;
            }

        if (best_len < 4)
            throw FormatError("records table chain too short (" + std::to_string(best_len) + " rows)");

        std::vector<Row> table;

        for (std::size_t k = 0; k < best_len; ++k)
            table.push_back(rows.at(best + k * kRowSize));

        return table;
    }

    std::optional<std::span<const Byte>> payload_of(const Bytes& data, const Row& row)
    {
        const U64 start = U64(row.ptr) + kPayloadDelta;

        if (start > data.size() || row.len > data.size() - start)
            return {};

        return std::span<const Byte>(data).subspan(std::size_t(start), row.len);
    }

    void xor_frame_body(std::span<Byte> body, U32 key)
    {
        Byte k[4];
        store_le(k, key, 4);

        for (std::size_t i = 0; i < body.size(); ++i)
            body[i] ^= k[i & 3];
    }

    FrameChain split_frames(std::span<Byte> buf)
    {
        FrameChain chain;
        std::size_t& off = chain.consumed;

        while (buf.size() - off >= kFrameHeader) {
            const Byte* h = buf.data() + off;
            const U32 comp = load_u32(h), decomp = load_u32(h + 4), seed = load_u32(h + 8);

            if (!comp || comp > buf.size() - off - kFrameHeader)
                break;

            const auto body = buf.subspan(off + kFrameHeader, comp);
            xor_frame_body(body, comp ^ decomp ^ seed);
            chain.frames.push_back({ decomp, body });
            off += kFrameHeader + comp;
        }

        return chain;
    }
}
