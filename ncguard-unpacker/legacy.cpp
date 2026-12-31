#include "legacy.h"

#include <cstring>
#include <iostream>
#include <optional>
#include <unordered_map>

namespace ncg::legacy {
    namespace {

        constexpr std::size_t kKeySize = std::tuple_size_v<Key>;
        constexpr std::size_t kMaxCallGap = 0x2000;
        constexpr std::size_t kMaxPrologue = 0x2000;
        constexpr std::size_t kScanStart = 0x600;

        struct StackStore {
            U32 disp;
            Byte value;
        };

        std::vector<StackStore> stack_byte_stores(const Bytes& b, std::size_t lo, std::size_t hi)
        {
            hi = std::min(hi, b.size());
            lo = std::min(lo, hi);
            std::vector<StackStore> stores;
            for (std::size_t i = lo; i + 4 <= hi;) {
                if (b[i] != 0xc6 || b[i + 2] != 0x24) {
                    ++i;
                    continue;
                }

                const Byte modrm = b[i + 1];
                if (modrm == 0x04) {
                    stores.push_back({ 0, b[i + 3] });
                    i += 4;
                } else if (modrm == 0x44 && i + 5 <= hi) {
                    stores.push_back({ b[i + 3], b[i + 4] });
                    i += 5;
                } else if (modrm == 0x84 && i + 8 <= hi) {
                    stores.push_back({ load_u32(&b[i + 3]), b[i + 7] });
                    i += 8;
                } else {
                    ++i;
                }
            }

            return stores;
        }

        // Every window of kKeySize consecutive stack offsets; later writes to an offset win.
        std::vector<Key> key_windows(std::vector<StackStore> stores)
        {
            std::stable_sort(stores.begin(), stores.end(), [](const StackStore& a, const StackStore& b) {
                return a.disp < b.disp;
            });

            std::vector<Key> keys;
            std::size_t run = 0;

            for (std::size_t i = 0; i < stores.size(); ++i) {
                const bool contiguous = i > 0 && U64(stores[i].disp) == U64(stores[i - 1].disp) + 1;
                run = contiguous ? run + 1 : 1;

                if (run < kKeySize)
                    continue;

                Key key;

                for (std::size_t j = 0; j < kKeySize; ++j)
                    key[j] = stores[i + 1 - kKeySize + j].value;

                keys.push_back(key);
            }

            return keys;
        }

        struct KeyCandidate {
            std::size_t first_call;
            std::optional<std::size_t> second_call;
            Key key;
        };

        struct KeyCandidates {
            std::vector<KeyCandidate> before_call, between_calls;
        };

        KeyCandidates find_key_candidates(const Bytes& data)
        {
            std::unordered_map<std::int64_t, std::size_t> group_of;
            std::vector<std::vector<std::size_t>> groups;
            for (std::size_t i = kScanStart; i + 5 <= data.size(); ++i) {
                if (data[i] != 0xe8)
                    continue;

                const std::int64_t target = std::int64_t(i) + 5 + load_i32(&data[i + 1]);
                const auto [it, inserted] = group_of.try_emplace(target, groups.size());

                if (inserted)
                    groups.emplace_back();

                groups[it->second].push_back(i);
            }

            KeyCandidates out;
            for (const auto& sites : groups) {
                for (std::size_t j = 1; j < sites.size(); ++j) {
                    const std::size_t first = sites[j - 1], second = sites[j];
                    if (second - first > kMaxCallGap)
                        continue;

                    for (const auto& key : key_windows(stack_byte_stores(data, first + 5, second)))
                        out.between_calls.push_back({ first, second, key });

                    const std::size_t lo = first > kMaxPrologue ? first - kMaxPrologue : 0;
                    for (const auto& key : key_windows(stack_byte_stores(data, lo, first)))
                        out.before_call.push_back({ first, {}, key });
                }
            }
            return out;
        }

        // Frames a key decodes from the row's payload (only frame lengths are decrypted), or 0.
        std::size_t frames_decoded(const Bytes& data, const Row& row, const Key& key)
        {
            const auto payload = payload_of(data, row);

            if (!payload)
                return 0;

            std::size_t off = 0, frames = 0;

            while (row.len - off >= kFrameHeader) {
                U32 comp = 0;

                for (std::size_t j = 0; j < 4; ++j)
                    comp |= U32((*payload)[off + j] ^ key[(off + j) % kKeySize]) << (8 * j);

                if (!comp || comp > row.len - off - kFrameHeader)
                    break;

                ++frames;
                off += kFrameHeader + comp;
            }

            return off >= row.len / 2 ? frames : 0;
        }

        struct KeyMatch {
            const KeyCandidate* candidate;
            std::size_t frames;
        };

        std::vector<KeyMatch> keys_decoding(const std::vector<KeyCandidate>& candidates, const Bytes& data, const Row& row)
        {
            std::vector<KeyMatch> matches;

            for (const auto& c : candidates)
                if (const std::size_t frames = frames_decoded(data, row, c.key))
                    matches.push_back({ &c, frames });

            return matches;
        }

        std::optional<std::pair<KeyMatch, KeyMatch>> distinct_pair(const std::vector<KeyMatch>& key0s, const std::vector<KeyMatch>& keyns)
        {
            for (const auto& k0 : key0s)
                for (const auto& kn : keyns)
                    if (k0.candidate->key != kn.candidate->key)
                        return std::make_pair(k0, kn);

            return {};
        }

        std::string describe_offset(const Bytes& data, std::size_t off)
        {
            try {
                const View v(data);
                const auto nt = std::size_t(v.d(0x3c));
                const std::size_t sections = v.w(nt + 6), table = nt + 24 + v.w(nt + 20);
                const U64 base = v.q(nt + 24 + 0x18);
                for (std::size_t k = 0; k < sections; ++k) {
                    const std::size_t s = table + k * 40;
                    const U32 rva = v.d(s + 12), raw_size = v.d(s + 16), raw_offset = v.d(s + 20);
                    if (off >= raw_offset && off - raw_offset < raw_size)
                        return "0x" + hex(base + rva + (off - raw_offset));
                }
            } catch (const FormatError&) {
            }
            return "0x" + hex(off) + " (file)";
        }
    }

    Keys extract_keys(const Bytes& data, const std::vector<Row>& rows)
    {
        const KeyCandidates candidates = find_key_candidates(data);
        std::cout << "key candidates: " << candidates.before_call.size() << " pre-call runs, "
                  << candidates.between_calls.size() << " bracketed runs\n";

        auto key0s = keys_decoding(candidates.before_call, data, rows[0]);
        auto keyns = keys_decoding(candidates.between_calls, data, rows[1]);
        auto pair = distinct_pair(key0s, keyns);

        if (!pair) {
            const auto key0s_between = keys_decoding(candidates.between_calls, data, rows[0]);
            const auto keyns_before = keys_decoding(candidates.before_call, data, rows[1]);
            key0s.insert(key0s.end(), key0s_between.begin(), key0s_between.end());
            keyns.insert(keyns.end(), keyns_before.begin(), keyns_before.end());
            pair = distinct_pair(key0s, keyns);
        }

        if (!pair)
            throw FormatError("no distinct KEY0/KEYN pair decrypts the records - key construction changed?");

        auto report = [&](const char* name, const KeyMatch& m, int row) {
            std::cout << "  " << name << " " << hex_bytes(m.candidate->key) << " (xor call @"
                      << describe_offset(data, m.candidate->first_call);

            if (m.candidate->second_call)
                std::cout << ".." << describe_offset(data, *m.candidate->second_call);

            std::cout << "; row" << row << " chain: " << m.frames << " regions)\n";
        };

        report("KEY0", pair->first, 0);
        report("KEYN", pair->second, 1);

        return { pair->first.candidate->key, pair->second.candidate->key };
    }

    void strip(std::span<Byte> payload, const Keys& keys, std::size_t idx)
    {
        const Key& key = idx == 0 ? keys.key0 : keys.keyn;
        constexpr std::size_t kBlock = 4 * kKeySize, kWords = kBlock / 8;

        std::size_t i = 0, k = 0;
        for (; i < payload.size(); ++i) {
            if (k == 0 && i && payload.size() - i >= kBlock)
                break;

            payload[i] ^= key[k];
            if (++k == key.size())
                k = 0;
        }

        if (i == payload.size())
            return;

        // Blocks start where the key index wrapped to 0, so kBlock (= four key periods) repeats.
        U64 pattern[kWords];
        for (std::size_t j = 0; j < kWords; ++j)
            std::memcpy(&pattern[j], key.data() + (8 * j) % kKeySize, 8);

        for (; payload.size() - i >= kBlock; i += kBlock) {
            Byte* dst = payload.data() + i;
            for (std::size_t j = 0; j < kWords; ++j) {
                U64 x;
                std::memcpy(&x, dst + 8 * j, 8);
                x ^= pattern[j];
                std::memcpy(dst + 8 * j, &x, 8);
            }
        }

        for (; i < payload.size(); ++i) {
            payload[i] ^= key[k];
            if (++k == key.size())
                k = 0;
        }
    }

    Bytes lzss_decompress(std::span<const Byte> in, U32 expected_size)
    {
        constexpr std::size_t kWindow = 0x2000;
        Bytes out;
        out.reserve(std::min<U64>(expected_size, U64(in.size()) * 8));
        std::size_t ip = 0;
        U64 acc = 0;
        unsigned bits = 0;

        auto take = [&](unsigned n) {
            while (bits < n) {
                if (ip >= in.size())
                    throw FormatError("lzss out of input");

                acc |= U64(in[ip++]) << bits;
                bits += 8;
            }

            const U32 v = U32(acc & ((U64(1) << n) - 1));
            acc >>= n;
            bits -= n;
            return v;
        };

        for (;;) {
            if (!take(1)) {
                out.push_back(static_cast<Byte>(take(8)));
                continue;
            }

            const U32 len = take(4) + 3;

            if (len == 18)
                break;

            std::size_t dist = take(13);

            if (!dist)
                dist = kWindow;

            for (U32 j = 0; j < len; ++j) {
                const std::size_t n = out.size();
                out.push_back(n >= dist ? out[n - dist] : Byte(0));
            }
        }

        return out;
    }
}
