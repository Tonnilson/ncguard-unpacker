#include "chacha.h"

#include <array>
#include <bit>
#include <cstring>
#include <limits>

namespace ncg::chacha {
    namespace {
        // ChaCha20 with non-standard constants; keystream for stream offset pos uses counter 1 + pos / 64.
        //   record 0: layer 0 at pos, then layer 2 at pos + 64   others: layer 1   code-block: derived or layer 3 at 64
        struct Layer {
            std::array<U32, 8> key;
            std::array<U32, 3> nonce;
        };

        struct KeySetHex {
            std::string_view name;
            std::array<std::pair<std::string_view, std::string_view>, 4> layer;
        };

        constexpr std::array<KeySetHex, 1> kKeySets = { {
            { "g38", { {
                { "1ab763f528d18e42963ce471ad59c28734fb6d15a84ed39257c62bf169833de7", "d824a651ef7319c48b36f165" },
                { "92e547b31d68fa25c9743ba1865fd429be6317c84af29536ad71e852cb1984d7", "a37f12e94b81d635c75af268" },
                { "e62b9541fc73a816d25e8934c762fb1da34875ce57b923e16ad4823fac19f564", "b53ef842d719a46ce1852b97" },
                { "7be429a6d1538f36c2954af761be18d5832cfa4769b3e82594cd517ea238f164", "c532f86da1479e23db7418e6" },
            } } },
        } };

        const std::array<Layer, 4>& layers(std::size_t set)
        {
            static const auto table = [] {
                std::array<std::array<Layer, 4>, kKeySets.size()> out{};

                for (std::size_t s = 0; s < kKeySets.size(); ++s)
                    for (std::size_t i = 0; i < 4; ++i) {
                        const Bytes key = from_hex(kKeySets[s].layer[i].first), nonce = from_hex(kKeySets[s].layer[i].second);

                        for (std::size_t w = 0; w < 8; ++w)
                            out[s][i].key[w] = load_u32(&key[w * 4]);

                        for (std::size_t w = 0; w < 3; ++w)
                            out[s][i].nonce[w] = load_u32(&nonce[w * 4]);
                    }

                return out;
            }();

            return table[set];
        }

        using Block = std::array<Byte, 64>;

        void block(const Layer& layer, U32 counter, Block& out)
        {
            std::array<U32, 16> state;
            std::copy(kConstants.begin(), kConstants.end(), state.begin());
            std::copy(layer.key.begin(), layer.key.end(), state.begin() + 4);
            state[12] = counter;
            std::copy(layer.nonce.begin(), layer.nonce.end(), state.begin() + 13);

            std::array<U32, 16> x = state;

            auto quarter = [&x](int a, int b, int c, int d) {
                x[a] += x[b]; x[d] = std::rotl(x[d] ^ x[a], 16);
                x[c] += x[d]; x[b] = std::rotl(x[b] ^ x[c], 12);
                x[a] += x[b]; x[d] = std::rotl(x[d] ^ x[a], 8);
                x[c] += x[d]; x[b] = std::rotl(x[b] ^ x[c], 7);
            };

            for (int round = 0; round < 10; ++round) {
                quarter(0, 4, 8, 12); quarter(1, 5, 9, 13); quarter(2, 6, 10, 14); quarter(3, 7, 11, 15);
                quarter(0, 5, 10, 15); quarter(1, 6, 11, 12); quarter(2, 7, 8, 13); quarter(3, 4, 9, 14);
            }

            for (std::size_t i = 0; i < 16; ++i)
                store_le(&out[i * 4], x[i] + state[i], 4);
        }

        // XORs `first` at pos and, if given, `second` at pos + 64 (the same phase, counter + 1).
        void xor_serial(std::span<Byte> data, U64 pos, const Layer& first, const Layer* second)
        {
            Block ks, ks2;
            for (std::size_t i = 0; i < data.size();) {
                const U32 counter = U32(1 + pos / 64);
                block(first, counter, ks);

                if (second) {
                    block(*second, counter + 1, ks2);

                    for (std::size_t k = 0; k < 64; ++k)
                        ks[k] ^= ks2[k];
                }

                const std::size_t phase = std::size_t(pos % 64), m = std::min(data.size() - i, 64 - phase);

                for (std::size_t k = 0; k < m; ++k)
                    data[i + k] ^= ks[phase + k];

                i += m;
                pos += m;
            }
        }

        void xor_layers(std::span<Byte> data, U64 pos, const Layer& first, const Layer* second)
        {
            if (data.empty())
                return;

            if (1 + (pos + data.size() - 1) / 64 + (second ? 1 : 0) > std::numeric_limits<U32>::max())
                throw FormatError("chacha counter out of range");

            constexpr std::size_t kChunk = 1 << 20;
            const U64 end = pos + data.size(), first_chunk = pos / kChunk;

            parallel_for(std::size_t((end - 1) / kChunk - first_chunk + 1), [&](std::size_t k) {
                const U64 lo = std::max(pos, (first_chunk + k) * kChunk), hi = std::min(end, (first_chunk + k + 1) * kChunk);
                xor_serial(data.subspan(std::size_t(lo - pos), std::size_t(hi - lo)), lo, first, second);
            });
        }

        class Inflater {
        public:
            Inflater(std::span<const Byte> in, std::size_t expected)
                : in_(in), total_bits_(U64(in.size()) * 8), out_(expected) {}

            Bytes run()
            {
                for (bool final = false; !final;) {
                    final = bits(1);
                    switch (bits(2)) {
                        case 0: 
                            stored();
                            break;
                        case 1: 
                            codes(fixed().first, fixed().second);
                            break;
                        case 2: 
                            dynamic();
                            break;
                        default:
                            throw FormatError("inflate: invalid block type");
                    }
                }

                if (n_ != out_.size())
                    throw FormatError("inflate: produced " + hex(n_) + " bytes, header says " + hex(out_.size()));

                if ((consumed_ + 7) / 8 != in_.size())
                    throw FormatError("inflate: " + hex(in_.size() - (consumed_ + 7) / 8) + " trailing input bytes");

                return std::move(out_);
            }

        private:
            static constexpr unsigned kMaxBits = 15, kFastBits = 10;

            struct Huffman {
                std::array<U16, kMaxBits + 1> count{};
                std::vector<U16> symbol;
                std::array<U16, 1u << kFastBits> fast{};

                explicit Huffman(std::span<const Byte> lengths)
                {
                    for (Byte len : lengths)
                        ++count[len];

                    count[0] = 0;

                    int left = 1;

                    for (unsigned len = 1; len <= kMaxBits; ++len) {
                        left = (left << 1) - count[len];
                        if (left < 0)
                            throw FormatError("inflate: over-subscribed Huffman code");
                    }

                    std::array<U16, kMaxBits + 2> offs{};

                    for (unsigned len = 1; len <= kMaxBits; ++len)
                        offs[len + 1] = U16(offs[len] + count[len]);

                    symbol.resize(offs[kMaxBits + 1]);

                    for (std::size_t sym = 0; sym < lengths.size(); ++sym)
                        if (lengths[sym])
                            symbol[offs[lengths[sym]]++] = U16(sym);

                    U32 code = 0;
                    std::size_t index = 0;

                    for (unsigned len = 1; len <= kFastBits; ++len) {
                        for (unsigned k = 0; k < count[len]; ++k, ++code, ++index) {
                            U32 rev = 0;
                            for (unsigned b = 0; b < len; ++b)
                                rev |= ((code >> b) & 1) << (len - 1 - b);
                            for (U32 r = rev; r < fast.size(); r += 1u << len)
                                fast[r] = U16(len << 9 | symbol[index]);
                        }
                        code <<= 1;
                    }
                }
            };

            static const std::pair<Huffman, Huffman>& fixed()
            {
                static const std::pair<Huffman, Huffman> tables = [] {
                    std::array<Byte, 288> lit{};
                    std::fill(lit.begin(), lit.begin() + 144, Byte(8));
                    std::fill(lit.begin() + 144, lit.begin() + 256, Byte(9));
                    std::fill(lit.begin() + 256, lit.begin() + 280, Byte(7));
                    std::fill(lit.begin() + 280, lit.end(), Byte(8));
                    std::array<Byte, 30> dist;
                    dist.fill(5);
                    return std::pair<Huffman, Huffman>(Huffman(lit), Huffman(dist));
                }();

                return tables;
            }

            void refill()
            {
                while (bitcnt_ <= 56) {
                    bitbuf_ |= U64(pos_ < in_.size() ? in_[pos_] : 0) << bitcnt_;
                    ++pos_;
                    bitcnt_ += 8;
                }
            }

            void drop(unsigned n)
            {
                bitbuf_ >>= n;
                bitcnt_ -= n;
                consumed_ += n;

                if (consumed_ > total_bits_)
                    throw FormatError("inflate: out of input");
            }

            U32 bits(unsigned n)
            {
                if (bitcnt_ < n)
                    refill();

                const U32 v = U32(bitbuf_ & ((U64(1) << n) - 1));
                drop(n);
                return v;
            }

            unsigned decode(const Huffman& h)
            {
                if (bitcnt_ < kMaxBits)
                    refill();

                if (const U16 e = h.fast[bitbuf_ & ((1u << kFastBits) - 1)]) {
                    drop(e >> 9);
                    return e & 0x1ff;
                }

                int code = 0, first = 0, index = 0;
                for (unsigned len = 1; len <= kMaxBits; ++len) {
                    code |= int(bits(1));
                    const int count = h.count[len];

                    if (code - count < first)
                        return h.symbol[std::size_t(index + (code - first))];

                    index += count;
                    first = (first + count) << 1;
                    code <<= 1;
                }
                throw FormatError("inflate: invalid Huffman code");
            }

            void stored()
            {
                bits(unsigned((8 - consumed_ % 8) % 8));
                const U32 len = bits(16), nlen = bits(16);

                if (len != (~nlen & 0xffff))
                    throw FormatError("inflate: stored block length check failed");

                const std::size_t at = std::size_t(consumed_ / 8);

                if (len > in_.size() - std::min(at, in_.size()))
                    throw FormatError("inflate: stored block past end of input");

                if (len > out_.size() - n_)
                    throw FormatError("inflate: output exceeds declared size");

                std::memcpy(out_.data() + n_, in_.data() + at, len);
                n_ += len;
                consumed_ += U64(len) * 8;
                pos_ = at + len;
                bitbuf_ = 0;
                bitcnt_ = 0;
            }

            void dynamic()
            {
                constexpr std::array<Byte, 19> kOrder = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
                const unsigned nlit = bits(5) + 257, ndist = bits(5) + 1, ncode = bits(4) + 4;

                if (nlit > 286 || ndist > 30)
                    throw FormatError("inflate: bad dynamic block counts");

                std::array<Byte, 19> code_lengths{};
                for (unsigned i = 0; i < ncode; ++i)
                    code_lengths[kOrder[i]] = Byte(bits(3));

                const Huffman lencode(code_lengths);

                std::array<Byte, 286 + 30> lengths{};
                for (unsigned i = 0; i < nlit + ndist;) {
                    const unsigned sym = decode(lencode);

                    if (sym < 16) {
                        lengths[i++] = Byte(sym);
                        continue;
                    }

                    Byte value = 0;
                    unsigned repeat;
                    if (sym == 16) {
                        if (i == 0)
                            throw FormatError("inflate: repeat with no previous length");

                        value = lengths[i - 1];
                        repeat = 3 + bits(2);
                    } else if (sym == 17)
                        repeat = 3 + bits(3);
                    else
                        repeat = 11 + bits(7);

                    if (i + repeat > nlit + ndist)
                        throw FormatError("inflate: code lengths overrun");

                    std::fill_n(lengths.begin() + i, repeat, value);
                    i += repeat;
                }

                if (!lengths[256])
                    throw FormatError("inflate: no end-of-block code");

                codes(Huffman(std::span<const Byte>(lengths.data(), nlit)),
                      Huffman(std::span<const Byte>(lengths.data() + nlit, ndist)));
            }

            void codes(const Huffman& lit, const Huffman& dist)
            {
                static constexpr std::array<U16, 29> kLenBase = {
                    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
                static constexpr std::array<Byte, 29> kLenExtra = {
                    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
                static constexpr std::array<U16, 30> kDistBase = {
                    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
                    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
                static constexpr std::array<Byte, 30> kDistExtra = {
                    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

                Byte* out = out_.data();
                for (;;) {
                    unsigned sym = decode(lit);
                    if (sym < 256) {
                        if (n_ == out_.size())
                            throw FormatError("inflate: output exceeds declared size");

                        out[n_++] = Byte(sym);
                        continue;
                    }

                    if (sym == 256)
                        return;

                    sym -= 257;

                    if (sym >= kLenBase.size())
                        throw FormatError("inflate: invalid length symbol");

                    const std::size_t len = kLenBase[sym] + bits(kLenExtra[sym]);
                    const unsigned dsym = decode(dist);

                    if (dsym >= kDistBase.size())
                        throw FormatError("inflate: invalid distance symbol");

                    const std::size_t d = kDistBase[dsym] + bits(kDistExtra[dsym]);

                    if (d > n_)
                        throw FormatError("inflate: distance before start of output");

                    if (len > out_.size() - n_)
                        throw FormatError("inflate: output exceeds declared size");

                    if (d >= len) {
                        std::memcpy(out + n_, out + n_ - d, len);
                    } else {
                        for (std::size_t k = 0; k < len; ++k)
                            out[n_ + k] = out[n_ + k - d];
                    }
                    n_ += len;
                }
            }

            std::span<const Byte> in_;
            U64 total_bits_, consumed_ = 0, bitbuf_ = 0;
            unsigned bitcnt_ = 0;
            std::size_t pos_ = 0, n_ = 0;
            Bytes out_;
        };

        // Plain ChaCha from km.counter at stream offset 0.
        void xor_stream(std::span<Byte> data, const KeyMaterial& km)
        {
            if (data.empty())
                return;

            if (U64(km.counter) + (data.size() - 1) / 64 > std::numeric_limits<U32>::max())
                throw FormatError("chacha counter out of range");

            Layer l;
            for (std::size_t w = 0; w < 8; ++w)
                l.key[w] = load_u32(&km.key[w * 4]);

            for (std::size_t w = 0; w < 3; ++w)
                l.nonce[w] = load_u32(&km.nonce[w * 4]);

            Block ks;
            for (std::size_t i = 0; i < data.size(); i += 64) {
                block(l, km.counter + U32(i / 64), ks);
                const std::size_t m = std::min<std::size_t>(data.size() - i, 64);

                for (std::size_t k = 0; k < m; ++k)
                    data[i + k] ^= ks[k];
            }
        }

        Bytes join_regions(const std::vector<Bytes>& regions)
        {
            Bytes stream;
            for (const auto& r : regions)
                stream.insert(stream.end(), r.begin(), r.end());
            return stream;
        }

        // Stream: { u32 rva, u32 len (16..24), u32 field, byte[len], u32 0 }..., then 16 zero bytes.
        CodeBlock finish_code_block(Bytes stream)
        {
            CodeBlock cb{ std::move(stream), {} };
            const View v(cb.stream);
            std::size_t cursor = 0;

            while (cursor + 16 <= cb.stream.size()) {
                const U32 rva = v.d(cursor), len = v.d(cursor + 4);
                if (!rva)
                    break;

                const std::size_t end = cursor + 12 + len;
                if (len < 16 || len > 24 || end + 4 > cb.stream.size() || v.d(end))
                    throw FormatError("code-block: malformed entry at stream offset " + hex(cursor));

                cb.entries.push_back({ rva, std::span<const Byte>(cb.stream).subspan(cursor + 12, len) });
                cursor = end + 4;
            }

            if (cb.entries.empty() || cb.stream.size() - cursor != 16 ||
                std::any_of(cb.stream.begin() + std::ptrdiff_t(cursor), cb.stream.end(), [](Byte b) { return b != 0; }))
                throw FormatError("code-block: expected entries followed by a 16-byte zero terminator");

            std::sort(cb.entries.begin(), cb.entries.end(), [](const CodeEntry& a, const CodeEntry& b) { return a.rva < b.rva; });
            for (std::size_t k = 1; k < cb.entries.size(); ++k)
                if (cb.entries[k].rva < U64(cb.entries[k - 1].rva) + cb.entries[k - 1].bytes.size())
                    throw FormatError("code-block: overlapping entry at " + hex(cb.entries[k].rva));

            return cb;
        }
    }

    std::size_t key_set_count()
    {
        return kKeySets.size();
    }

    std::string_view key_set_name(std::size_t set)
    {
        return kKeySets[set].name;
    }

    const char* variant_name(Variant v)
    {
        return v == Variant::Layered ? "outer + inner" : "outer only";
    }

    void strip(std::span<Byte> data, std::size_t idx, U64 pos, Variant v, std::size_t set)
    {
        const auto& l = layers(set);
        if (idx == 0)
            xor_layers(data, pos, l[0], v == Variant::Layered ? &l[2] : nullptr);
        else
            xor_layers(data, pos, l[1], nullptr);
    }

    Bytes inflate(std::span<const Byte> in, U32 expected_size)
    {
        if (!expected_size)
            throw FormatError("inflate: zero declared size");

        return Inflater(in, expected_size).run();
    }

    std::optional<Selection> detect(const Bytes& data, const Row& row0)
    {
        const auto payload = payload_of(data, row0);

        if (!payload || row0.len < kFrameHeader + 4)
            return {};

        auto fits = [&](Variant v, std::size_t set) {
            std::array<Byte, 4> trailer;
            std::copy_n(payload->end() - 4, 4, trailer.begin());
            strip(trailer, 0, row0.len - 4, v, set);

            if (load_u32(trailer.data()) != kContainerTrailer)
                return false;

            std::array<Byte, kFrameHeader> header;
            std::copy_n(payload->begin(), kFrameHeader, header.begin());

            strip(header, 0, 0, v, set);

            const U32 comp = load_u32(&header[0]), decomp = load_u32(&header[4]), seed = load_u32(&header[8]);

            if (!comp || !decomp || comp > row0.len - kFrameHeader - 4)
                return false;

            Bytes body(payload->begin() + kFrameHeader, payload->begin() + kFrameHeader + comp);
            strip(body, 0, kFrameHeader, v, set);
            xor_frame_body(body, comp ^ decomp ^ seed);

            try {
                inflate(body, decomp);
                return true;
            } catch (const FormatError&) {
                return false;
            }
        };

        std::optional<Selection> found;

        for (std::size_t set = 0; set < kKeySets.size(); ++set)
            for (const Variant v : { Variant::Layered, Variant::OuterOnly })
                if (fits(v, set)) {
                    if (found)
                        throw FormatError("record 0 decodes under more than one ChaCha key-set/variant - ambiguous");

                    found = Selection{ v, set };
                }

        return found;
    }

    CodeBlock parse_code_block(const std::vector<Bytes>& regions, std::size_t set)
    {
        Bytes stream = join_regions(regions);
        xor_layers(stream, 64, layers(set)[3], nullptr);
        return finish_code_block(std::move(stream));
    }

    CodeBlock parse_code_block(const std::vector<Bytes>& regions, const KeyMaterial& km)
    {
        Bytes stream = join_regions(regions);
        xor_stream(stream, km);
        return finish_code_block(std::move(stream));
    }
}
