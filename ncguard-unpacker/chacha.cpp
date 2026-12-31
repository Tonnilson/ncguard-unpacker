#include "chacha.h"

#include "masked.h"

#include <array>
#include <bit>
#include <cstring>
#include <limits>

namespace ncg::chacha {
    namespace {
        // Every layer is one ChaCha20 stream; the keystream for stream offset pos uses counter counter0 + pos / 64.
        //   record 0: stream 0 at pos, then stream 2 (the carrier's own inner stream, or the built-in one)
        //   others:   stream 1          code-block: derived from bbt, else stream 3
        struct StreamHex {
            std::array<U32, 4> constants;
            std::string_view key, nonce;
            U32 counter0;
        };

        struct KeySetHex {
            std::string_view name;
            std::array<StreamHex, 4> stream;
            bool inner_from_file;
        };

        // The code-block table streams of the AES-CTR generations, in the order they are tried when the key cannot be derived from the bbt module. 2026-12-16 kept the constants and changed key and nonce.
        constexpr std::array<StreamHex, 2> kCodeBlockTables = { {
            { { 0x3f72b0d5, 0x8e4a19c7, 0x59c3e714, 0xa61d48e2 }, "7be429a6d1538f36c2954af761be18d5832cfa4769b3e82594cd517ea238f164", "c532f86da1479e23db7418e6", 2 },
            { { 0x3f72b0d5, 0x8e4a19c7, 0x59c3e714, 0xa61d48e2 }, "0c9b0cb4fe82288611b35d8d1f714539b2d516347b079301149dc82655c42639", "dc6aebc6799683d995c6d660", 2 },
        } };

        constexpr std::array<KeySetHex, 2> kKeySets = { {
            { "g38", { {
                { kConstants, "1ab763f528d18e42963ce471ad59c28734fb6d15a84ed39257c62bf169833de7", "d824a651ef7319c48b36f165", 1 },
                { kConstants, "92e547b31d68fa25c9743ba1865fd429be6317c84af29536ad71e852cb1984d7", "a37f12e94b81d635c75af268", 1 },
                { kConstants, "e62b9541fc73a816d25e8934c762fb1da34875ce57b923e16ad4823fac19f564", "b53ef842d719a46ce1852b97", 2 },
                { kConstants, "7be429a6d1538f36c2954af761be18d5832cfa4769b3e82594cd517ea238f164", "c532f86da1479e23db7418e6", 2 },
            } }, false },
            // 2026-12: a constant set per stream, passed to the cipher by pointer; the inner layer of record 0 is not stored anywhere (see masked::Envelope).
            { "masked", { {
                { { 0x5813a6d9, 0xc47b2e91, 0x3a8d17b2, 0x9f26c845 }, "0db6357e812a4fc92f6c7b3a94e1d852845be3296cf4178a0be7148ad5926c3f", "086f3ac517e9824bb3c984e1", 1 },
                { { 0x57c18f34, 0xe39642b8, 0x14b573e9, 0x9a28d671 }, "6fe0b258c4913d7a185ec7932a8f64d1a0d7531f6eb2894cd2f3618a4b7c259e", "b0f6932e4ca7185d0f3cd587", 1 },
                { kConstants, {}, {}, 2 },
                kCodeBlockTables[0],
            } }, true },
        } };

        const std::array<Stream, 4>& layers(std::size_t set)
        {
            static const auto table = [] {
                std::array<std::array<Stream, 4>, kKeySets.size()> out{};

                for (std::size_t s = 0; s < kKeySets.size(); ++s)
                    for (std::size_t i = 0; i < 4; ++i) {
                        const auto& h = kKeySets[s].stream[i];
                        if (h.key.empty()) {
                            out[s][i].counter0 = h.counter0;
                            continue;
                        }

                        std::array<Byte, 16> constants;
                        for (std::size_t w = 0; w < 4; ++w)
                            store_le(constants.data() + 4 * w, h.constants[w], 4);

                        out[s][i] = make_stream(constants, from_hex(h.key), from_hex(h.nonce), h.counter0);
                    }

                return out;
            }();

            return table[set];
        }

        const std::array<Stream, kCodeBlockTables.size()>& code_block_tables()
        {
            static const auto table = [] {
                std::array<Stream, kCodeBlockTables.size()> out{};

                for (std::size_t i = 0; i < out.size(); ++i) {
                    const auto& h = kCodeBlockTables[i];
                    std::array<Byte, 16> constants;

                    for (std::size_t w = 0; w < 4; ++w)
                        store_le(constants.data() + 4 * w, h.constants[w], 4);

                    out[i] = make_stream(constants, from_hex(h.key), from_hex(h.nonce), h.counter0);
                }

                return out;
            }();

            return table;
        }

        using Block = std::array<Byte, 64>;

        void block(const Stream& s, U32 counter, Block& out)
        {
            std::array<U32, 16> state;
            std::copy(s.constants.begin(), s.constants.end(), state.begin());
            std::copy(s.key.begin(), s.key.end(), state.begin() + 4);
            state[12] = counter;
            std::copy(s.nonce.begin(), s.nonce.end(), state.begin() + 13);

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

        // XORs `first` at pos and, if given, `second` at the same pos (each with its own counter base).
        void xor_serial(std::span<Byte> data, U64 pos, const Stream& first, const Stream* second)
        {
            Block ks, ks2;
            for (std::size_t i = 0; i < data.size();) {
                const U32 counter = U32(pos / 64);
                block(first, first.counter0 + counter, ks);

                if (second) {
                    block(*second, second->counter0 + counter, ks2);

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

        void xor_layers(std::span<Byte> data, U64 pos, const Stream& first, const Stream* second)
        {
            if (data.empty())
                return;

            const U64 last = (pos + data.size() - 1) / 64;
            if (first.counter0 + last > std::numeric_limits<U32>::max() || (second && second->counter0 + last > std::numeric_limits<U32>::max()))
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
                // The loop below would add exactly these k bytes; the shifts keep them.
                if (bitcnt_ <= 56 && pos_ + 8 <= in_.size()) {
                    const unsigned k = unsigned(64 - bitcnt_) / 8;
                    U64 v;
                    std::memcpy(&v, in_.data() + pos_, 8);
                    bitbuf_ |= (v << (64 - 8 * k) >> (64 - 8 * k)) << bitcnt_;
                    pos_ += k;
                    bitcnt_ += 8 * k;
                }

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
                static constexpr std::array<U16, 29> kLenBase = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
                static constexpr std::array<Byte, 29> kLenExtra = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
                static constexpr std::array<U16, 30> kDistBase = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
                static constexpr std::array<Byte, 30> kDistExtra = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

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
                        if (d >= 16 && len <= 16 && out_.size() - n_ >= 16) {
                            U64 lo, hi;
                            std::memcpy(&lo, out + n_ - d, 8);
                            std::memcpy(&hi, out + n_ - d + 8, 8);
                            std::memcpy(out + n_, &lo, 8);
                            std::memcpy(out + n_ + 8, &hi, 8);
                        } else {
                            std::memcpy(out + n_, out + n_ - d, len);
                        }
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

        // The stream derived from bbt's key-installation routine, from km.counter at stream offset 0.
        void xor_stream(std::span<Byte> data, const KeyMaterial& km)
        {
            Stream s;
            s.constants = km.constants;
            s.counter0 = km.counter;

            for (std::size_t w = 0; w < 8; ++w)
                s.key[w] = load_u32(&km.key[w * 4]);

            for (std::size_t w = 0; w < 3; ++w)
                s.nonce[w] = load_u32(&km.nonce[w * 4]);

            xor_layers(data, 0, s, nullptr);
        }

        Bytes join_regions(const std::vector<Bytes>& regions)
        {
            Bytes stream;
            for (const auto& r : regions)
                stream.insert(stream.end(), r.begin(), r.end());
            return stream;
        }

        CodeBlock clear_code_block(Bytes& stream)
        {
            CodeBlock cb;
            const View v(stream);
            std::size_t cursor = 0;

            while (cursor + 16 <= stream.size()) {
                const U32 rva = v.d(cursor), len = v.d(cursor + 4);
                if (!rva)
                    break;

                const std::size_t end = cursor + 12 + len;
                if (len < 16 || len > 24 || end + 4 > stream.size() || v.d(end))
                    throw FormatError("code-block: malformed entry at stream offset " + hex(cursor));

                cb.entries.push_back({ rva, std::span<const Byte>(stream).subspan(cursor + 12, len) });
                cursor = end + 4;
            }

            if (cb.entries.empty() || stream.size() - cursor != 16 ||
                std::any_of(stream.begin() + std::ptrdiff_t(cursor), stream.end(), [](Byte b) { return b != 0; }))
                throw FormatError("code-block: expected entries followed by a 16-byte zero terminator");

            std::sort(cb.entries.begin(), cb.entries.end(), [](const CodeEntry& a, const CodeEntry& b) { return a.rva < b.rva; });
            for (std::size_t k = 1; k < cb.entries.size(); ++k)
                if (cb.entries[k].rva < U64(cb.entries[k - 1].rva) + cb.entries[k - 1].bytes.size())
                    throw FormatError("code-block: overlapping entry at " + hex(cb.entries[k].rva));

            cb.stream = std::move(stream);
            return cb;
        }

        // Clear entries (2026-11 and earlier), else the AES-CTR entries of the 2026-12 generation.
        CodeBlock finish_code_block(Bytes stream, const pe::Module* bbt, std::string* note)
        {
            std::string clear;
            try {
                return clear_code_block(stream);
            } catch (const FormatError& e) {
                clear = e.what();
            }

            try {
                return masked::decode_code_block(std::move(stream), bbt, note);
            } catch (const FormatError& e) {
                throw FormatError(std::string(e.what()) + " (and not clear entries: " + clear + ")");
            }
        }
    }

    Stream make_stream(std::span<const Byte> constants, std::span<const Byte> key, std::span<const Byte> nonce, U32 counter0)
    {
        if (constants.size() != 16 || key.size() != 32 || nonce.size() != 12)
            throw FormatError("a ChaCha stream needs 16 constant, 32 key and 12 nonce bytes");

        Stream s;
        s.counter0 = counter0;

        for (std::size_t w = 0; w < 4; ++w)
            s.constants[w] = load_u32(constants.data() + 4 * w);

        for (std::size_t w = 0; w < 8; ++w)
            s.key[w] = load_u32(key.data() + 4 * w);

        for (std::size_t w = 0; w < 3; ++w)
            s.nonce[w] = load_u32(nonce.data() + 4 * w);

        return s;
    }

    std::size_t key_set_count()
    {
        return kKeySets.size();
    }

    std::string_view key_set_name(std::size_t set)
    {
        return kKeySets[set].name;
    }

    bool inner_from_file(std::size_t set)
    {
        return kKeySets[set].inner_from_file;
    }

    std::size_t code_block_table_count()
    {
        return kCodeBlockTables.size();
    }

    const Stream& code_block_table(std::size_t table)
    {
        return code_block_tables().at(table);
    }

    const char* variant_name(Variant v)
    {
        return v == Variant::Layered ? "outer + inner" : "outer only";
    }

    Streams streams_of(const Selection& sel)
    {
        return Streams{ layers(sel.set)[0], layers(sel.set)[1] };
    }

    const Stream* inner_of(const Selection& sel)
    {
        return sel.variant == Variant::Layered && !kKeySets[sel.set].inner_from_file ? &layers(sel.set)[2] : nullptr;
    }

    void strip(std::span<Byte> data, std::size_t idx, U64 pos, const Streams& streams, const Stream* inner)
    {
        if (idx == 0)
            xor_layers(data, pos, streams.primary, inner);
        else
            xor_layers(data, pos, streams.secondary, nullptr);
    }

    void keystream_block(const Stream& s, U32 counter, std::array<Byte, 64>& out)
    {
        block(s, counter, out);
    }

    bool trailer_decodes(std::span<const Byte> payload, const Stream& outer, const Stream* inner)
    {
        if (payload.size() < 4)
            return false;

        std::array<Byte, 4> tail;
        std::copy_n(payload.end() - 4, 4, tail.begin());

        const U64 pos = payload.size() - 4;

        for (const Stream* s : { &outer, inner }) {
            if (!s)
                continue;

            xor_serial(tail, pos, *s, nullptr);
        }

        return load_u32(tail.data()) == kContainerTrailer;
    }

    U32 keystream_word(const Stream& s, U64 pos)
    {
        std::array<Byte, 4> zero{};
        xor_serial(zero, pos, s, nullptr);
        return load_u32(zero.data());
    }

    bool fits(std::span<const Byte> payload, const Streams& streams, const Stream* inner)
    {
        if (payload.size() < kFrameHeader + 4 || !trailer_decodes(payload, streams.primary, inner))
            return false;

        Bytes part(payload.begin(), payload.begin() + kFrameHeader);
        strip(part, 0, 0, streams, inner);
        const U32 comp = load_u32(&part[0]), decomp = load_u32(&part[4]), seed = load_u32(&part[8]);

        if (!comp || !decomp || comp > payload.size() - kFrameHeader - 4)
            return false;

        part.assign(payload.begin() + kFrameHeader, payload.begin() + kFrameHeader + comp);
        strip(part, 0, kFrameHeader, streams, inner);
        xor_frame_body(part, comp ^ decomp ^ seed);

        try {
            inflate(part, decomp);
            return true;
        } catch (const FormatError&) {
            return false;
        }
    }

    Bytes inflate(std::span<const Byte> in, U32 expected_size)
    {
        if (!expected_size)
            throw FormatError("inflate: zero declared size");

        return Inflater(in, expected_size).run();
    }

    std::optional<Selection> detect(const Bytes& data, const Row& row0, const Stream* inner)
    {
        const auto payload = payload_of(data, row0);

        if (!payload || row0.len < kFrameHeader + 4)
            return {};

        std::optional<Selection> found;

        for (std::size_t set = 0; set < kKeySets.size(); ++set) {
            const Streams streams = streams_of(Selection{ Variant::Layered, set });

            // Without the carrier's inner stream both variants strip the same single layer.
            for (const Variant v : { Variant::Layered, Variant::OuterOnly }) {
                const Stream* second = v == Variant::Layered ? (kKeySets[set].inner_from_file ? inner : &layers(set)[2]) : nullptr;

                if (v == Variant::Layered && kKeySets[set].inner_from_file && !inner)
                    continue;

                if (fits(*payload, streams, second)) {
                    if (found)
                        throw FormatError("record 0 decodes under more than one ChaCha key-set/variant - ambiguous");

                    found = Selection{ v, set };
                }
            }
        }

        return found;
    }

    CodeBlock parse_code_block(const std::vector<Bytes>& regions, const Stream& table, const pe::Module* bbt, std::string* note)
    {
        Bytes stream = join_regions(regions);
        xor_layers(stream, 0, table, nullptr);
        return finish_code_block(std::move(stream), bbt, note);
    }

    CodeBlock parse_code_block(const std::vector<Bytes>& regions, const KeyMaterial& km, const pe::Module* bbt, std::string* note)
    {
        Bytes stream = join_regions(regions);
        xor_stream(stream, km);
        return finish_code_block(std::move(stream), bbt, note);
    }
}
