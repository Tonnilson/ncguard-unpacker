#include "crypto.h"

#include <bit>

namespace ncg::crypto {
    namespace {
        constexpr std::array<U32, 8> kBlake2sIV = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
        constexpr std::array<std::array<Byte, 16>, 10> kSigma = { {
            { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
            { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
            { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
            { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
            { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
            { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
            { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
            { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
            { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
            { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
        } };

        class Blake2s {
        public:
            Blake2s(std::span<const Byte> key, std::size_t out_len)
            {
                h_ = kBlake2sIV;
                h_[0] ^= 0x01010000u | U32(key.size() << 8) | U32(out_len);

                if (!key.empty()) {
                    // A key is zero-padded to a full block and processed as the first data block.
                    Byte padded[64] = {};
                    std::copy(key.begin(), key.end(), padded);
                    update(padded, sizeof padded);
                }
            }

            void update(const Byte* in, std::size_t len)
            {
                for (std::size_t i = 0; i < len; ++i) {
                    if (buflen_ == sizeof buf_) {
                        count(sizeof buf_);
                        compress(false);
                        buflen_ = 0;
                    }

                    buf_[buflen_++] = in[i];
                }
            }

            Bytes final(std::size_t out_len)
            {
                count(buflen_);
                std::fill(buf_.begin() + buflen_, buf_.end(), Byte(0));
                compress(true);

                Bytes out(4 * h_.size());
                for (std::size_t i = 0; i < h_.size(); ++i)
                    store_le(out.data() + i * 4, h_[i], 4);
                out.resize(out_len);
                return out;
            }

        private:
            void count(std::size_t n)
            {
                t_[0] += U32(n);
                if (t_[0] < n)
                    ++t_[1];
            }

            void compress(bool last)
            {
                U32 m[16], v[16];
                for (std::size_t i = 0; i < 16; ++i)
                    m[i] = load_u32(buf_.data() + i * 4);

                for (std::size_t i = 0; i < 8; ++i)
                    v[i] = h_[i];

                v[8] = kBlake2sIV[0];
                v[9] = kBlake2sIV[1];
                v[10] = kBlake2sIV[2];
                v[11] = kBlake2sIV[3];
                v[12] = kBlake2sIV[4] ^ t_[0];
                v[13] = kBlake2sIV[5] ^ t_[1];
                v[14] = last ? ~kBlake2sIV[6] : kBlake2sIV[6];
                v[15] = kBlake2sIV[7];

                auto mix = [&v](int a, int b, int c, int d, U32 x, U32 y) {
                    v[a] = v[a] + v[b] + x;
                    v[d] = std::rotr(v[d] ^ v[a], 16);
                    v[c] = v[c] + v[d];
                    v[b] = std::rotr(v[b] ^ v[c], 12);
                    v[a] = v[a] + v[b] + y;
                    v[d] = std::rotr(v[d] ^ v[a], 8);
                    v[c] = v[c] + v[d];
                    v[b] = std::rotr(v[b] ^ v[c], 7);
                };

                for (const auto& s : kSigma) {
                    mix(0, 4, 8, 12, m[s[0]], m[s[1]]);
                    mix(1, 5, 9, 13, m[s[2]], m[s[3]]);
                    mix(2, 6, 10, 14, m[s[4]], m[s[5]]);
                    mix(3, 7, 11, 15, m[s[6]], m[s[7]]);
                    mix(0, 5, 10, 15, m[s[8]], m[s[9]]);
                    mix(1, 6, 11, 12, m[s[10]], m[s[11]]);
                    mix(2, 7, 8, 13, m[s[12]], m[s[13]]);
                    mix(3, 4, 9, 14, m[s[14]], m[s[15]]);
                }

                for (std::size_t i = 0; i < 8; ++i)
                    h_[i] ^= v[i] ^ v[i + 8];
            }

            std::array<U32, 8> h_{};
            std::array<U32, 2> t_{};
            std::array<Byte, 64> buf_{};
            std::size_t buflen_ = 0;
        };

        Byte xtime(Byte a)
        {
            return Byte((a << 1) ^ ((a & 0x80) ? 0x1b : 0));
        }

        const std::array<Byte, 256>& sbox()
        {
            static const auto s = [] {
                std::array<Byte, 256> exp{}, log{}, box{};
                Byte p = 1;

                for (int i = 0; i < 255; ++i) {
                    exp[i] = p;
                    log[p] = Byte(i);
                    p = Byte(p ^ xtime(p));
                }

                box[0] = 0x63;
                for (int a = 1; a < 256; ++a) {
                    const int i = exp[(255 - log[a]) % 255];
                    int x = i;
                    for (int r = 1; r <= 4; ++r)
                        x ^= ((i << r) | (i >> (8 - r))) & 0xff;
                    box[a] = Byte(x ^ 0x63);
                }

                return box;
            }();

            return s;
        }

        std::array<U32, 44> expand_key(std::span<const Byte> key)
        {
            const auto& s = sbox();
            std::array<U32, 44> w{};
            for (std::size_t i = 0; i < 4; ++i)
                w[i] = load_u32(key.data() + i * 4);

            Byte rcon = 1;
            for (std::size_t i = 4; i < w.size(); ++i) {
                U32 t = w[i - 1];

                if (i % 4 == 0) {
                    t = U32(s[Byte(t >> 8)]) | U32(s[Byte(t >> 16)]) << 8 | U32(s[Byte(t >> 24)]) << 16 | U32(s[Byte(t)]) << 24;
                    t ^= rcon;
                    rcon = xtime(rcon);
                }

                w[i] = w[i - 4] ^ t;
            }

            return w;
        }

        void encrypt_block(const std::array<U32, 44>& w, const Byte in[16], Byte out[16])
        {
            const auto& s = sbox();
            Byte st[16], t[16];
            for (std::size_t i = 0; i < 16; ++i)
                st[i] = Byte(in[i] ^ Byte(w[i / 4] >> (8 * (i % 4))));

            for (std::size_t round = 1; round <= 10; ++round) {
                for (std::size_t c = 0; c < 4; ++c)
                    for (std::size_t r = 0; r < 4; ++r)
                        t[4 * c + r] = s[st[4 * ((c + r) % 4) + r]];

                for (std::size_t c = 0; c < 4; ++c) {
                    const Byte a0 = t[4 * c], a1 = t[4 * c + 1], a2 = t[4 * c + 2], a3 = t[4 * c + 3];

                    if (round < 10) {
                        const Byte u = Byte(a0 ^ a1 ^ a2 ^ a3);
                        st[4 * c] = Byte(a0 ^ u ^ xtime(Byte(a0 ^ a1)));
                        st[4 * c + 1] = Byte(a1 ^ u ^ xtime(Byte(a1 ^ a2)));
                        st[4 * c + 2] = Byte(a2 ^ u ^ xtime(Byte(a2 ^ a3)));
                        st[4 * c + 3] = Byte(a3 ^ u ^ xtime(Byte(a3 ^ a0)));
                    } else {
                        st[4 * c] = a0;
                        st[4 * c + 1] = a1;
                        st[4 * c + 2] = a2;
                        st[4 * c + 3] = a3;
                    }

                    const U32 k = w[4 * round + c];

                    for (std::size_t r = 0; r < 4; ++r)
                        st[4 * c + r] ^= Byte(k >> (8 * r));
                }
            }

            std::copy(st, st + 16, out);
        }
    }

    Bytes blake2s(std::span<const Byte> in, std::span<const Byte> key, std::size_t out_len)
    {
        if (out_len < 1 || out_len > 32 || key.size() > 32)
            throw FormatError("blake2s: digest length or key length out of range");

        Blake2s b(key, out_len);
        b.update(in.data(), in.size());
        return b.final(out_len);
    }

    void aes128_ctr_xor(std::span<Byte> data, std::span<const Byte> key, const std::array<Byte, 16>& iv)
    {
        if (key.size() != 16)
            throw FormatError("aes-128: the key must be 16 bytes");

        const auto w = expand_key(key);
        std::array<Byte, 16> counter = iv, stream;

        for (std::size_t i = 0; i < data.size(); i += 16) {
            encrypt_block(w, counter.data(), stream.data());

            const std::size_t m = std::min<std::size_t>(16, data.size() - i);
            for (std::size_t k = 0; k < m; ++k)
                data[i + k] ^= stream[k];

            for (int k = 15; k >= 0 && ++counter[k] == 0; --k) {}
        }
    }
}
