#include "common.h"

#include <fstream>
#include <limits>
#include <sstream>

namespace ncg {
    std::string hex(U64 value)
    {
        std::ostringstream s;
        s << std::hex << value;
        return s.str();
    }

    std::string hex_bytes(std::span<const Byte> bytes)
    {
        static constexpr char kDigits[] = "0123456789abcdef";
        std::string s;
        s.reserve(bytes.size() * 2);

        for (Byte b : bytes) {
            s.push_back(kDigits[b >> 4]);
            s.push_back(kDigits[b & 15]);
        }

        return s;
    }

    Bytes from_hex(std::string_view s)
    {
        if (s.size() % 2)
            throw FormatError("odd hex length");

        auto nibble = [](char c) {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
            if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;

            throw FormatError(std::string("invalid hex digit '") + c + "'");
        };

        Bytes b(s.size() / 2);

        for (std::size_t i = 0; i < b.size(); ++i)
            b[i] = static_cast<Byte>(nibble(s[2 * i]) << 4 | nibble(s[2 * i + 1]));

        return b;
    }

    U64 align_up(U64 v, U64 a)
    {
        if (v > std::numeric_limits<U64>::max() - (a - 1))
            throw FormatError("alignment overflow");

        return (v + a - 1) & ~(a - 1);
    }

    U32 u32(U64 v)
    {
        if (v > std::numeric_limits<U32>::max())
            throw FormatError("PE field exceeds 32 bits");

        return static_cast<U32>(v);
    }

    std::size_t host_size(U64 v)
    {
        if (v > std::numeric_limits<std::size_t>::max())
            throw FormatError("buffer exceeds host size");

        return static_cast<std::size_t>(v);
    }

    void put(Bytes& b, std::size_t off, U64 v, std::size_t n)
    {
        View(b).require(off, n);
        store_le(b.data() + off, v, n);
    }

    void copy_range(Bytes& dst, std::size_t to, std::span<const Byte> src, std::size_t from, std::size_t n)
    {
        View(dst).require(to, n);
        View(src).require(from, n);
        std::copy_n(src.begin() + from, n, dst.begin() + to);
    }

    Bytes read_file(const fs::path& p)
    {
        std::ifstream f(p, std::ios::binary | std::ios::ate);

        if (!f)
            throw std::runtime_error("cannot open: " + p.string());

        const auto end = f.tellg();

        if (end < 0)
            throw std::runtime_error("invalid file length: " + p.string());

        Bytes b(host_size(static_cast<U64>(end)));
        f.seekg(0);

        if (!b.empty() && !f.read(reinterpret_cast<char*>(b.data()), static_cast<std::streamsize>(b.size())))
            throw std::runtime_error("cannot read: " + p.string());

        return b;
    }

    void write_file(const fs::path& p, const Bytes& b)
    {
        constexpr std::size_t kChunk = 4 << 20;
        std::ofstream f(p, std::ios::binary | std::ios::trunc);

        if (!f)
            throw std::runtime_error("cannot create: " + p.string());

        for (std::size_t at = 0; at < b.size(); at += kChunk) {
            const std::size_t n = std::min(kChunk, b.size() - at);
            f.write(reinterpret_cast<const char*>(b.data()) + at, static_cast<std::streamsize>(n));
        }

        f.close();

        if (!f)
            throw std::runtime_error("cannot write: " + p.string());
    }
}
