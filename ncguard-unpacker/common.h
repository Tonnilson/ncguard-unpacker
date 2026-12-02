#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <mutex>
#include <span>
#include <thread>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace ncg {
    using Byte = std::uint8_t;
    using Bytes = std::vector<Byte>;
    using U16 = std::uint16_t;
    using U32 = std::uint32_t;
    using U64 = std::uint64_t;
    namespace fs = std::filesystem;

    struct FormatError : std::runtime_error {
        using std::runtime_error::runtime_error;
    };

    std::string hex(U64 value);
    std::string hex_bytes(std::span<const Byte> bytes);
    Bytes from_hex(std::string_view s);

    U64 align_up(U64 v, U64 a);
    U32 u32(U64 v);
    std::size_t host_size(U64 v);

    inline U64 load_le(const Byte* p, std::size_t n)
    {
        U64 v = 0;
        for (std::size_t i = 0; i < n; ++i)
            v |= U64(p[i]) << (8 * i);
        return v;
    }

    inline U32 load_u32(const Byte* p)
    {
        return U32(load_le(p, 4));
    }

    inline std::int32_t load_i32(const Byte* p)
    {
        return static_cast<std::int32_t>(load_u32(p));
    }

    inline void store_le(Byte* p, U64 v, std::size_t n)
    {
        for (std::size_t i = 0; i < n; ++i)
            p[i] = static_cast<Byte>(v >> (8 * i));
    }

    struct View {
        std::span<const Byte> s;

        View() = default;
        View(std::span<const Byte> b) : s(b) {}
        View(const Bytes& b) : s(b) {}
        View(std::span<const Byte> b, std::size_t off, std::size_t len)
        {
            off = std::min(off, b.size());
            s = b.subspan(off, std::min(len, b.size() - off));
        }

        const Byte* data() const { return s.data(); }
        std::size_t size() const { return s.size(); }

        void require(std::size_t off, std::size_t n) const
        {
            if (off > s.size() || n > s.size() - off)
                throw FormatError("truncated binary structure");
        }

        U64 get(std::size_t off, std::size_t n) const
        {
            require(off, n);
            return load_le(s.data() + off, n);
        }

        U16 w(std::size_t off) const { return U16(get(off, 2)); }
        U32 d(std::size_t off) const { return U32(get(off, 4)); }
        U64 q(std::size_t off) const { return get(off, 8); }
    };

    void put(Bytes& b, std::size_t off, U64 v, std::size_t n);
    void copy_range(Bytes& dst, std::size_t to, std::span<const Byte> src, std::size_t from, std::size_t n);

    Bytes read_file(const fs::path& p);
    void write_file(const fs::path& p, const Bytes& b);

    template <class F>
    void parallel_for(std::size_t n, F&& f)
    {
        const std::size_t workers = std::min<std::size_t>(n, std::max(1u, std::thread::hardware_concurrency()));
        if (workers <= 1) {
            for (std::size_t i = 0; i < n; ++i)
                f(i);

            return;
        }

        std::atomic<std::size_t> next{ 0 };
        std::exception_ptr error;
        std::mutex lock;
        auto work = [&] {
            for (std::size_t i; (i = next++) < n;) {
                try {
                    f(i);
                } catch (...) {
                    std::scoped_lock guard(lock);

                    if (!error)
                        error = std::current_exception();
                }
            }
        };

        {
            std::vector<std::jthread> pool;
            for (std::size_t w = 1; w < workers; ++w)
                pool.emplace_back(work);

            work();
        }

        if (error)
            std::rethrow_exception(error);
    }
}
