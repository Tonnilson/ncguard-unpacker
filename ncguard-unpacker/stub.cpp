#include "stub.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <unicorn/unicorn.h>

#include <algorithm>
#include <malloc.h>
#include <map>
#include <vector>

#pragma comment(lib, "unicorn")

namespace ncg::stub {
    namespace {
        constexpr U64 kStack = 0x30000000, kStackSize = 0x10000, kRsp = 0x30008000;
        constexpr std::size_t kInsnBudget = 128;
        constexpr U32 kWindow = 0x1000;
        constexpr std::array<U32, 4> kCounters = { 1, 0, 2, 3 };

        struct Section {
            U32 rva, raw, raw_size, chars;
        };

        struct Write {
            U32 rva, disp;
            std::size_t size;
            std::array<Byte, 8> data;
        };

        struct Frame {
            U32 anchor;
            std::map<U32, Byte> bytes;

            bool operator==(const Frame&) const = default;
        };

        std::vector<Section> sections(const Bytes& data)
        {
            const View p(data);
            const std::size_t nt = std::size_t(p.d(0x3c)), table = nt + 24 + p.w(nt + 20), count = p.w(nt + 6);
            p.require(0, table + count * 40);

            std::vector<Section> out;
            for (std::size_t k = 0; k < count; ++k) {
                const std::size_t at = table + k * 40;
                out.push_back({ p.d(at + 12), p.d(at + 20), p.d(at + 16), p.d(at + 36) });
            }

            return out;
        }

        bool raw_data(const Section& s, const Bytes& data)
        {
            return s.raw_size && s.raw <= data.size() && s.raw_size <= data.size() - s.raw;
        }

        struct Watch {
            U64 value, rsp, stack_end;
            std::array<U32, 8> disps{};
            std::size_t count = 0;
        };

        bool on_write(uc_engine*, uc_mem_type, U64 address, int size, std::int64_t value, void* user)
        {
            auto& w = *static_cast<Watch*>(user);

            if (size == 8 && address >= w.rsp && address < w.stack_end && U64(value) == w.value) {
                const auto known = w.disps.begin() + std::ptrdiff_t(w.count);
                const U32 disp = U32(address - w.rsp);

                if (w.count < w.disps.size() && std::find(w.disps.begin(), known, disp) == known)
                    w.disps[w.count++] = disp;
            }

            return true;
        }

        struct UcGuard {
            uc_engine* uc = nullptr;

            ~UcGuard()
            {
                if (uc)
                    uc_close(uc);
            }
        };

        struct Site {
            U32 rva, reg;
            U64 value;
        };

        std::vector<Site> movabs_sites(const Bytes& data, const std::vector<Section>& sections)
        {
            std::vector<Site> out;

            for (const Section& s : sections) {
                if (!(s.chars & 0x20000000) || !raw_data(s, data))
                    continue;

                const Byte* code = data.data() + s.raw;

                for (std::size_t i = 0; i + 10 <= s.raw_size; ++i)
                    if ((code[i] == 0x48 || code[i] == 0x49) && (code[i + 1] & 0xf8) == 0xb8)
                        out.push_back({ s.rva + U32(i), U32((code[i + 1] & 7) | (code[i] == 0x49 ? 8 : 0)),
                                        load_le(code + i + 2, 8) });
            }

            return out;
        }

        // The sites are independent; the per-range buffers are concatenated in site order.
        std::vector<Write> frame_loads(const Bytes& data, U64 base, const std::vector<Section>& sections)
        {
            const auto sites = movabs_sites(data, sections);

            if (sites.empty())
                return {};

            U64 image_size = align_up(std::min<U64>(data.size(), 0x1000), 0x1000);
            for (const Section& s : sections)
                if (s.raw_size)
                    image_size = std::max(image_size, align_up(U64(s.rva) + s.raw_size, 0x1000));

            U64 stack = kStack;

            // An image base below the usual ones
            if (stack < base + image_size && stack + kStackSize > base)
                stack = base > kStackSize ? base - kStackSize : align_up(base + image_size, 0x10000);

            const U64 rsp = stack + (kRsp - kStack), stack_end = stack + kStackSize;

            // The image as the loader maps it, shared read-only by every engine; the stacks are private.
            Byte* image = static_cast<Byte*>(_aligned_malloc(std::size_t(image_size), 0x1000));
            const struct ImageGuard {
                Byte* p;
                ~ImageGuard() { _aligned_free(p); }
            } image_guard{ image };

            if (!image)
                throw FormatError("stub: cannot map the stub");

            std::fill_n(image, std::size_t(image_size), Byte{ 0 });
            std::copy_n(data.data(), std::min<std::size_t>(data.size(), 0x1000), image);

            for (const Section& s : sections)
                if (raw_data(s, data))
                    std::copy_n(data.data() + s.raw, s.raw_size, image + s.rva);

            constexpr U64 flags = 2;
            const int regs[] = { UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX, UC_X86_REG_RSP, UC_X86_REG_RBP,
                                UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                                UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15 };

            const unsigned workers = std::max(1u, std::thread::hardware_concurrency());
            const std::size_t per = (sites.size() + workers - 1) / workers, ranges = (sites.size() + per - 1) / per;

            std::vector<std::vector<Write>> parts(ranges);

            parallel_for(ranges, [&](std::size_t t) {
                UcGuard guard;

                if (uc_open(UC_ARCH_X86, UC_MODE_64, &guard.uc) != UC_ERR_OK)
                    throw FormatError("stub: cannot open the emulator");

                uc_engine* uc = guard.uc;

                if (uc_mem_map_ptr(uc, base, image_size, UC_PROT_READ | UC_PROT_EXEC, image) != UC_ERR_OK ||
                    uc_mem_map(uc, stack, kStackSize, UC_PROT_ALL) != UC_ERR_OK)
                    throw FormatError("stub: cannot map the stub");

                Watch watch{ 0, rsp, stack_end, {}, 0 };
                uc_hook hook;

                if (uc_hook_add(uc, &hook, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(on_write), &watch, 1, 0) != UC_ERR_OK)
                    throw FormatError("stub: cannot watch memory");

                const std::size_t lo = t * per, hi = std::min(sites.size(), lo + per);

                for (std::size_t k = lo; k < hi; ++k) {
                    const Site& site = sites[k];
                    watch = Watch{ site.value, rsp, stack_end, {}, 0 };

                    for (std::size_t r = 0; r < std::size(regs); ++r) {
                        const U64 poison = 0x1111000000000000ull + r;
                        uc_reg_write(uc, regs[r], &poison);
                    }

                    uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
                    uc_reg_write(uc, regs[site.reg], &site.value);
                    uc_reg_write(uc, UC_X86_REG_EFLAGS, &flags);
                    uc_emu_start(uc, base + site.rva, 0, 0, kInsnBudget);

                    for (std::size_t d = 0; d < watch.count; ++d) {
                        Write w{ site.rva, watch.disps[d], 8, {} };
                        store_le(w.data.data(), site.value, 8);
                        parts[t].push_back(w);
                    }
                }
            });

            std::vector<Write> out;
            for (const auto& part : parts)
                out.insert(out.end(), part.begin(), part.end());

            return out;
        }

        std::vector<Write> direct_stores(const Bytes& data, const std::vector<Section>& sections)
        {
            std::vector<Write> out;

            for (const Section& s : sections) {
                if (!(s.chars & 0x20000000) || !raw_data(s, data))
                    continue;

                const Byte* c = data.data() + s.raw;

                for (std::size_t i = 0; i + 4 <= s.raw_size; ++i) {
                    std::size_t at = i, width = 4;
                    std::size_t disp_at = 0, disp_size = 0;

                    if (c[at] == 0x66) {
                        ++at;
                        width = 2;
                    }

                    if (c[at] == 0xc6) {
                        width = 1;
                    } else if (c[at] != 0xc7) {
                        continue;
                    }

                    ++at;

                    if (c[at] == 0x04 && c[at + 1] == 0x24) {
                        at += 2;
                    } else if (c[at] == 0x44 && c[at + 1] == 0x24) {
                        disp_at = at + 2;
                        disp_size = 1;
                        at += 3;
                    } else if (c[at] == 0x84 && c[at + 1] == 0x24) {
                        disp_at = at + 2;
                        disp_size = 4;
                        at += 6;
                    } else {
                        continue;
                    }

                    if (at + width > s.raw_size)
                        continue;

                    const U32 disp = disp_size == 1 ? c[disp_at] : disp_size == 4 ? load_u32(c + disp_at) : 0;
                    Write w{ s.rva + U32(i), disp, width, {} };
                    std::copy_n(c + at, width, w.data.begin());
                    out.push_back(w);
                }
            }

            return out;
        }

        // One frame per tracked store: the tracked stores within kWindow of it, in either order (a function's own frame is among them), with the direct stores of that code range filling the gaps.
        std::vector<Frame> frames(const std::vector<Write>& tracked, const std::vector<Write>& direct)
        {
            std::vector<Frame> out;

            for (const Write& anchor : tracked) {
                for (const bool last_wins : { true, false }) {
                    Frame f{ anchor.rva, {} };

                    for (std::size_t k = 0; k < tracked.size(); ++k) {
                        const Write& w = tracked[last_wins ? k : tracked.size() - 1 - k];
                        const U64 distance = w.rva > anchor.rva ? w.rva - anchor.rva : anchor.rva - w.rva;

                        if (distance > kWindow)
                            continue;

                        for (std::size_t b = 0; b < w.size; ++b)
                            f.bytes[w.disp + U32(b)] = w.data[b];
                    }

                    if (f.bytes.size() < 48)
                        continue;

                    const U32 lo = f.bytes.begin()->first - std::min<U32>(0x40, f.bytes.begin()->first), hi = f.bytes.rbegin()->first + 0x40;

                    for (const Write& w : direct) {
                        if (U64(w.rva) + kWindow < anchor.rva || w.rva > U64(anchor.rva) + kWindow || w.disp + U32(w.size) <= lo || w.disp > hi)
                            continue;

                        for (std::size_t b = 0; b < w.size; ++b)
                            f.bytes.try_emplace(w.disp + U32(b), w.data[b]);
                    }

                    if (std::find(out.begin(), out.end(), f) == out.end())
                        out.push_back(std::move(f));
                }
            }

            return out;
        }

        U32 tail_word(std::span<const Byte> payload)
        {
            return load_u32(payload.data() + payload.size() - 4);
        }

        template <std::size_t N>
        std::vector<std::array<Byte, N>> aligned_windows(const Frame& f, std::size_t align)
        {
            std::vector<std::array<Byte, N>> out;

            for (const auto& [at, byte] : f.bytes) {
                if (at % align)
                    continue;

                std::array<Byte, N> bytes;
                std::size_t n = 0;

                while (n < N) {
                    const auto it = f.bytes.find(at + U32(n));

                    if (it == f.bytes.end())
                        break;

                    bytes[n++] = it->second;
                }

                if (n == N)
                    out.push_back(bytes);
            }

            return out;
        }

        template <class Visit>
        void frame_windows(const Frame& f, std::size_t align, Visit&& visit)
        {
            const auto keys = aligned_windows<32>(f, align);
            const auto nonces = aligned_windows<12>(f, align);
            const auto constants = aligned_windows<16>(f, align);

            for (const auto& key : keys)
                for (const auto& nonce : nonces)
                    for (const auto& constant : constants)
                        visit(constant, key, nonce);
        }

        struct TrailerHit {
            chacha::Stream stream;
            U32 target;
        };

        // Candidates whose outer trailer word at `pos` equals one of `targets`, in enumeration order.
        std::vector<TrailerHit> trailer_hits(const std::vector<Frame>& frames, std::size_t align, U64 pos,
                                            std::span<const U32> targets)
        {
            std::vector<std::vector<TrailerHit>> parts(frames.size());

            parallel_for(frames.size(), [&](std::size_t t) {
                frame_windows(frames[t], align, [&](const std::array<Byte, 16>& constants, const std::array<Byte, 32>& key,
                                                   const std::array<Byte, 12>& nonce) {
                    for (const U32 counter : kCounters) {
                        const chacha::Stream stream = chacha::make_stream(constants, key, nonce, counter);
                        const U32 word = chacha::keystream_word(stream, pos);

                        for (std::size_t c = 0; c < targets.size(); ++c)
                            if (word == targets[c])
                                parts[t].push_back({ stream, U32(c) });
                    }
                });
            });

            std::vector<TrailerHit> out;
            for (const auto& part : parts)
                out.insert(out.end(), part.begin(), part.end());

            return out;
        }

        std::vector<chacha::Stream> validated_secondary(const std::vector<Frame>& frames, std::size_t align,
                                                        std::span<const Byte> payload, U64 pos, U32 target)
        {
            std::vector<std::vector<chacha::Stream>> parts(frames.size());

            parallel_for(frames.size(), [&](std::size_t t) {
                frame_windows(frames[t], align, [&](const std::array<Byte, 16>& constants, const std::array<Byte, 32>& key,
                                                   const std::array<Byte, 12>& nonce) {
                    for (const U32 counter : kCounters) {
                        const chacha::Stream stream = chacha::make_stream(constants, key, nonce, counter);

                        if (chacha::keystream_word(stream, pos) == target &&
                            chacha::fits(payload, chacha::Streams{ stream, stream }, nullptr))
                            parts[t].push_back(stream);
                    }
                });
            });

            std::vector<chacha::Stream> out;

            for (const auto& part : parts)
                for (const auto& stream : part)
                    if (std::find(out.begin(), out.end(), stream) == out.end())
                        out.push_back(stream);

            return out;
        }
    }

    bool recover_streams(const Bytes& data, const std::vector<Row>& rows, chacha::Stream* inner, chacha::Streams& out)
    {
        if (rows.empty() || rows[0].len < 16)
            return false;

        const View p(data);
        const U64 base = p.q(std::size_t(p.d(0x3c)) + 24 + 0x18);
        const auto secs = sections(data);
        const auto tracked = frame_loads(data, base, secs);

        if (tracked.empty())
            return false;

        const auto all = frames(tracked, direct_stores(data, secs));

        // Every other slot shares one stream: the smallest slot with room for a record decides fastest.
        std::size_t probe = 0;

        for (std::size_t k = 1; k < rows.size(); ++k)
            if (rows[k].len >= 64 && (!probe || rows[k].len < rows[probe].len))
                probe = k;

        if (!probe)
            return false;

        const auto secondary_payload = payload_of(data, rows[probe]), primary_payload = payload_of(data, rows[0]);

        if (!secondary_payload || !primary_payload)
            return false;

        // A trailer decodes when the candidate's keystream word there equals the stored tail ^ 0xffffffff,
        // ^ the inner stream's word for the layered primary.
        const U64 sec_pos = secondary_payload->size() - 4, prim_pos = primary_payload->size() - 4;
        const U32 sec_target = tail_word(*secondary_payload) ^ 0xffffffffu;
        const U32 prim_target = tail_word(*primary_payload) ^ 0xffffffffu;

        // Record 0 is stripped by the outer stream and then by the carrier's inner one; the inner counter is found here too. The caller's stream is changed only when everything was found.
        chacha::Stream carrier{};
        chacha::Stream* local = nullptr;

        if (inner) {
            carrier = *inner;
            local = &carrier;
        }

        for (const std::size_t align : { std::size_t(8), std::size_t(4) }) {
            const auto secondary = validated_secondary(all, align, *secondary_payload, sec_pos, sec_target);

            if (secondary.size() != 1)
                continue;

            const std::size_t counters = local ? kCounters.size() : 1;
            std::array<U32, 4> targets{ prim_target, prim_target, prim_target, prim_target };

            for (std::size_t c = 0; c < counters; ++c) {
                if (local) {
                    local->counter0 = kCounters[c];
                    targets[c] ^= chacha::keystream_word(*local, prim_pos);
                }
            }

            const auto hits = trailer_hits(all, align, prim_pos, std::span<const U32>(targets.data(), counters));

            for (std::size_t c = 0; c < counters; ++c) {
                if (local)
                    local->counter0 = kCounters[c];

                std::vector<chacha::Stream> primary;

                for (const TrailerHit& h : hits) {
                    if (h.target != c || std::find(primary.begin(), primary.end(), h.stream) != primary.end())
                        continue;

                    if (!chacha::fits(*primary_payload, chacha::Streams{ h.stream, h.stream }, local))
                        continue;

                    primary.push_back(h.stream);
                }

                if (primary.size() == 1) {
                    if (inner)
                        *inner = carrier;

                    out = chacha::Streams{ primary[0], secondary[0] };
                    return true;
                }
            }
        }

        return false;
    }
}
