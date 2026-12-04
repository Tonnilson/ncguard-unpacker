#include "stub.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <unicorn/unicorn.h>

#include <algorithm>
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

        std::vector<Write> frame_loads(const Bytes& data, U64 base, const std::vector<Section>& sections)
        {
            std::vector<Write> out;
            UcGuard guard;

            if (uc_open(UC_ARCH_X86, UC_MODE_64, &guard.uc) != UC_ERR_OK)
                throw FormatError("stub: cannot open the emulator");

            uc_engine* uc = guard.uc;

            // The image as the loader maps it (headers, sections at their RVAs, zero-filled gaps), read-only so
            // that no junk sequence changes the code later sites run, and a stack for its frames: the junk between a load and its store pushes flags and reads the image.
            U64 image_size = align_up(std::min<U64>(data.size(), 0x1000), 0x1000);
            for (const Section& s : sections)
                if (s.raw_size)
                    image_size = std::max(image_size, align_up(U64(s.rva) + s.raw_size, 0x1000));

            U64 stack = kStack;

            // An image base below the usual ones
            if (stack < base + image_size && stack + kStackSize > base)
                stack = base > kStackSize ? base - kStackSize : align_up(base + image_size, 0x10000);

            const U64 rsp = stack + (kRsp - kStack), stack_end = stack + kStackSize;

            if (uc_mem_map(uc, base, image_size, UC_PROT_READ | UC_PROT_EXEC) != UC_ERR_OK ||
                uc_mem_map(uc, stack, kStackSize, UC_PROT_ALL) != UC_ERR_OK)
                throw FormatError("stub: cannot map the stub");

            if (uc_mem_write(uc, base, data.data(), std::min<U64>(data.size(), 0x1000)) != UC_ERR_OK)
                throw FormatError("stub: cannot copy the stub");

            for (const Section& s : sections)
                if (raw_data(s, data) && uc_mem_write(uc, base + s.rva, data.data() + s.raw, s.raw_size) != UC_ERR_OK)
                    throw FormatError("stub: cannot copy the stub");

            Watch watch{ 0, rsp, stack_end, {}, 0 };
            uc_hook hook;

            if (uc_hook_add(uc, &hook, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(on_write), &watch, 1, 0) != UC_ERR_OK)
                throw FormatError("stub: cannot watch memory");

            constexpr U64 flags = 2;
            const int regs[] = { UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX, UC_X86_REG_RSP, UC_X86_REG_RBP,
                                UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10, UC_X86_REG_R11,
                                UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15 };

            for (const Section& s : sections) {
                if (!(s.chars & 0x20000000) || !raw_data(s, data))
                    continue;

                const Byte* code = data.data() + s.raw;

                for (std::size_t i = 0; i + 10 <= s.raw_size; ++i) {
                    if ((code[i] != 0x48 && code[i] != 0x49) || (code[i + 1] & 0xf8) != 0xb8)
                        continue;

                    const U64 value = load_le(code + i + 2, 8);
                    watch = Watch{ value, rsp, stack_end, {}, 0 };

                    for (std::size_t r = 0; r < std::size(regs); ++r) {
                        const U64 poison = 0x1111000000000000ull + r;
                        uc_reg_write(uc, regs[r], &poison);
                    }

                    uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
                    uc_reg_write(uc, regs[(code[i + 1] & 7) | (code[i] == 0x49 ? 8 : 0)], &value);
                    uc_reg_write(uc, UC_X86_REG_EFLAGS, &flags);
                    uc_emu_start(uc, base + s.rva + i, 0, 0, kInsnBudget);

                    for (std::size_t d = 0; d < watch.count; ++d) {
                        Write w{ s.rva + U32(i), watch.disps[d], 8, {} };
                        store_le(w.data.data(), value, 8);
                        out.push_back(w);
                    }
                }
            }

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

        // Every (constants, key, nonce, counter) window of every frame under which `payload` is a container.
        std::vector<chacha::Stream> validated(const std::vector<Frame>& frames, std::size_t align, std::span<const Byte> payload, const chacha::Stream* inner)
        {
            std::vector<chacha::Stream> hits;

            for (const Frame& f : frames) {
                auto window = [&](U32 at, std::size_t length, Byte* out) {
                    for (std::size_t i = 0; i < length; ++i) {
                        const auto it = f.bytes.find(at + U32(i));

                        if (it == f.bytes.end())
                            return false;

                        out[i] = it->second;
                    }

                    return true;
                };

                std::array<Byte, 32> key;
                std::array<Byte, 12> nonce;
                std::array<Byte, 16> constants;

                for (auto ki = f.bytes.begin(); ki != f.bytes.end(); ++ki) {
                    if (ki->first % align || !window(ki->first, key.size(), key.data()))
                        continue;

                    for (auto ni = f.bytes.begin(); ni != f.bytes.end(); ++ni) {
                        if (ni->first % align || !window(ni->first, nonce.size(), nonce.data()))
                            continue;

                        for (auto ci = f.bytes.begin(); ci != f.bytes.end(); ++ci) {
                            if (ci->first % align || !window(ci->first, constants.size(), constants.data()))
                                continue;

                            for (const U32 counter : kCounters) {
                                const chacha::Stream stream = chacha::make_stream(constants, key, nonce, counter);

                                if (chacha::trailer_decodes(payload, stream, inner) &&
                                    chacha::fits(payload, chacha::Streams{ stream, stream }, inner) &&
                                    std::find(hits.begin(), hits.end(), stream) == hits.end())
                                    hits.push_back(stream);
                            }
                        }
                    }
                }
            }

            return hits;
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

        // Record 0 is stripped by the outer stream and then by the carrier's inner one; the inner counter is found here too. The caller's stream is changed only when everything was found.
        chacha::Stream carrier{};
        chacha::Stream* local = nullptr;

        if (inner) {
            carrier = *inner;
            local = &carrier;
        }

        for (const std::size_t align : { std::size_t(8), std::size_t(4) }) {
            const auto secondary = validated(all, align, *secondary_payload, nullptr);

            if (secondary.size() != 1)
                continue;

            for (const U32 counter : kCounters) {
                if (local)
                    local->counter0 = counter;

                const auto primary = validated(all, align, *primary_payload, local);

                if (primary.size() == 1) {
                    if (inner)
                        *inner = carrier;

                    out = chacha::Streams{ primary[0], secondary[0] };
                    return true;
                }

                if (!local)
                    break;
            }
        }

        return false;
    }
}
