#include "bbt.h"

#include <unicorn/unicorn.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>

#pragma comment(lib, "unicorn")

namespace ncg::bbt {
    namespace {

        constexpr std::size_t kCompactSizeOfImage = 0xa, kCompactImageBase = 0x16;
        constexpr U64 kStackBase = 0x20000000, kFrame = 0x20010000, kStackSize = 0x20000;
        constexpr std::size_t kMaxCandidates = 32, kInsnBudget = 250000;
        constexpr U64 kTimeoutUs = 10'000'000;

        // Shared prologue of both generations' cipher routines:
        //   g38:     f(buf, len, key*, nonce*, counter)
        //   2026-12: f(buf, len, constants*, key*, nonce*, counter)
        constexpr std::array<Byte, 22> kWrapperPrefix = {
            0x4c, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x89, 0x54,
            0x24, 0x10, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x81, 0xec
        };

        struct Store {
            U32 rva;
            int disp;
        };

        struct Candidate {
            U32 start;
            U64 key_off, nonce_off;
        };

        struct Result {
            chacha::KeyMaterial km;
            U32 call_rva, wrapper_rva, block_rva;
            bool block_from_parameter; // 2026-12: the constants are handed over by pointer, no block primitive to find
            U64 insns;
        };

        std::vector<std::vector<Store>> store_runs(const pe::Module& mod)
        {
            std::vector<std::vector<Store>> runs;
            std::vector<Store> current;

            for (const auto& s : mod.sections) {
                if (!(s.chars & pe::kScnExecute))
                    continue;

                const std::span<const Byte> d = s.body();

                for (std::size_t j = 0; j + 8 <= d.size(); ++j) {
                    if (d[j] != 0xc6 || d[j + 1] != 0x84 || d[j + 2] != 0x24)
                        continue;

                    const int disp = load_i32(&d[j + 3]);
                    if (disp < 0 || disp > 0x8000)
                        continue;

                    const U32 rva = s.rva + U32(j);

                    if (!current.empty() && (disp != current.back().disp + 1 || rva - current.back().rva > 8192)) {
                        runs.push_back(std::move(current));
                        current.clear();
                    }

                    current.push_back({ rva, disp });
                }

                if (!current.empty()) {
                    runs.push_back(std::move(current));
                    current.clear();
                }
            }

            return runs;
        }

        std::vector<Candidate> locate_candidates(const pe::Module& mod)
        {
            const auto runs = store_runs(mod);
            std::vector<Candidate> out;

            for (std::size_t k = 0; k + 1 < runs.size(); ++k) {
                const auto& f = runs[k], & s = runs[k + 1];

                if (f.size() >= 32 && s.size() >= 12 && s.front().rva > f.back().rva &&
                    s.front().rva - f.back().rva < 0x10000 && f.front().disp + int(f.size()) <= s.front().disp)
                    out.push_back({ f.front().rva, U64(f.front().disp), U64(s.front().disp) });
            }

            if (out.size() > kMaxCandidates)
                throw FormatError("bbt: ambiguous immediate-store locator");

            return out;
        }

        struct Emu {
            const Bytes& img;
            U64 base;
            std::vector<std::pair<U32, U32>> exec;
            U64 key_off, nonce_off;
            std::optional<Result> result;
            std::string error;
            U64 insns = 0;

            bool in_exec(U32 rva, U32 len) const
            {
                for (const auto& [lo, hi] : exec)
                    if (lo <= rva && U64(rva) + len <= hi)
                        return true;

                return false;
            }
        };

        void stop(Emu& e, std::string why, uc_engine* uc)
        {
            if (e.error.empty())
                e.error = std::move(why);
            uc_emu_stop(uc);
        }

        // The wrapper's first call whose target initializes all four state constants.
        std::optional<U32> find_block_primitive(const Emu& e, U32 wrapper_rva)
        {
            std::array<Byte, 4> pat[4];
            for (int k = 0; k < 4; ++k)
                store_le(pat[k].data(), chacha::kConstants[std::size_t(k)], 4);

            const U32 span = 0x100, probe = 0x80;

            for (U32 j = 0; j + 5 <= span && wrapper_rva + j + 5 <= e.img.size(); ++j) {
                if (e.img[wrapper_rva + j] != 0xe8)
                    continue;

                const std::int64_t t = std::int64_t(wrapper_rva + j) + 5 + load_i32(&e.img[wrapper_rva + j + 1]);

                if (t < 0 || U64(t) + probe > e.img.size())
                    continue;

                bool all = true;

                for (int k = 0; k < 4 && all; ++k) {
                    const auto it = std::search(e.img.begin() + std::ptrdiff_t(t),
                                                e.img.begin() + std::ptrdiff_t(t) + probe,
                                                pat[k].begin(), pat[k].end());
                    if (it == e.img.begin() + std::ptrdiff_t(t) + probe)
                        all = false;
                }

                if (all)
                    return U32(t);
            }

            return {};
        }

        void code_hook(uc_engine* uc, U64 address, U32 size, void* user)
        {
            auto* e = static_cast<Emu*>(user);

            if (e->result || !e->error.empty()) {
                uc_emu_stop(uc);
                return;
            }

            ++e->insns;
            const U64 rva64 = address - e->base;

            if (rva64 >= e->img.size() || !e->in_exec(U32(rva64), size)) {
                stop(*e, "execution left bbt executable bytes", uc);
                return;
            }

            const Byte* raw = &e->img[std::size_t(rva64)];

            if (raw[0] == 0xcd || (size >= 2 && raw[0] == 0x0f && (raw[1] == 0x05 || raw[1] == 0x34))) {
                stop(*e, "system interaction is not permitted in parameter extraction", uc);
                return;
            }

            if (raw[0] != 0xe8 || size != 5)
                return;

            const std::int64_t target = std::int64_t(rva64) + 5 + load_i32(raw + 1);

            if (target < 0 || U64(target) + kWrapperPrefix.size() > e->img.size() || std::memcmp(&e->img[std::size_t(target)], kWrapperPrefix.data(), kWrapperPrefix.size()) != 0)
                return;

            const U64 stack_end = kStackBase + kStackSize;
            U64 r8 = 0, r9 = 0, rsp = 0;
            uc_reg_read(uc, UC_X86_REG_R8, &r8);
            uc_reg_read(uc, UC_X86_REG_R9, &r9);
            uc_reg_read(uc, UC_X86_REG_RSP, &rsp);

            Result r;
            r.call_rva = U32(rva64);
            r.wrapper_rva = U32(target);
            r.block_from_parameter = false;
            r.block_rva = 0;
            U64 key = 0, nonce = 0, counter = 0;

            if (r8 == kFrame + e->key_off && r9 == kFrame + e->nonce_off && rsp == kFrame) {
                // g38: f(buf, len, key*, nonce*, counter); the constants are built inside the callee.
                key = r8;
                nonce = r9;
                counter = kFrame + 0x20;

                const auto block = find_block_primitive(*e, U32(target));
                if (!block) {
                    stop(*e, "cannot locate the cipher block primitive", uc);
                    return;
                }

                r.block_rva = *block;
            } else if (r9 == kFrame + e->key_off && rsp == kFrame && kStackBase <= r8 && r8 + 16 <= stack_end) {
                // 2026-12: f(buf, len, constants*, key*, nonce*, counter) with the nonce and the counter on the stack.
                key = r9;
                counter = rsp + 0x28;
                r.block_from_parameter = true;

                if (uc_mem_read(uc, rsp + 0x20, &nonce, 8) != UC_ERR_OK ||
                    uc_mem_read(uc, r8, r.km.constants.data(), r.km.constants.size() * 4) != UC_ERR_OK) {
                    stop(*e, "cannot read cipher parameters from the stack", uc);
                    return;
                }
            } else {
                stop(*e, "cipher ABI does not reference the located stack arrays", uc);
                return;
            }

            if (nonce != kFrame + e->nonce_off || nonce + 12 > stack_end) {
                stop(*e, "cipher ABI does not reference the located stack arrays", uc);
                return;
            }

            r.insns = e->insns;

            if (uc_mem_read(uc, key, r.km.key.data(), r.km.key.size()) != UC_ERR_OK ||
                uc_mem_read(uc, nonce, r.km.nonce.data(), r.km.nonce.size()) != UC_ERR_OK ||
                uc_mem_read(uc, counter, &r.km.counter, 4) != UC_ERR_OK) {
                stop(*e, "cannot read cipher parameters from the stack", uc);
                return;
            }

            e->result = std::move(r);
            uc_emu_stop(uc);
        }

        bool mem_hook(uc_engine* uc, uc_mem_type, U64 address, int size, std::int64_t, void* user)
        {
            auto* e = static_cast<Emu*>(user);

            if (address < kStackBase || address + U64(size) > kStackBase + kStackSize) {
                U64 rip = 0;
                uc_reg_read(uc, UC_X86_REG_RIP, &rip);
                stop(*e, "accessed non-stack data " + hex(address) + " at rva " + hex(rip - e->base), uc);
                return false;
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

        std::optional<Result> run_candidate(const Bytes& img, U64 base, const std::vector<std::pair<U32, U32>>& exec, const Candidate& c, std::string* error)
        {
            UcGuard guard;
            uc_engine*& uc = guard.uc;

            if (uc_open(UC_ARCH_X86, UC_MODE_64, &uc) != UC_ERR_OK) {
                *error = "uc_open failed";
                return {};
            }

            Emu e{ img, base, exec, c.key_off, c.nonce_off, {}, {}, 0 };

            if (uc_mem_map(uc, base, (img.size() + 0xfff) & ~U64(0xfff), UC_PROT_ALL) != UC_ERR_OK ||
                uc_mem_write(uc, base, img.data(), img.size()) != UC_ERR_OK ||
                uc_mem_map(uc, kStackBase, kStackSize, UC_PROT_ALL) != UC_ERR_OK) {
                *error = "uc memory setup failed";
                return {};
            }

            uc_hook ch, mh;
            if (uc_hook_add(uc, &ch, UC_HOOK_CODE, reinterpret_cast<void*>(code_hook), &e, 1, 0) != UC_ERR_OK ||
                uc_hook_add(uc, &mh, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(mem_hook), &e, 1, 0) != UC_ERR_OK) {
                *error = "uc hook setup failed";
                return {};
            }

            U64 rsp = kFrame, eflags = 2;
            uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
            uc_reg_write(uc, UC_X86_REG_EFLAGS, &eflags);

            const uc_err err = uc_emu_start(uc, base + c.start, base + img.size(), kTimeoutUs, kInsnBudget);

            if (e.result)
                return e.result;

            *error = !e.error.empty() ? e.error
                     : err != UC_ERR_OK ? std::string("emulation failed: ") + uc_strerror(err)
                                        : "did not reach the cipher call within its limits";
            return {};
        }
    }

    chacha::KeyMaterial derive_key(const pe::Module& bbt)
    {
        const U64 base = View(bbt.header).q(kCompactImageBase);
        const U32 size_of_image = View(bbt.header).d(kCompactSizeOfImage);

        for (const auto& s : bbt.sections)
            if (U64(s.rva) + s.body().size() > size_of_image)
                throw FormatError("bbt: sections exceed the compact SizeOfImage");

        if (base < kStackBase + kStackSize && kStackBase < base + size_of_image)
            throw FormatError("bbt: module base overlaps the isolated emulation stack");

        Bytes img(size_of_image, Byte(0));
        std::vector<std::pair<U32, U32>> exec;

        for (const auto& s : bbt.sections) {
            std::copy(s.body().begin(), s.body().end(), img.begin() + std::ptrdiff_t(s.rva));
            if (s.chars & pe::kScnExecute)
                exec.push_back({ s.rva, s.rva + U32(s.body().size()) });
        }

        const auto cands = locate_candidates(bbt);

        if (cands.empty())
            throw FormatError("bbt: no immediate-store candidates found");

        std::optional<Result> found;
        std::string rejected;

        for (std::size_t k = 0; k < cands.size(); ++k) {
            std::string error;
            if (auto r = run_candidate(img, base, exec, cands[k], &error)) {
                if (found)
                    throw FormatError("bbt: more than one candidate produced a complete decode");

                found = std::move(*r);
                continue;
            }

            rejected += " [" + std::to_string(k) + " @" + hex(cands[k].start) + ": " + error + "]";
        }

        if (!found)
            throw FormatError("bbt: no candidate reached the cipher call:" + rejected);

        std::cout << "  bbt: key-installation routine emulated from " << hex(found->call_rva) << " (wrapper " << hex(found->wrapper_rva)
                  << (found->block_from_parameter ? ", constants passed by pointer" : ", block " + hex(found->block_rva)) << ", "
                  << found->insns << " insns, " << cands.size() << " candidate(s))\n";
        return found->km;
    }
}
