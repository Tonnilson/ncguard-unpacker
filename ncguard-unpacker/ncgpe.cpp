#include "ncgpe.h"

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <unicorn/unicorn.h>

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <set>
#include <utility>

#pragma comment(lib, "unicorn")

namespace ncg::ncgpe {
    namespace {
        constexpr U32 kScnExecute = 0x20000000, kScnWrite = 0x80000000;
        constexpr std::size_t kMirrorSize = 0x19e, kMirrorCount = 10;
        constexpr std::size_t kStreamRecords = 20, kStreamRecordSize = 100;
        constexpr U32 kMaxUsize = 0x20000000;
        constexpr U32 kCompactHeaderSize = 0x9e;
        constexpr U32 kPrimaryTableSize = 0x200;
        constexpr U32 kProofBytes = 1u << 16;
        constexpr std::size_t kRecordSize = 33;
        constexpr U64 kGetterLeaSpread = 0x600, kGetterPrologueBack = 0x400;
        constexpr std::size_t kMaxIndex = 16, kTailLastWindow = 0x200;
        constexpr U32 kInsnBudget = 1000000;

        constexpr U64 kStackBase = 0x7ff600000000, kStackSize = 0x100000, kStackTop = kStackBase + 0x80000;
        constexpr U64 kSentinel = 0x7ff6000ffff8, kScratchBuf = kStackBase + 0xf0000;

        const Byte kLea0[] = { 0x48, 0x8d, 0x74, 0x01, 0x2c };
        const Byte kLea1[] = { 0x48, 0x8d, 0x74, 0x02, 0x18 };
        const Byte kLea2[] = { 0x48, 0x8d, 0x84, 0x01, 0x71, 0x01, 0x00, 0x00 };

        const Byte kPrologue0[] = { 0x48, 0x89, 0x0c, 0x24, 0x56, 0x57, 0x48, 0x81, 0xec };
        const Byte kPrologue1[] = { 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4c, 0x24, 0x08, 0x56, 0x57, 0x48, 0x83, 0xec };

        struct Sec {
            std::string name;
            U32 rva, vsize, raw, raw_size, chars;
        };

        std::vector<Sec> sections(const Bytes& data)
        {
            const View p(data);
            const std::size_t nt = std::size_t(p.d(0x3c)), table = nt + 24 + p.w(nt + 20), count = p.w(nt + 6);
            p.require(0, table + count * 40);

            std::vector<Sec> out;
            for (std::size_t k = 0; k < count; ++k) {
                const std::size_t at = table + k * 40;
                std::string name;
                for (std::size_t j = 0; j < 8 && data[at + j]; ++j)
                    name.push_back(char(data[at + j]));
                out.push_back({ name, p.d(at + 12), p.d(at + 8), p.d(at + 20), p.d(at + 16), p.d(at + 36) });
            }

            return out;
        }

        const Sec* owner(const std::vector<Sec>& secs, U64 rva)
        {
            for (const auto& s : secs)
                if (rva >= s.rva && rva - s.rva < std::max<U64>(s.vsize, s.raw_size))
                    return &s;

            return nullptr;
        }

        std::optional<std::size_t> raw_at(const std::vector<Sec>& secs, const Bytes& data, U64 rva, U64 n)
        {
            for (const auto& s : secs) {
                if (s.raw_size && rva >= s.rva && rva - s.rva < s.raw_size && n <= s.raw_size - (rva - s.rva)) {
                    const std::size_t at = std::size_t(s.raw + (rva - s.rva));
                    if (at <= data.size() && n <= data.size() - at)
                        return at;
                }
            }

            return {};
        }

        std::size_t need_raw(const std::vector<Sec>& secs, const Bytes& data, U64 rva, U64 n, const char* what)
        {
            const auto at = raw_at(secs, data, rva, n);
            if (!at)
                throw FormatError(std::string("ncgpe: ") + what + " rva " + hex(rva) + " has no raw backing");

            return *at;
        }

        std::size_t raw_to_rva_sec(const std::vector<Sec>& secs, std::size_t off)
        {
            for (const auto& s : secs)
                if (s.raw_size && s.raw <= off && off < s.raw + s.raw_size)
                    return s.rva + U32(off - s.raw);

            throw FormatError("ncgpe: file offset " + hex(off) + " is not in any section's raw data");
        }

        std::vector<std::size_t> find_all(const Bytes& hay, std::span<const Byte> needle)
        {
            std::vector<std::size_t> out;

            for (std::size_t pos = 0; !needle.empty() && pos + needle.size() <= hay.size();) {
                const auto it = std::search(hay.begin() + std::ptrdiff_t(pos), hay.end(), needle.begin(), needle.end());
                if (it == hay.end())
                    break;

                pos = std::size_t(it - hay.begin());
                out.push_back(pos++);
            }

            return out;
        }

        // The stream of one 100-byte table record: constants = +0x00 (16), key = +0x28 (32), nonce = +0x46 (12).
        chacha::Stream record_stream(const Bytes& data, std::size_t base)
        {
            return chacha::make_stream(std::span<const Byte>(data).subspan(base, 16),
                                       std::span<const Byte>(data).subspan(base + 40, 32),
                                       std::span<const Byte>(data).subspan(base + 70, 12), 1);
        }

        Bytes decrypt_mirror(std::span<const Byte> mirror, const chacha::Stream& s)
        {
            Bytes out(mirror.begin(), mirror.end());
            chacha::strip(out, 0, 0, chacha::Streams{ s, s }, nullptr);
            return out;
        }

        struct Skeleton {
            std::vector<Sec> secs;
            U32 anchor_rva = 0, state_rva = 0;
            std::size_t sec_lo = 0, raw_size = 0;
        };

        struct RelocSlot {
            U32 rva;
            U64 value;
        };

        std::vector<RelocSlot> reloc_slots_strict(const Bytes& data, const std::vector<Sec>& secs, U32 rel_rva, U32 rel_size)
        {
            const View p(data);
            const std::size_t off = need_raw(secs, data, rel_rva, rel_size, "relocation directory"), end = off + rel_size;
            std::vector<RelocSlot> out;

            for (std::size_t at = off; at + 8 <= end;) {
                const U32 page = p.d(at), block = p.d(at + 4);
                if (block < 8 || at + block > end)
                    throw FormatError("ncgpe: malformed base-relocation block at directory offset " + hex(at - off));

                for (U32 k = 8; k < block; k += 2) {
                    const U16 entry = p.w(at + k);
                    const U32 slot = page + (entry & 0x0fff);

                    if (entry >> 12 == 0)
                        continue;

                    if (entry >> 12 != 10)
                        throw FormatError("ncgpe: relocation type " + hex(entry >> 12) + " (not DIR64) at slot rva " + hex(slot));

                    const auto so = raw_at(secs, data, slot, 8);
                    if (!so)
                        throw FormatError("ncgpe: relocation slot " + hex(slot) + " is not file-backed");

                    out.push_back({ slot, p.q(*so) });
                }

                at += block;
            }

            return out;
        }

        Skeleton read_skeleton(const Bytes& data)
        {
            const View p(data);
            if (data.size() < 0x40 || data[0] != 'M' || data[1] != 'Z')
                throw FormatError("ncgpe: not an MZ image");

            const std::size_t nt = std::size_t(p.d(0x3c)), opt = nt + 24;
            if (nt + 24 > data.size() || data[nt] != 'P' || data[nt + 1] != 'E' || data[nt + 2] || data[nt + 3])
                throw FormatError("ncgpe: missing PE signature");

            if (p.w(opt) != 0x20b)
                throw FormatError("ncgpe: only PE32+ (optional header magic 0x20B) carriers are supported");

            const U64 base = p.q(opt + 24);

            Skeleton sk;
            sk.secs = sections(data);
            if (sk.secs.empty())
                throw FormatError("ncgpe: the file has no sections");

            const Sec& s0 = sk.secs.front();
            if (s0.raw_size < 0x1000 || !s0.rva)
                throw FormatError("ncgpe: section 0 ('" + s0.name + "' at va " + hex(s0.rva) + ") cannot hold the loader");

            if (s0.raw > data.size() || std::size_t(s0.raw) + s0.raw_size > data.size())
                throw FormatError("ncgpe: the first section has no complete raw backing");
            sk.sec_lo = s0.raw;
            sk.raw_size = std::min<std::size_t>(s0.raw_size, data.size() - s0.raw);

            const U32 tls_rva = p.d(opt + 112 + 9 * 8), tls_size = p.d(opt + 116 + 9 * 8);
            const U32 imp_rva = p.d(opt + 112 + 1 * 8), imp_size = p.d(opt + 116 + 1 * 8);
            const U32 rel_rva = p.d(opt + 112 + 5 * 8), rel_size = p.d(opt + 116 + 5 * 8);
            if (!rel_rva || !rel_size)
                throw FormatError("ncgpe: carrier has no base relocation directory");

            if (tls_size != 40)
                throw FormatError("ncgpe: TLS directory size is " + std::to_string(tls_size) + ", expected 40");

            const std::size_t tls_at = need_raw(sk.secs, data, tls_rva, 40, "TLS directory");
            const U64 start = p.q(tls_at), end = p.q(tls_at + 8), index = p.q(tls_at + 16), callbacks = p.q(tls_at + 24);
            const U32 zero_fill = p.d(tls_at + 32), tls_chars = p.d(tls_at + 36);
            const U32 start_rva = tls_rva + 40;
            const U32 end_rva = U32(end - base), index_rva = U32(index - base), cb_rva = U32(callbacks - base);

            if (start != base + start_rva)
                throw FormatError("ncgpe: TLS StartAddressOfRawData is " + hex(start - base) + ", expected tls_rva + 40 (" + hex(start_rva) + ")");
            if (index_rva != end_rva + 8)
                throw FormatError("ncgpe: TLS AddressOfIndex is " + hex(index_rva) + ", expected EndAddressOfRawData + 8 (" + hex(U64(end_rva) + 8) + ")");
            if (cb_rva != index_rva + 8)
                throw FormatError("ncgpe: TLS AddressOfCallBacks is " + hex(cb_rva) + ", expected AddressOfIndex + 8 (" + hex(U64(index_rva) + 8) + ")");
            if (zero_fill)
                throw FormatError("ncgpe: TLS SizeOfZeroFill is " + hex(zero_fill) + ", expected 0");
            if (tls_chars)
                throw FormatError("ncgpe: TLS Characteristics is " + hex(tls_chars) + ", expected 0");

            const Sec* tls_owner = owner(sk.secs, tls_rva);
            if (!tls_owner || !(tls_owner->chars & kScnWrite) || tls_owner->chars & kScnExecute)
                throw FormatError("ncgpe: TLS owner section '" + (tls_owner ? tls_owner->name : "") +
                                  "' is not writable-non-executable (characteristics " + hex(tls_owner ? tls_owner->chars : 0) + ")");

            const U64 cb_qword = p.q(need_raw(sk.secs, data, cb_rva, 8, "TLS callback array"));
            if (!cb_qword)
                throw FormatError("ncgpe: expected exactly one TLS callback, found 0");

            const U32 callback_rva = U32(cb_qword - base);
            const Sec* cb_owner = owner(sk.secs, callback_rva);
            if (!cb_owner || !(cb_owner->chars & kScnExecute))
                throw FormatError("ncgpe: TLS callback " + hex(callback_rva) + " is not in an executable section");

            {
                const auto win = need_raw(sk.secs, data, cb_rva, 0x100, "TLS callback array");
                if (std::any_of(data.begin() + std::ptrdiff_t(win + 8), data.begin() + std::ptrdiff_t(win + 0x100), [](Byte b) { return b; }))
                    throw FormatError("ncgpe: TLS callback " + hex(callback_rva) + " is not followed by zeros through its 0x100 window");
            }

            if (imp_size != 40)
                throw FormatError("ncgpe: import directory size is " + std::to_string(imp_size) + ", expected 40");

            const std::size_t imp_at = need_raw(sk.secs, data, imp_rva, 40, "import directory");
            if (p.d(imp_at) || p.d(imp_at + 4) || p.d(imp_at + 8))
                throw FormatError("ncgpe: first import descriptor has non-zero OriginalFirstThunk/TimeDateStamp/ForwarderChain");

            const U32 name_rva = p.d(imp_at + 12), iat_rva = p.d(imp_at + 16);
            if (name_rva != cb_rva + 0x100)
                throw FormatError("ncgpe: import Name rva " + hex(name_rva) + " != callbacks + 0x100 (" + hex(U64(cb_rva) + 0x100) + ")");
            if (iat_rva != imp_rva + 40)
                throw FormatError("ncgpe: IAT rva " + hex(iat_rva) + " != import_rva + 40 (" + hex(U64(imp_rva) + 40) + ")");

            const std::size_t nof = need_raw(sk.secs, data, name_rva, 2, "import name");
            std::size_t dll_len = 0;
            while (nof + dll_len < data.size() && data[nof + dll_len])
                ++dll_len;

            const std::string dll(reinterpret_cast<const char*>(data.data()) + nof, std::min<std::size_t>(dll_len, 128));
            if (dll != "USER32.DLL")
                throw FormatError("ncgpe: import DLL name is '" + dll + "', expected 'USER32.DLL'");

            const U32 hn = name_rva + U32(dll.size()) + 1;
            const std::size_t hnof = need_raw(sk.secs, data, hn, 2, "import hint/name");
            const std::size_t imp_off = need_raw(sk.secs, data, imp_rva, 1, "import directory");
            std::size_t fn_end = std::size_t(-1);
            for (std::size_t k = hnof + 2; k < data.size(); ++k)
                if (!data[k]) {
                    fn_end = k;
                    break;
                }

            if (fn_end == std::size_t(-1) || fn_end + 1 != imp_off)
                throw FormatError("ncgpe: the import function name does not end immediately before the import directory");

            for (std::size_t k = hnof + 2; k < fn_end; ++k)
                if (data[k] < 0x20 || data[k] >= 0x7f)
                    throw FormatError("ncgpe: the import function name is not printable ASCII");

            const std::size_t iat_at = need_raw(sk.secs, data, iat_rva, 24, "IAT");
            if (p.q(iat_at) != hn)
                throw FormatError("ncgpe: IAT[0] is " + hex(p.q(iat_at)) + ", expected the hint/name rva " + hex(hn));
            if (p.q(iat_at + 8))
                throw FormatError("ncgpe: IAT terminator is " + hex(p.q(iat_at + 8)) + ", expected 0");
            if (p.q(iat_at + 16))
                throw FormatError("ncgpe: the qword after the IAT terminator is " + hex(p.q(iat_at + 16)) + ", expected 0");

            const U32 state_rva = iat_rva + 16;
            for (std::size_t i = 0; i < kMirrorCount; ++i)
                need_raw(sk.secs, data, state_rva + 8 + i * kMirrorSize, kMirrorSize, "runtime state");

            const auto slots = reloc_slots_strict(data, sk.secs, rel_rva, rel_size);
            const std::set<U32> exempt = { tls_rva, tls_rva + 8, tls_rva + 0x10, tls_rva + 0x18, cb_rva };
            const std::pair<U32, U64> required[] = { { tls_rva, base + start_rva }, { tls_rva + 8, base + end_rva },
                                                     { tls_rva + 0x10, base + index_rva }, { tls_rva + 0x18, base + cb_rva },
                                                     { cb_rva, base + callback_rva } };

            for (const auto& [rva, val] : required)
                if (std::none_of(slots.begin(), slots.end(), [&](const RelocSlot& s) { return s.rva == rva && s.value == val; }))
                    throw FormatError("ncgpe: required TLS relocation slot " + hex(rva) + " -> " + hex(val) + " is missing");

            std::vector<U32> anchors;
            for (const auto& s : slots)
                if (s.value == base && !exempt.count(s.rva))
                    anchors.push_back(s.rva);

            if (anchors.size() != 1) {
                std::string list;
                for (U32 a : anchors)
                    list += " " + hex(a);
                throw FormatError("ncgpe: expected exactly one further DIR64 slot holding the image base, found " +
                                  std::to_string(anchors.size()) + " (" + (anchors.empty() ? "" : list.substr(1)) + ")");
            }

            if (const Sec* anchor_owner = owner(sk.secs, anchors[0]); !anchor_owner || !(anchor_owner->chars & kScnExecute))
                throw FormatError("ncgpe: the anchor slot " + hex(anchors[0]) + " is not in an executable section");

            for (const auto& s : slots)
                if (!exempt.count(s.rva) && s.rva != anchors[0] && !(start_rva <= s.rva && s.rva < end_rva))
                    throw FormatError("ncgpe: relocation slots outside the TLS template: " + hex(s.rva));

            sk.anchor_rva = anchors[0];
            sk.state_rva = state_rva;
            return sk;
        }

        U32 find_record_getter(const Bytes& data, const std::vector<Sec>& secs)
        {
            const std::span<const Byte> leas[] = { kLea0, kLea1, kLea2 };
            std::vector<U32> hits;

            for (const auto& pat : leas) {
                const auto found = find_all(data, pat);
                if (found.size() != 1)
                    throw FormatError("ncgpe: getter pattern " + hex_bytes(pat) + ": " + std::to_string(found.size()) +
                                      " hits, expected exactly 1");

                hits.push_back(U32(raw_to_rva_sec(secs, found[0])));
            }

            const U32 first = *std::min_element(hits.begin(), hits.end());
            const U32 spread = *std::max_element(hits.begin(), hits.end()) - first;
            if (spread > kGetterLeaSpread)
                throw FormatError("ncgpe: getter patterns span " + hex(spread) + " bytes, expected within " + hex(kGetterLeaSpread));

            U32 entry = 0;
            bool any = false;
            for (const std::span<const Byte> pat : { std::span<const Byte>(kPrologue0), std::span<const Byte>(kPrologue1) })
                for (std::size_t off : find_all(data, pat)) {
                    U32 rva;
                    try {
                        rva = U32(raw_to_rva_sec(secs, off));
                    } catch (const FormatError&) {
                        continue;
                    }

                    if (rva < first && first - rva <= kGetterPrologueBack && (!any || rva > entry)) {
                        entry = rva;
                        any = true;
                    }
                }

            if (!any)
                throw FormatError("ncgpe: no getter prologue within " + hex(kGetterPrologueBack) + " bytes before rva " + hex(first));

            return entry;
        }

        struct Rec {
            Byte tag;
            U32 off, size, hash;
        };

        bool rec_ok(const Rec& r, std::size_t raw_size)
        {
            return r.off && r.size && U64(r.off) + r.size <= raw_size;
        }

        class Getter {
        public:
            enum class Outcome { Returned, Faulted, Stalled };

            struct Run {
                Outcome outcome;
                std::string why;
                std::array<Byte, kRecordSize> buf{};
            };

            Getter(const Bytes& data, const std::vector<Sec>& secs, U64 base)
            {
                const View p(data);
                const std::size_t nt = std::size_t(p.d(0x3c));
                const U64 span = (U64(p.d(nt + 24 + 56)) + 0xfff) & ~U64(0xfff);

                if (uc_open(UC_ARCH_X86, UC_MODE_64, &uc_) != UC_ERR_OK)
                    throw FormatError("ncgpe: cannot open the emulator");

                if (uc_mem_map(uc_, base, span, UC_PROT_READ | UC_PROT_EXEC) != UC_ERR_OK ||
                    uc_mem_map(uc_, kStackBase, kStackSize, UC_PROT_READ | UC_PROT_WRITE) != UC_ERR_OK)
                    throw FormatError("ncgpe: cannot map the sandbox");

                if (uc_mem_write(uc_, base, data.data(), std::min<U64>(data.size(), 0x400)) != UC_ERR_OK)
                    throw FormatError("ncgpe: cannot copy the image");

                for (const Sec& s : secs)
                    if (s.raw_size && s.raw < data.size() &&
                        uc_mem_write(uc_, base + s.rva, data.data() + s.raw, std::min<std::size_t>(s.raw_size, data.size() - s.raw)) != UC_ERR_OK)
                        throw FormatError("ncgpe: cannot copy the image");
            }

            ~Getter()
            {
                if (uc_)
                    uc_close(uc_);
            }

            Getter(const Getter&) = delete;
            Getter& operator=(const Getter&) = delete;

            Run call(U64 base, U32 entry, U32 idx)
            {
                for (const int r : kRegs) {
                    const U64 zero = 0;
                    uc_reg_write(uc_, r, &zero);
                }

                uc_reg_write(uc_, UC_X86_REG_RCX, &kScratchBuf);
                const U64 arg = idx;
                uc_reg_write(uc_, UC_X86_REG_RDX, &arg);
                uc_reg_write(uc_, UC_X86_REG_RSP, &kStackTop);

                const U64 sentinel = kSentinel;
                if (uc_mem_write(uc_, kStackTop, &sentinel, 8) != UC_ERR_OK ||
                    uc_mem_write(uc_, kScratchBuf, kZeroRecord.data(), kRecordSize) != UC_ERR_OK)
                    throw FormatError("ncgpe: cannot prepare the sandbox");

                const uc_err err = uc_emu_start(uc_, base + entry, kSentinel, 0, kInsnBudget);
                U64 rip = 0;
                uc_reg_read(uc_, UC_X86_REG_RIP, &rip);

                if (err != UC_ERR_OK)
                    return { Outcome::Faulted, uc_strerror(err), {} };

                if (rip != kSentinel)
                    return { Outcome::Stalled, "did not reach the sentinel within " + std::to_string(kInsnBudget) +
                                                   " instructions (rip rva " + hex(rip - base) + ")",
                             {} };

                Run run{ Outcome::Returned, {}, {} };
                if (uc_mem_read(uc_, kScratchBuf, run.buf.data(), kRecordSize) != UC_ERR_OK)
                    throw FormatError("ncgpe: cannot read the record buffer back");

                return run;
            }

        private:
            static constexpr int kRegs[] = { UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX, UC_X86_REG_RSP,
                                             UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_R8, UC_X86_REG_R9,
                                             UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
                                             UC_X86_REG_R15 };

            static constexpr std::array<Byte, kRecordSize> kZeroRecord{};

            uc_engine* uc_ = nullptr;
        };

        std::vector<Rec> read_records(const Bytes& data, const Skeleton& sk, U64 base, U32 entry)
        {
            Getter getter(data, sk.secs, base);
            std::vector<Rec> recs;

            for (U32 i = 0; i < kMaxIndex; ++i) {
                const auto run = getter.call(base, entry, i);
                if (run.outcome != Getter::Outcome::Returned) {
                    if (i == 0)
                        throw FormatError(run.outcome == Getter::Outcome::Faulted
                                              ? "ncgpe: get_record(0) faulted under emulation: " + run.why
                                              : "ncgpe: get_record(0) did not return to the sentinel: " + run.why);

                    break;
                }

                const Rec r{ run.buf[0], load_u32(&run.buf[1]), load_u32(&run.buf[5]), load_u32(&run.buf[9]) };
                if (i == 0) {
                    if (!rec_ok(r, sk.raw_size))
                        throw FormatError("ncgpe: record 0 does not point inside section 0's raw data (offset " + hex(r.off) +
                                          ", size " + hex(r.size) + ", rawsize " + hex(sk.raw_size) + ")");

                    recs.push_back(r);
                    continue;
                }

                if (!rec_ok(r, sk.raw_size) || U64(recs.back().off) + recs.back().size != r.off)
                    break; // index i is filler: the chain ends at i - 1

                recs.push_back(r);
            }

            if (recs.size() == kMaxIndex)
                throw FormatError("ncgpe: the record chain did not break within max_index=" + std::to_string(kMaxIndex));

            const U64 end = U64(recs.back().off) + recs.back().size;
            if (sk.raw_size < end || sk.raw_size - end > kTailLastWindow)
                throw FormatError("ncgpe: the last record ends at " + hex(end) + ", more than " + hex(kTailLastWindow) +
                                  " bytes before the end of section 0's raw data (" + hex(sk.raw_size) + ")");

            return recs;
        }

        U32 find_stream_table(const Bytes& data, const Skeleton& sk, U32 first_offset)
        {
            std::vector<std::span<const Byte>> mirrors;
            for (std::size_t i = 0; i < kMirrorCount; ++i)
                mirrors.push_back(std::span<const Byte>(data).subspan(
                    need_raw(sk.secs, data, sk.state_rva + 8 + i * kMirrorSize, kMirrorSize, "runtime state"), kMirrorSize));

            const std::size_t lo = sk.sec_lo + 0x400;
            std::size_t hi = std::min<std::size_t>(sk.sec_lo + first_offset, data.size());
            // the scan never steps past the last offset whose stream record still fits the file
            hi = std::min(hi, data.size() < kStreamRecordSize ? lo : data.size() - kStreamRecordSize + 1);

            std::vector<std::vector<std::size_t>> passed;
            if (hi > lo)
                passed.resize(std::min<std::size_t>(hi - lo, std::max(1u, std::thread::hardware_concurrency()) * 4));

            parallel_for(passed.size(), [&](std::size_t c) {
                const std::size_t chunk_lo = lo + (hi - lo) * c / passed.size();
                const std::size_t chunk_hi = lo + (hi - lo) * (c + 1) / passed.size();
                std::array<Byte, 64> ks;

                for (std::size_t off = chunk_lo; off < chunk_hi; ++off) {
                    const chacha::Stream s = record_stream(data, off);
                    chacha::keystream_block(s, s.counter0, ks);
                    if (std::equal(ks.begin(), ks.begin() + 16, mirrors[0].begin()))
                        passed[c].push_back(off);
                }
            });

            std::vector<std::size_t> head_hits;
            for (const auto& chunk : passed)
                head_hits.insert(head_hits.end(), chunk.begin(), chunk.end());

            std::vector<std::size_t> survivors;
            for (const std::size_t off : head_hits) {
                if (off + 0x64 * kMirrorCount + kStreamRecordSize > data.size())
                    continue;

                bool ok = true;
                for (std::size_t i = 0; i < kMirrorCount && ok; ++i) {
                    const Bytes plain = decrypt_mirror(mirrors[i], record_stream(data, off + 0x64 * i));
                    ok = std::all_of(plain.begin(), plain.end(), [](Byte b) { return !b; });
                }

                if (ok)
                    survivors.push_back(off);
            }

            if (survivors.size() != 1)
                throw FormatError("ncgpe: stream parameter table not found: " + std::to_string(survivors.size()) +
                                  " scanned offsets passed the mirror oracle (need exactly one)");

            return U32(raw_to_rva_sec(sk.secs, survivors[0]));
        }

        struct StreamRecord {
            chacha::Stream stream;
        };

        std::vector<StreamRecord> stream_records(const Bytes& data, const std::vector<Sec>& secs, U32 table_rva)
        {
            std::vector<StreamRecord> out;
            for (std::size_t i = 0; i < kStreamRecords; ++i)
                out.push_back({ record_stream(data, need_raw(secs, data, table_rva + kStreamRecordSize * i, kStreamRecordSize,
                                                            "stream record")) });

            return out;
        }

        bool framing(std::span<const Byte> payload, const chacha::Stream& s, U32* csize_out = nullptr, U32* usize_out = nullptr,
                     U32* seed_out = nullptr)
        {
            if (payload.size() < 16 || !chacha::trailer_decodes(payload, s, nullptr))
                return false;

            Bytes head(payload.begin(), payload.begin() + 12);
            chacha::strip(head, 0, 0, chacha::Streams{ s, s }, nullptr);
            const U32 csize = load_u32(&head[0]), usize = load_u32(&head[4]), seed = load_u32(&head[8]);

            if (!csize || !usize || usize > kMaxUsize || 12 + U64(csize) + 4 > payload.size())
                return false;

            if (csize_out)
                *csize_out = csize;
            if (usize_out)
                *usize_out = usize;
            if (seed_out)
                *seed_out = seed;

            return true;
        }

        struct Huff {
            std::array<U16, 16> count{};
            std::vector<U16> symbol;
        };

        bool huff_build(std::span<const Byte> lengths, Huff& out)
        {
            for (Byte len : lengths)
                ++out.count[len];

            out.count[0] = 0;
            int left = 1;
            for (unsigned len = 1; len <= 15; ++len) {
                left = (left << 1) - out.count[len];
                if (left < 0)
                    return false;
            }

            std::array<U16, 16> offs{};
            for (unsigned len = 1; len < 15; ++len)
                offs[len + 1] = U16(offs[len] + out.count[len]);

            out.symbol.resize(std::size_t(offs[15]) + out.count[15]);
            for (std::size_t sym = 0; sym < lengths.size(); ++sym)
                if (lengths[sym])
                    out.symbol[std::size_t(offs[lengths[sym]]++)] = U16(sym);

            return true;
        }

        const Huff& fixed_lit()
        {
            static const Huff t = [] {
                std::array<Byte, 288> len{};
                std::fill(len.begin(), len.begin() + 144, Byte(8));
                std::fill(len.begin() + 144, len.begin() + 256, Byte(9));
                std::fill(len.begin() + 256, len.begin() + 280, Byte(7));
                std::fill(len.begin() + 280, len.end(), Byte(8));
                Huff h;
                huff_build(len, h);
                return h;
            }();
            return t;
        }

        const Huff& fixed_dist()
        {
            static const Huff t = [] {
                std::array<Byte, 30> len{};
                len.fill(5);
                Huff h;
                huff_build(len, h);
                return h;
            }();
            return t;
        }

        class ProofWalker {
        public:
            explicit ProofWalker(std::span<const Byte> in) : in_(in) {}

            std::size_t run(bool& ok)
            {
                bool stop = false;
                for (bool final = false; !final && !stop;) {
                    U32 header;
                    if (!bits(3, header))
                        break;
                    final = header & 1;

                    switch (header >> 1) {
                        case 0:
                            stop = !stored();
                            break;
                        case 1:
                            stop = !codes(fixed_lit(), fixed_dist());
                            break;
                        case 2:
                            stop = !dynamic();
                            break;
                        default:
                            ok_ = false; // invalid block type
                            stop = true;
                            break;
                    }
                }

                ok = ok_;
                return out_;
            }

        private:
            bool bits(unsigned n, U32& v)
            {
                if (bitcnt_ < n) {
                    while (bitcnt_ <= 56 && pos_ < in_.size()) {
                        bitbuf_ |= U64(in_[pos_++]) << bitcnt_;
                        bitcnt_ += 8;
                    }
                    if (bitcnt_ < n)
                        return false; // the input ran out
                }

                v = U32(bitbuf_ & ((U64(1) << n) - 1));
                bitbuf_ >>= n;
                bitcnt_ -= n;
                return true;
            }

            bool decode(const Huff& h, U32& sym)
            {
                int code = 0, first = 0, index = 0;
                for (unsigned len = 1; len <= 15; ++len) {
                    U32 bit;
                    if (!bits(1, bit))
                        return false;
                    code |= int(bit);
                    const int cnt = h.count[len];
                    if (code - cnt < first) {
                        sym = U32(h.symbol[std::size_t(index + (code - first))]);
                        return true;
                    }
                    index += cnt;
                    first = (first + cnt) << 1;
                    code <<= 1;
                }

                ok_ = false;
                return false;
            }

            bool stored()
            {
                const unsigned drop = bitcnt_ & 7;
                bitbuf_ >>= drop;
                bitcnt_ -= drop;

                U32 len = 0, nlen = 0;
                if (!bits(16, len) || !bits(16, nlen))
                    return false;
                if (len != (~nlen & 0xffffu)) {
                    ok_ = false;
                    return false;
                }

                const std::size_t avail = std::size_t(bitcnt_ / 8) + (in_.size() - pos_);
                if (avail < len) {
                    out_ += avail;
                    return false;
                }

                out_ += len;
                const std::size_t buffered = std::min<std::size_t>(len, std::size_t(bitcnt_ / 8));
                bitbuf_ >>= 8 * U32(buffered);
                bitcnt_ -= U32(8 * buffered);
                pos_ += len - buffered;
                return true;
            }

            bool codes(const Huff& lit, const Huff& dist)
            {
                static constexpr U16 kLenBase[] = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43,
                                                    51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
                static constexpr Byte kLenExtra[] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3,
                                                      4, 4, 4, 4, 5, 5, 5, 5, 0 };
                static constexpr U16 kDistBase[] = { 1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257,
                                                     385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289,
                                                     16385, 24577 };
                static constexpr Byte kDistExtra[] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8,
                                                       9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };

                for (;;) {
                    U32 sym;
                    if (!decode(lit, sym))
                        return false;
                    if (sym < 256) {
                        ++out_;
                        continue;
                    }
                    if (sym == 256)
                        return true;

                    sym -= 257;
                    if (sym >= 29) {
                        ok_ = false;
                        return false;
                    }

                    U32 extra;
                    if (!bits(kLenExtra[sym], extra))
                        return false;
                    const std::size_t len = std::size_t(kLenBase[sym] + extra);

                    if (!decode(dist, sym))
                        return false;
                    if (sym >= 30) {
                        ok_ = false;
                        return false;
                    }
                    if (!bits(kDistExtra[sym], extra))
                        return false;
                    if (std::size_t(kDistBase[sym] + extra) > out_) {
                        ok_ = false;
                        return false;
                    }

                    out_ += len;
                }
            }

            bool dynamic()
            {
                static constexpr std::array<Byte, 19> kOrder = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
                U32 nlit = 0, ndist = 0, ncode = 0;
                if (!bits(5, nlit) || !bits(5, ndist) || !bits(4, ncode))
                    return false;
                nlit += 257;
                ndist += 1;
                ncode += 4;
                if (nlit > 286 || ndist > 30) {
                    ok_ = false;
                    return false;
                }

                std::array<Byte, 19> code_lengths{};
                for (unsigned i = 0; i < ncode; ++i) {
                    U32 b;
                    if (!bits(3, b))
                        return false;
                    code_lengths[kOrder[i]] = Byte(b);
                }

                Huff lencode;
                if (!huff_build(code_lengths, lencode)) {
                    ok_ = false;
                    return false;
                }

                std::array<Byte, 286 + 30> lengths{};
                for (unsigned i = 0; i < nlit + ndist;) {
                    U32 sym;
                    if (!decode(lencode, sym))
                        return false;
                    if (sym < 16) {
                        lengths[i++] = Byte(sym);
                        continue;
                    }

                    Byte value = 0;
                    U32 extra = 0, repeat = 0;
                    if (sym == 16) {
                        if (!i) {
                            ok_ = false;
                            return false;
                        }
                        value = lengths[i - 1];
                        if (!bits(2, extra))
                            return false;
                        repeat = 3 + extra;
                    } else if (sym == 17) {
                        if (!bits(3, extra))
                            return false;
                        repeat = 3 + extra;
                    } else {
                        if (!bits(7, extra))
                            return false;
                        repeat = 11 + extra;
                    }

                    if (i + repeat > nlit + ndist) {
                        ok_ = false;
                        return false;
                    }
                    std::fill_n(lengths.begin() + i, repeat, value);
                    i += repeat;
                }

                if (!lengths[256]) {
                    ok_ = false;
                    return false;
                }

                Huff distcode;
                if (!huff_build(std::span<const Byte>(lengths.data() + nlit, ndist), distcode)) {
                    ok_ = false;
                    return false;
                }

                return codes(lencode, distcode);
            }

            std::span<const Byte> in_;
            std::size_t pos_ = 0;
            U64 bitbuf_ = 0;
            unsigned bitcnt_ = 0;
            std::size_t out_ = 0;
            bool ok_ = true;
        };

        bool proof_inflates(std::span<const Byte> body)
        {
            ProofWalker w(body);
            bool ok = false;
            const std::size_t out = w.run(ok);
            return ok && out >= std::size_t(kProofBytes / 2);
        }

        bool first_record_inflates(std::span<const Byte> payload, const chacha::Stream& s)
        {
            U32 csize = 0, usize = 0, seed = 0;
            if (!framing(payload, s, &csize, &usize, &seed))
                return false;

            const std::size_t take = usize <= kProofBytes ? std::size_t(csize) : std::min<std::size_t>(csize, kProofBytes);
            Bytes body(payload.begin() + 12, payload.begin() + 12 + take);
            chacha::strip(body, 0, 12, chacha::Streams{ s, s }, nullptr);
            xor_frame_body(body, csize ^ usize ^ seed);

            if (usize > kProofBytes)
                return proof_inflates(body);

            try {
                chacha::inflate(body, usize);
                return true;
            } catch (const FormatError&) {
                return false;
            }
        }

        std::vector<U32> find_record_streams(const Bytes& data, const Skeleton& sk, const std::vector<Rec>& records,
                                             const std::vector<StreamRecord>& table)
        {
            std::vector<U32> out;

            for (std::size_t i = 0; i < records.size(); ++i) {
                const auto payload = std::span<const Byte>(data).subspan(sk.sec_lo + records[i].off, records[i].size);
                std::vector<U32> fits;

                for (std::size_t j = 0; j < table.size(); ++j)
                    if (framing(payload, table[j].stream) && first_record_inflates(payload, table[j].stream))
                        fits.push_back(U32(j));

                if (fits.size() != 1) {
                    std::string list;
                    for (U32 j : fits)
                        list += "K[" + std::to_string(j) + "], ";

                    throw FormatError("ncgpe: slot " + std::to_string(i) + " decodes as a container under " +
                                      std::to_string(fits.size()) + " stream records (" +
                                      (list.empty() ? "" : list.substr(0, list.size() - 2)) + "), expected exactly one");
                }

                out.push_back(fits.front());
            }

            return out;
        }
    }

    Carrier find_records_table(const Bytes& data)
    {
        const Skeleton sk = read_skeleton(data);
        const View p(data);
        const U64 base = p.q(std::size_t(p.d(0x3c)) + 24 + 24);

        const U32 entry = find_record_getter(data, sk.secs);
        const std::vector<Rec> recs = read_records(data, sk, base, entry);

        const U32 table_rva = find_stream_table(data, sk, recs.front().off);
        const auto table = stream_records(data, sk.secs, table_rva);
        const std::vector<U32> row_stream = find_record_streams(data, sk, recs, table);

        Carrier out;
        for (std::size_t i = 0; i < recs.size(); ++i) {
            const U64 start_at = std::size_t(sk.sec_lo) + recs[i].off;
            if (start_at < kPayloadDelta)
                throw FormatError("ncgpe: a payload starts inside the headers");

            out.rows.push_back({ recs[i].tag, U32(start_at - kPayloadDelta), recs[i].size, recs[i].hash,
                                 "slot" + std::to_string(i) });
        }

        out.streams.resize(row_stream.size());
        for (std::size_t i = 0; i < row_stream.size(); ++i)
            out.streams[i] = table[row_stream[i]].stream;

        out.stream_records = row_stream;
        out.anchor_rva = sk.anchor_rva;
        out.state_rva = sk.state_rva;
        out.getter_rva = entry;
        out.table_rva = table_rva;
        return out;
    }

    const char* slot_kind(Byte tag, const std::vector<Bytes>& bodies)
    {
        const Bytes empty;
        const Bytes& head = bodies.empty() ? empty : bodies.front();
        const std::string_view text(reinterpret_cast<const char*>(head.data()), head.size());

        if (tag == 1 || (bodies.size() > 1 && head.size() == kCompactHeaderSize))
            return "compact-pe";

        static constexpr Byte kPngMagic[] = { 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a };
        if (head.size() >= sizeof(kPngMagic) && std::equal(kPngMagic, kPngMagic + sizeof(kPngMagic), head.begin()))
            return "logo";

        if (text.starts_with("MZ"))
            return "bb64";

        if (!head.empty() && head.front() == '{' && head.back() == '}' &&
            std::all_of(head.begin(), head.end(), [](Byte b) {
                return b == 0x09 || b == 0x0a || b == 0x0d || (b >= 0x20 && b != 0x7f);
            }))
            return "option";

        // a version string: up to 32 bytes of digits and dots (16 for AION2.exe, 12 for its bb64 sub-carrier)
        if (!head.empty() && head.size() <= 32 && std::all_of(head.begin(), head.end(), [](Byte b) {
                return (b >= '0' && b <= '9') || b == '.';
            }) && std::any_of(head.begin(), head.end(), [](Byte b) { return b >= '0' && b <= '9'; }))
            return "date";

        if (text.starts_with("-bbId:"))
            return "tag4-text";

        if (tag == 0 && bodies.size() == 1 && head.size() == kPrimaryTableSize)
            return "table";

        return "unknown";
    }

    namespace {
        constexpr std::array<U32, 64> kShaK = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
        };

        bool sha_ni()
        {
            static const bool ok = [] {
                int regs[4];
                __cpuidex(regs, 7, 0);
                return (regs[1] >> 29 & 1) != 0;
            }();
            return ok;
        }

        void sha256_compress_scalar(std::array<U32, 8>& h, const Byte* blk)
        {
            const auto rotr = [](U32 v, unsigned n) { return v >> n | v << (32 - n); };

            std::array<U32, 64> w{};
            for (std::size_t t = 0; t < 16; ++t)
                w[t] = U32(blk[4 * t]) << 24 | U32(blk[4 * t + 1]) << 16 | U32(blk[4 * t + 2]) << 8 | U32(blk[4 * t + 3]);

            for (std::size_t t = 16; t < 64; ++t) {
                const U32 s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
                const U32 s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
                w[t] = w[t - 16] + s0 + w[t - 7] + s1;
            }

            U32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (std::size_t t = 0; t < 64; ++t) {
                const U32 s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                const U32 ch = (e & f) ^ (~e & g);
                const U32 t1 = hh + s1 + ch + kShaK[t] + w[t];
                const U32 s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                const U32 maj = (a & b) ^ (a & c) ^ (b & c);
                const U32 t2 = s0 + maj;

                hh = g;
                g = f;
                f = e;
                e = d + t1;
                d = c;
                c = b;
                b = a;
                a = t1 + t2;
            }

            h[0] += a;
            h[1] += b;
            h[2] += c;
            h[3] += d;
            h[4] += e;
            h[5] += f;
            h[6] += g;
            h[7] += hh;
        }

        // The round constants come from kShaK, shared with the scalar path.
        void sha256_compress_ni(std::array<U32, 8>& state, const Byte* blk)
        {
            static const std::array<__m128i, 16> kRoundK = [] {
                std::array<__m128i, 16> out{};
                for (std::size_t g = 0; g < 16; ++g)
                    out[g] = _mm_set_epi32(U32(kShaK[4 * g + 3]), U32(kShaK[4 * g + 2]), U32(kShaK[4 * g + 1]), U32(kShaK[4 * g]));
                return out;
            }();

            const __m128i mask = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);

            __m128i tmp = _mm_loadu_si128(reinterpret_cast<const __m128i*>(state.data()));
            __m128i s1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(state.data() + 4));

            tmp = _mm_shuffle_epi32(tmp, 0xB1);
            s1 = _mm_shuffle_epi32(s1, 0x1B);
            __m128i s0 = _mm_alignr_epi8(tmp, s1, 8);
            s1 = _mm_blend_epi16(s1, tmp, 0xF0);

            const __m128i abef = s0, cdgh = s1;

            __m128i m[4];
            for (std::size_t q = 0; q < 4; ++q)
                m[q] = _mm_shuffle_epi8(_mm_loadu_si128(reinterpret_cast<const __m128i*>(blk + 16 * q)), mask);

            __m128i msg = _mm_add_epi32(m[0], kRoundK[0]);
            s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            s0 = _mm_sha256rnds2_epu32(s0, s1, msg);

            msg = _mm_add_epi32(m[1], kRoundK[1]);
            s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
            m[0] = _mm_sha256msg1_epu32(m[0], m[1]);

            msg = _mm_add_epi32(m[2], kRoundK[2]);
            s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
            m[1] = _mm_sha256msg1_epu32(m[1], m[2]);

            msg = _mm_add_epi32(m[3], kRoundK[3]);
            s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
            m[0] = _mm_sha256msg2_epu32(_mm_add_epi32(m[0], _mm_alignr_epi8(m[3], m[2], 4)), m[3]);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
            m[2] = _mm_sha256msg1_epu32(m[2], m[3]);

            for (std::size_t g = 4; g < 15; ++g) {
                const std::size_t x = g & 3, y = (g + 1) & 3, z = (g + 3) & 3;

                msg = _mm_add_epi32(m[x], kRoundK[g]);
                s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
                m[y] = _mm_sha256msg2_epu32(_mm_add_epi32(m[y], _mm_alignr_epi8(m[x], m[z], 4)), m[x]);
                msg = _mm_shuffle_epi32(msg, 0x0E);
                s0 = _mm_sha256rnds2_epu32(s0, s1, msg);
                m[z] = _mm_sha256msg1_epu32(m[z], m[x]);
            }

            msg = _mm_add_epi32(m[3], kRoundK[15]);
            s1 = _mm_sha256rnds2_epu32(s1, s0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            s0 = _mm_sha256rnds2_epu32(s0, s1, msg);

            s0 = _mm_add_epi32(s0, abef);
            s1 = _mm_add_epi32(s1, cdgh);

            tmp = _mm_shuffle_epi32(s0, 0x1B);
            s1 = _mm_shuffle_epi32(s1, 0xB1);
            s0 = _mm_blend_epi16(tmp, s1, 0xF0);
            s1 = _mm_alignr_epi8(s1, tmp, 8);

            _mm_storeu_si128(reinterpret_cast<__m128i*>(state.data()), s0);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(state.data() + 4), s1);
        }
    }

    void Sha256::update(std::span<const Byte> data)
    {
        total_ += data.size();

        if (buffered_) {
            const std::size_t take = std::min<std::size_t>(data.size(), tail_.size() - buffered_);
            std::copy_n(data.begin(), take, tail_.begin() + buffered_);
            buffered_ += take;
            data = data.subspan(take);

            if (buffered_ < tail_.size())
                return;

            compress(tail_.data());
            buffered_ = 0;
        }

        const std::size_t blocks = data.size() / tail_.size();
        for (std::size_t b = 0; b < blocks; ++b)
            compress(data.data() + b * tail_.size());

        data = data.subspan(blocks * tail_.size());
        std::copy_n(data.begin(), data.size(), tail_.begin());
        buffered_ = data.size();
    }

    Bytes Sha256::finish()
    {
        const U64 bits = total_ * 8;
        Byte pad[72] = {};
        pad[0] = 0x80;
        const std::size_t zeros = buffered_ < 56 ? 56 - buffered_ : 120 - buffered_;

        for (std::size_t i = 0; i < 8; ++i)
            pad[zeros + i] = Byte(bits >> (8 * (7 - i)));

        update(std::span<const Byte>(pad, zeros + 8));

        Bytes out(32);
        for (std::size_t i = 0; i < 8; ++i) {
            out[4 * i] = Byte(state_[i] >> 24);
            out[4 * i + 1] = Byte(state_[i] >> 16);
            out[4 * i + 2] = Byte(state_[i] >> 8);
            out[4 * i + 3] = Byte(state_[i]);
        }

        return out;
    }

    void Sha256::compress(const Byte* block)
    {
        if (sha_ni())
            sha256_compress_ni(state_, block);
        else
            sha256_compress_scalar(state_, block);
    }

    Bytes sha256(std::span<const Byte> data)
    {
        Sha256 hash;
        hash.update(data);
        return hash.finish();
    }

    namespace {
        constexpr U32 kImageMaxUsize = 0x40000000;
        constexpr U32 kImageDirectoryUsize = 0x9e;
        constexpr std::size_t kImagePrefaceLimit = 0x10000;

        constexpr U32 rol32(U32 x, unsigned n)
        {
            return x << n | x >> (32 - n);
        }

        constexpr U32 ror32(U32 x, unsigned n)
        {
            return x >> n | x << (32 - n);
        }

        struct ImageHeader {
            U32 csize, usize, seed;
        };

        ImageHeader image_record_header(U32 a, U32 b, U32 c)
        {
            const U32 seed = rol32(a, 11) ^ c ^ rol32(b, 19);
            return { ror32(a, 7) ^ seed, ror32(b, 13) ^ seed, seed };
        }

        void xor_splitmix(std::span<Byte> body, U32 seed)
        {
            const auto mix = [](U64 state) {
                U64 z = state;
                z = (z ^ z >> 30) * 0xbf58476d1ce4e5b9;
                z = (z ^ z >> 27) * 0x94d049bb133111eb;
                return z ^ z >> 31;
            };

            U64 state = seed;
            std::size_t i = 0;

            for (; i + 8 <= body.size(); i += 8) {
                state += 0x9E3779B97F4A7C15;
                U64 w;
                std::memcpy(&w, body.data() + i, 8);
                w ^= mix(state);
                std::memcpy(body.data() + i, &w, 8);
            }

            if (i < body.size()) {
                state += 0x9E3779B97F4A7C15;
                const U64 z = mix(state);
                for (std::size_t b = 0; i < body.size(); ++i, ++b)
                    body[i] ^= Byte(z >> (8 * b));
            }
        }

        // The section's raw data without its trailing zero padding.
        std::span<const Byte> image_data(std::span<const Byte> raw)
        {
            std::size_t n = raw.size();
            while (n && !raw[n - 1])
                --n;

            return raw.first(n);
        }

        std::optional<std::vector<ImageRecord>> walk_image_records(std::span<const Byte> data, std::size_t start)
        {
            const std::size_t end = data.size() - 4;
            std::vector<ImageRecord> out;
            std::size_t p = start;

            while (p + 12 <= end) {
                const auto [csize, usize, seed] = image_record_header(load_u32(&data[p]), load_u32(&data[p + 4]), load_u32(&data[p + 8]));
                if (!csize || !usize || usize > kImageMaxUsize || p + 12 + U64(csize) > end)
                    return {};

                out.push_back({ p, csize, usize, seed });
                p += 12 + U64(csize);
            }

            if (p != end || load_u32(&data[end]) != kContainerTrailer)
                return {};

            return out;
        }
    }

    std::optional<std::vector<ImageRecord>> find_packed_image(std::span<const Byte> raw)
    {
        const std::span<const Byte> data = image_data(raw);
        if (data.size() < 16 || load_u32(&data[data.size() - 4]) != kContainerTrailer)
            return {};

        const std::size_t limit = std::min<std::size_t>(data.size() - 16, kImagePrefaceLimit);
        for (std::size_t start = 0; start <= limit; ++start) {
            auto records = walk_image_records(data, start);
            if (records && records->front().usize == kImageDirectoryUsize)
                return records;
        }

        return {};
    }

    std::vector<Bytes> decode_packed_image(std::span<const Byte> raw, const std::vector<ImageRecord>& records)
    {
        const std::span<const Byte> data = image_data(raw);
        std::vector<Bytes> bodies(records.size());
        std::vector<std::string> errors(records.size());
        std::vector<char> overran(records.size(), 0);

        parallel_for(records.size(), [&](std::size_t i) {
            const ImageRecord& r = records[i];

            if (r.offset + 12 + U64(r.csize) > data.size()) {
                overran[i] = 1;
                return;
            }

            Bytes body(data.begin() + std::ptrdiff_t(r.offset + 12), data.begin() + std::ptrdiff_t(r.offset + 12 + r.csize));
            xor_splitmix(body, r.seed);

            try {
                bodies[i] = chacha::inflate(body, r.usize);
            } catch (const FormatError& e) {
                errors[i] = e.what();
            }
        });

        // The first bad record in record order fails, as in the sequential decode.
        for (std::size_t i = 0; i < records.size(); ++i) {
            if (overran[i])
                throw FormatError("ncgpe: packed image: record at +" + hex(records[i].offset) + " overruns the section data");

            if (!errors[i].empty())
                throw FormatError("ncgpe: packed image: record at +" + hex(records[i].offset) + ": " + errors[i]);
        }

        if (bodies.size() < 2)
            throw FormatError("ncgpe: packed image: the container has no section records behind the directory record");

        const Bytes& dir = bodies.front();
        if (dir.size() < 2)
            throw FormatError("ncgpe: packed image: the directory record is too short for a section count");

        if (load_le(dir.data(), 2) != bodies.size() - 1)
            throw FormatError("ncgpe: packed image: the directory record says " + hex(load_le(dir.data(), 2)) +
                              " sections, the container carries " + hex(bodies.size() - 1));

        return bodies;
    }
}
