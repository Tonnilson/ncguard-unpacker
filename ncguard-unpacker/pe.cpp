#include "pe.h"

#include <array>
#include <cstring>
#include <iostream>
#include <numeric>

namespace ncg::pe {
    namespace {
        constexpr U64 kSectionAlign = 0x1000;
        constexpr std::size_t kOptHeaderSize = 0xf0;
        constexpr std::size_t kSectionHeaderSize = 40;
        constexpr std::size_t kCompactHeaderSize = 0x9e;
        constexpr std::size_t kDebugEntrySize = 28;
        constexpr U32 kDebugTypePogo = 13, kDebugTypeRepro = 16;
        constexpr std::size_t kLoadConfigCookie = 0x58;

        constexpr U32 kScnCode = 0x20, kScnInitData = 0x40, kScnUninitData = 0x80;
        constexpr U32 kScnShared = 0x10000000;

        namespace dir {
            constexpr int Resource = 2, Exception = 3, Security = 4, BaseReloc = 5, Debug = 6, Tls = 9,
                          LoadConfig = 10, Import = 1, DelayImport = 13;
        }
        constexpr std::array<const char*, 16> kDirNames = {
            "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "ARCH",
            "GLOBALPTR", "TLS", "LOADCFG", "BOUNDIMP", "IAT", "DELAYIMP", "COM+", "COM+2" };

        struct Directory {
            U32 rva, size;
        };
        using Directories = std::array<Directory, 16>;

        U64 extent(const Section& s)
        {
            return std::max<U64>(s.vsize, s.body().size());
        }

        // RVA reads served from section bodies (no flat image is built).
        class Image {
        public:
            explicit Image(const Sections& secs) : secs_(secs) {}

            View at(U32 rva, std::size_t len = SIZE_MAX) const
            {
                for (const auto& s : secs_)
                    if (rva >= s.rva && rva - s.rva < s.body().size())
                        return View(s.body(), rva - s.rva, len);

                return {};
            }

            std::string cstring(U32 rva, std::size_t limit = 64) const
            {
                const View v = at(rva, limit);
                return std::string(v.data(), std::find(v.data(), v.data() + v.size(), Byte(0)));
            }

        private:
            const Sections& secs_;
        };

        struct Compact {
            U16 sections, characteristics, dll_characteristics;
            U32 entry_point, size_of_image, size_of_headers, base_of_code;
            U64 image_base;
            Directories dirs;
        };

        Compact parse_compact(const Bytes& d)
        {
            if (d.size() != kCompactHeaderSize)
                throw FormatError("compact module header is " + hex(d.size()) + " bytes, expected 0x9e");

            const View v(d);
            Compact c{ v.w(0), v.w(2), v.w(4), v.d(6), v.d(0xa), v.d(0xe), v.d(0x12), v.q(0x16), {} };
            for (std::size_t i = 0; i < c.dirs.size(); ++i)
                c.dirs[i] = { v.d(0x1e + i * 8), v.d(0x22 + i * 8) };

            c.dirs[dir::Security] = {};
            return c;
        }

        struct PogoEntry {
            U32 rva, size;
            std::string name;
        };

        std::vector<PogoEntry> parse_pogo(const Image& img, const Directories& dirs)
        {
            std::vector<PogoEntry> entries;
            try {
                const View d = img.at(dirs[dir::Debug].rva, dirs[dir::Debug].size);

                for (std::size_t off = 0; off + kDebugEntrySize <= d.size(); off += kDebugEntrySize) {
                    const U32 size = d.d(off + 16), rva = d.d(off + 20);

                    if (d.d(off + 12) != kDebugTypePogo || size < 4 || !rva)
                        continue;

                    const View p = img.at(rva, size);
                    for (std::size_t pos = 4; pos + 8 <= p.size();) {
                        const Byte* name = p.data() + pos + 8;
                        const Byte* nul = std::find(name, p.data() + p.size(), Byte(0));

                        if (nul == p.data() + p.size())
                            throw FormatError("unterminated POGO name");

                        if (nul == name)
                            break;

                        entries.push_back({ p.d(pos), p.d(pos + 4), std::string(name, nul) });
                        pos = std::size_t(align_up(U64(nul - p.data()) + 1, 4));
                    }
                }
            } catch (const FormatError& e) {
                std::cout << "  [warn] POGO parse failed: " << e.what() << '\n';
                entries.clear();
            }

            return entries;
        }

        std::string pogo_section_name(const std::string& name)
        {
            if (name == ".idata$5")
                return ".rdata";
            else if (name == ".cdata")
                return ".data";

            return name.substr(0, name.find('$'));
        }

        std::optional<std::size_t> owner_of(const Sections& secs, Directory d)
        {
            if (!d.rva || !d.size)
                return {};

            for (std::size_t k = 0; k < secs.size(); ++k)
                if (secs[k].rva <= d.rva && U64(d.rva) + d.size <= secs[k].rva + extent(secs[k]))
                    return k;

            return {};
        }

        std::optional<std::string> pogo_name_for(const Section& s, const std::vector<PogoEntry>& pogo)
        {
            const U64 start = s.rva, end = start + extent(s);
            std::optional<std::string> name;
            bool any = false;
            for (const auto& e : pogo) {
                if (e.rva < start || e.rva >= end)
                    continue;

                any = true;

                if (U64(e.rva) + e.size > end)
                    return {};

                if (e.rva == start) {
                    std::string n = pogo_section_name(e.name);

                    if (name && *name != n)
                        return {};
                    name = std::move(n);
                }
            }

            return any ? name : std::nullopt;
        }

        U32 derive_section_alignment(const Sections& secs)
        {
            U32 g = 0;
            for (const auto& s : secs)
                g = std::gcd(g, s.rva);

            return g ? std::clamp<U32>(g & (~g + 1), 0x200, 0x10000) : 0x1000;
        }

        bool flags_are(U32 chars, bool code, bool initialized, bool readable, bool writable, bool executable)
        {
            constexpr U32 kScnRead = 0x40000000, kScnWrite = 0x80000000;
            return bool(chars & kScnCode) == code && bool(chars & kScnInitData) == initialized && !(chars & kScnUninitData) &&
                   bool(chars & kScnRead) == readable && bool(chars & kScnWrite) == writable && bool(chars & kScnExecute) == executable;
        }

        // The code section NCG inserts in front of a module's resources: it holds the exception directory, the
        // resource section follows at its aligned end, and POGO still names its RVA `.rsrc` (it describes the
        // module before the insertion). Modules without such a section, the game executables, are not affected.
        std::optional<std::size_t> inserted_section(const Sections& secs, const Directories& dirs, const std::vector<PogoEntry>& pogo)
        {
            const auto resource = owner_of(secs, dirs[dir::Resource]), exception = owner_of(secs, dirs[dir::Exception]);
            if (pogo.empty() || !resource || !exception || *resource == 0 || *exception + 1 != *resource)
                return {};

            const Section& s = secs[*exception];
            const Section& r = secs[*resource];
            if (!flags_are(s.chars, true, false, true, false, true) || !flags_are(r.chars, false, true, true, false, false) ||
                r.rva != U64(s.rva) + align_up(extent(s), derive_section_alignment(secs)))
                return {};

            const bool named = std::any_of(pogo.begin(), pogo.end(), [&](const PogoEntry& e) {
                return e.rva == s.rva && pogo_section_name(e.name) == ".rsrc";
            });

            return named ? exception : std::nullopt;
        }

        std::vector<std::string> section_names(const Image& img, const Sections& secs, const Directories& dirs)
        {
            std::vector<std::string> names;
            for (std::size_t k = 0; k < secs.size(); ++k)
                names.push_back(".sec" + std::string(k < 10 ? "0" : "") + std::to_string(k));

            const auto pogo = parse_pogo(img, dirs);
            const bool sorted = std::is_sorted(pogo.begin(), pogo.end(), [](const PogoEntry& a, const PogoEntry& b) {
                return a.rva < b.rva;
            });

            const auto resource = owner_of(secs, dirs[dir::Resource]), reloc = owner_of(secs, dirs[dir::BaseReloc]);

            if (const auto inserted = inserted_section(secs, dirs, pogo)) {
                names[*inserted] = ".ncg";
                names[*resource] = ".rsrc";     // set: inserted_section() found it
            }

            std::size_t named = 0;

            if (sorted) {
                for (std::size_t k = 0; k < secs.size(); ++k) {
                    const auto n = pogo_name_for(secs[k], pogo);

                    if (!n || n->empty() || names[k] == ".ncg" || names[k] == ".rsrc" || (*n == ".rsrc" && resource != k))
                        continue;

                    names[k] = n->substr(0, 8);
                    ++named;
                }
            }

            if (reloc && names[*reloc] != ".ncg" && names[*reloc] != ".rsrc")
                names[*reloc] = ".reloc";

            std::cout << "  section names: " << named << "/" << secs.size() << " from POGO (" << pogo.size()
                      << " contributions)\n";
            return names;
        }

        std::optional<U32> debug_timestamp(const Image& img, const Directories& dirs)
        {
            try {
                const View d = img.at(dirs[dir::Debug].rva, dirs[dir::Debug].size);
                std::optional<U32> stamp;
                for (std::size_t off = 0; off + kDebugEntrySize <= d.size(); off += kDebugEntrySize) {
                    if (d.d(off + 12) == kDebugTypeRepro || (stamp && *stamp != d.d(off + 4)))
                        return {};

                    stamp = d.d(off + 4);
                }

                return stamp;
            } catch (const FormatError&) {
                return {};
            }
        }

        U32 derive_file_alignment(const Sections& secs, U32 size_of_headers)
        {
            U64 g = size_of_headers;
            for (const auto& s : secs)
                if (!s.body().empty())
                    g = std::gcd(g, U64(s.body().size()));

            const U64 a = g ? g & (~g + 1) : 0x200;
            return a < 0x200 || a > 0x1000 ? 0x200 : U32(a);
        }

        U32 pe_checksum(const Bytes& pe, std::size_t checksum_offset)
        {
            constexpr std::size_t kChunkWords = 1 << 20;
            const std::size_t words = pe.size() / 2;
            std::vector<U64> partial((words + kChunkWords - 1) / kChunkWords, 0);

            ncg::parallel_for(partial.size(), [&](std::size_t t) {
                const std::size_t begin = t * kChunkWords, end = std::min(begin + kChunkWords, words);
                const Byte* p = pe.data() + 2 * begin;
                U64 sum = 0;
                std::size_t i = begin;

                for (; i + 4 <= end; i += 4, p += 8) {
                    U64 x;
                    std::memcpy(&x, p, 8);
                    sum += (x & 0xffff) + ((x >> 16) & 0xffff) + ((x >> 32) & 0xffff) + (x >> 48);
                }

                for (; i < end; ++i, p += 2)
                    sum += U32(p[0]) | U32(p[1]) << 8;

                partial[t] = sum;
            });

            U64 sum = std::accumulate(partial.begin(), partial.end(), U64(0));

            if (pe.size() & 1)
                sum += pe.back();

            sum -= load_le(&pe[checksum_offset], 2) + load_le(&pe[checksum_offset + 2], 2);

            while (sum >> 16)
                sum = (sum & 0xffff) + (sum >> 16);

            return U32(sum + pe.size());
        }

        Bytes build(const Sections& secs, const std::vector<std::string>& names, const PackedHeaders& packed,
                    const Compact& c, std::optional<U32> timestamp)
        {
            const U32 salign = derive_section_alignment(secs);
            const U32 falign = derive_file_alignment(secs, c.size_of_headers);
            const std::size_t table = packed.prefix.size();
            const std::size_t headers = host_size(align_up(table + secs.size() * kSectionHeaderSize, falign));

            U64 raw_total = 0, code = 0, idata = 0, udata = 0, image_end = 0;
            std::vector<U64> raw_size;

            for (const auto& s : secs) {
                raw_size.push_back(s.body().empty() ? 0 : align_up(s.body().size(), falign));
                raw_total += raw_size.back();
                const U64 aligned = align_up(extent(s), falign);

                if (s.chars & kScnCode)
                    code += aligned;
                else if (s.chars & kScnInitData)
                    idata += aligned;
                else if (s.chars & kScnUninitData)
                    udata += aligned;

                image_end = std::max(image_end, s.rva + extent(s));
            }

            const U64 size_of_image = align_up(image_end, salign);

            if (size_of_image != c.size_of_image)
                throw FormatError("sections span " + hex(size_of_image) + ", compact SizeOfImage is " + hex(c.size_of_image));

            Bytes pe(host_size(headers + raw_total));
            std::copy(packed.prefix.begin(), packed.prefix.end(), pe.begin());

            const std::size_t f = packed.coff, o = packed.opt;
            put(pe, f + 2, secs.size(), 2);

            if (timestamp)
                put(pe, f + 4, *timestamp, 4);

            put(pe, f + 18, c.characteristics, 2);

            put(pe, o + 0x04, u32(code), 4);
            put(pe, o + 0x08, u32(idata), 4);
            put(pe, o + 0x0c, u32(udata), 4);
            put(pe, o + 0x10, c.entry_point, 4);
            put(pe, o + 0x14, c.base_of_code, 4);
            put(pe, o + 0x18, c.image_base, 8);
            put(pe, o + 0x20, salign, 4);
            put(pe, o + 0x24, falign, 4);
            put(pe, o + 0x38, u32(size_of_image), 4);
            put(pe, o + 0x3c, headers, 4);
            put(pe, o + 0x46, c.dll_characteristics, 2);
            put(pe, o + 0x6c, 16, 4);

            for (std::size_t slot = 0; slot < c.dirs.size(); ++slot) {
                put(pe, o + 0x70 + slot * 8, c.dirs[slot].rva, 4);
                put(pe, o + 0x74 + slot * 8, c.dirs[slot].size, 4);
            }

            U64 raw_ptr = headers;
            for (std::size_t k = 0; k < secs.size(); ++k) {
                const auto& s = secs[k];
                const std::size_t h = table + k * kSectionHeaderSize;
                std::copy_n(names[k].begin(), std::min<std::size_t>(8, names[k].size()), pe.begin() + std::ptrdiff_t(h));
                put(pe, h + 8, s.vsize, 4);
                put(pe, h + 12, s.rva, 4);
                put(pe, h + 16, u32(raw_size[k]), 4);
                put(pe, h + 20, u32(raw_ptr), 4);
                put(pe, h + 36, s.chars, 4);
                copy_range(pe, host_size(raw_ptr), s.body(), 0, s.body().size());
                raw_ptr += raw_size[k];
            }

            put(pe, o + 0x40, pe_checksum(pe, o + 0x40), 4);
            return pe;
        }

        // One VS_VERSIONINFO-style block: { u16 len, u16 value_len, u16 type, wchar key[], value, children }.
        struct VerBlock {
            std::size_t end, value, children;
            U16 value_len, type;
            std::string key;
        };

        VerBlock ver_block(const View& v, std::size_t off)
        {
            VerBlock b{ off + v.w(off), 0, 0, v.w(off + 2), v.w(off + 4), {} };
            std::size_t p = off + 6;

            for (U16 c; (c = v.w(p)) != 0; p += 2)
                b.key.push_back(c < 0x80 ? char(c) : '?');

            b.value = std::size_t(align_up(p + 2, 4));
            b.children = std::size_t(align_up(b.value + (b.type == 1 ? b.value_len * 2u : b.value_len), 4));

            if (v.w(off) < 6 || b.end > v.size())
                throw FormatError("malformed version block");

            return b;
        }

        template <class F>
        void ver_children(const View& v, const VerBlock& parent, F&& f)
        {
            for (std::size_t off = parent.children; off + 6 <= parent.end;) {
                const VerBlock b = ver_block(v, off);
                f(b);
                off = std::size_t(align_up(b.end, 4));
            }
        }

        // StringFileInfo ProductVersion, made filename-safe ("0, 5, 1" -> "0.5.1").
        std::optional<std::string> string_product_version(const View& info)
        {
            std::optional<std::string> found;
            const VerBlock root = ver_block(info, 0);

            ver_children(info, root, [&](const VerBlock& sfi) {
                if (sfi.key != "StringFileInfo")
                    return;

                ver_children(info, sfi, [&](const VerBlock& table) {
                    ver_children(info, table, [&](const VerBlock& s) {
                        if (found || s.key != "ProductVersion" || s.type != 1)
                            return;

                        std::string out;
                        for (std::size_t k = 0; k < s.value_len; ++k) {
                            const U16 c = info.w(s.value + k * 2);

                            if (!c)
                                break;

                            if (c == ' ')
                                continue;

                            out.push_back(c == ',' ? '.' : c < 0x20 || c >= 0x7f || std::strchr("<>:\"/\\|?*", int(c)) ? '_' : char(c));
                        }

                        while (!out.empty() && out.back() == '.')
                            out.pop_back();

                        if (!out.empty())
                            found = std::move(out);
                    });
                });
            });

            return found;
        }

        // ProductVersion from the RT_VERSION resource: the StringFileInfo string, else VS_FIXEDFILEINFO.
        std::optional<std::string> product_version(const Image& img, const Directories& dirs)
        {
            constexpr U32 kRtVersion = 16, kSubdir = 0x80000000u, kFixedInfoSignature = 0xfeef04bd;
            try {
                const View rsrc = img.at(dirs[dir::Resource].rva, dirs[dir::Resource].size);
                U32 node = 0;
                for (int level = 0; level < 3; ++level) {
                    const U32 entries = U32(rsrc.w(node + 12)) + rsrc.w(node + 14);
                    std::optional<U32> target;

                    for (U32 e = 0; e < entries && !target; ++e) {
                        const std::size_t entry = node + 16 + std::size_t(e) * 8;
                        if (level == 0 && rsrc.d(entry) != kRtVersion)
                            continue;

                        target = rsrc.d(entry + 4);
                    }

                    if (!target || bool(*target & kSubdir) != (level < 2))
                        return {};

                    node = *target & ~kSubdir;
                }
                const View info = img.at(rsrc.d(node), rsrc.d(node + 4));

                try {
                    if (auto s = string_product_version(info))
                        return s;
                } catch (const FormatError&) {}

                for (std::size_t off = 0; off + 52 <= info.size(); off += 4) {
                    if (info.d(off) != kFixedInfoSignature)
                        continue;

                    const U32 ms = info.d(off + 16), ls = info.d(off + 20);
                    return std::to_string(ms >> 16) + "." + std::to_string(ms & 0xffff) + "." +
                           std::to_string(ls >> 16) + "." + std::to_string(ls & 0xffff);
                }
            } catch (const FormatError&) {}

            return {};
        }

        void print_names(const char* label, const std::vector<std::string>& names)
        {
            auto join = [&](std::size_t from, std::size_t to) {
                std::string out;
                for (std::size_t i = from; i < to; ++i)
                    out += (i > from ? ", " : "") + names[i];
                return out;
            };

            std::cout << "  [chk] " << label << ": " << names.size() << ": [" << join(0, std::min<std::size_t>(3, names.size())) << "]";

            if (names.size() > 3)
                std::cout << " ... [" << join(names.size() - 2, names.size()) << "]";

            std::cout << '\n';
        }

        void verify(const Image& img, const Compact& c)
        {
            const auto& d = c.dirs;
            const U64 base = c.image_base;
            std::cout << "  [chk] EP " << hex(c.entry_point) << " SizeOfImage " << hex(c.size_of_image) << " nsec "
                      << c.sections << '\n';
            try {
                if (d[dir::Import].rva) {
                    const View v = img.at(d[dir::Import].rva);
                    std::vector<std::string> names;

                    for (std::size_t off = 0; v.d(off) || v.d(off + 12) || v.d(off + 16); off += 20)
                        names.push_back(img.cstring(v.d(off + 12)));

                    print_names("IMPORT", names);
                }

                if (d[dir::DelayImport].rva) {
                    const View v = img.at(d[dir::DelayImport].rva);
                    std::vector<std::string> names;

                    for (std::size_t off = 0; v.d(off); off += 32)
                        names.push_back(img.cstring(v.d(off + 4)));

                    print_names("DELAYIMP", names);
                }

                if (d[dir::Debug].rva) {
                    const View v = img.at(d[dir::Debug].rva);
                    const View cv = img.at(v.d(20), 4);

                    if (cv.size() == 4 && cv.d(0) == 0x53445352)   // "RSDS"
                        std::cout << "  [chk] DEBUG[0] type " << v.d(12) << ": " << img.cstring(v.d(20) + 24) << '\n';
                }

                if (d[dir::Tls].rva) {
                    const View v = img.at(d[dir::Tls].rva);
                    std::cout << "  [chk] TLS raw " << hex(v.q(0) - base) << "-" << hex(v.q(8) - base) << " idx "
                              << hex(v.q(16) - base) << '\n';
                }

                if (d[dir::LoadConfig].rva)
                    std::cout << "  [chk] LOADCFG cookie rva " << hex(img.at(d[dir::LoadConfig].rva).q(kLoadConfigCookie) - base) << '\n';

                if (d[dir::Exception].rva && c.entry_point) {
                    const View v = img.at(d[dir::Exception].rva, d[dir::Exception].size & ~U32(7));
                    std::size_t lo = 0, hi = v.size() / 12;

                    while (lo < hi) {
                        const std::size_t mid = (lo + hi) / 2;

                        if (v.d(mid * 12) <= c.entry_point)
                            lo = mid + 1;
                        else
                            hi = mid;
                    }

                    if (lo) {
                        const U32 next = lo < v.size() / 12 ? v.d(lo * 12) : 0;
                        std::cout << "  [chk] .pdata: EP in function [" << hex(v.d((lo - 1) * 12)) << ", " << hex(next) << ")\n";
                    } else {
                        std::cout << "  [warn] EP not covered by .pdata\n";
                    }
                }
            } catch (const FormatError& e) {
                std::cout << "  [warn] check failed: " << e.what() << '\n';
            }
        }
    }

    U64 Module::weight() const
    {
        U64 n = 0;

        for (const auto& s : sections)
            n += s.vsize;

        return n;
    }

    std::optional<Module> extract_module(std::size_t idx, std::vector<Bytes>& regions)
    {
        Sections sections;
        for (std::size_t j = 1; j < regions.size(); ++j) {
            Bytes& r = regions[j];

            if (r.size() < Section::kHeader)
                break;

            const U32 rva = load_u32(&r[0]), vsize = load_u32(&r[4]), chars = load_u32(&r[8]);

            if (rva % kSectionAlign || (chars & kScnShared))
                break;

            sections.push_back({ rva, vsize, chars, std::move(r) });
        }

        if (sections.size() < 3)
            return {};

        for (std::size_t k = 0; k + 1 < sections.size(); ++k)
            if (U64(sections[k].rva) + align_up(sections[k].vsize, kSectionAlign) > sections[k + 1].rva)
                return {};

        return Module{ idx, std::move(regions[0]), std::move(sections) };
    }

    void apply_patches(Sections& sections, std::span<const Patch> patches)
    {
        for (const auto& p : patches) {
            Section* owner = nullptr;
            for (auto& s : sections) {
                if (!(s.chars & kScnExecute) || p.rva < s.rva || U64(p.rva) + p.bytes.size() > s.rva + s.body().size())
                    continue;

                if (owner)
                    throw FormatError("code-block: entry " + hex(p.rva) + " has several executable owners");

                owner = &s;
            }

            if (!owner)
                throw FormatError("code-block: entry " + hex(p.rva) + " is not inside an executable section");

            std::copy(p.bytes.begin(), p.bytes.end(), owner->body().begin() + (p.rva - owner->rva));
        }
    }

    PackedHeaders parse_packed_headers(const Bytes& data)
    {
        const View p(data);
        if (p.w(0) != 0x5a4d)
            throw FormatError("input has no MZ signature");

        const auto nt = std::size_t(p.d(0x3c));

        if (p.d(nt) != 0x4550 || p.w(nt + 4) != 0x8664 || p.w(nt + 24) != 0x20b)
            throw FormatError("expected an AMD64 PE32+ executable");

        if (p.w(nt + 20) != kOptHeaderSize)
            throw FormatError("unexpected SizeOfOptionalHeader " + hex(p.w(nt + 20)));

        const std::size_t end = nt + 24 + kOptHeaderSize;
        p.require(0, end);

        return { Bytes(data.begin(), data.begin() + std::ptrdiff_t(end)), nt + 4, nt + 24 };
    }

    Rebuilt rebuild(const Module& mod, const PackedHeaders& packed)
    {
        const Compact c = parse_compact(mod.header);

        if (c.sections != mod.sections.size() || c.entry_point >= c.size_of_image)
            throw FormatError("compact header disagrees with the section records");

        std::cout << "  compact header: EP " << hex(c.entry_point) << ", base " << hex(c.image_base) << ", chars "
                  << hex(c.characteristics) << "/" << hex(c.dll_characteristics) << '\n';

        for (std::size_t slot = 0; slot < c.dirs.size(); ++slot)
            if (c.dirs[slot].rva || c.dirs[slot].size)
                std::cout << "    " << kDirNames[slot] << " " << hex(c.dirs[slot].rva) << " " << hex(c.dirs[slot].size) << '\n';

        const Image img(mod.sections);
        const auto names = section_names(img, mod.sections, c.dirs);
        Rebuilt out{ build(mod.sections, names, packed, c, debug_timestamp(img, c.dirs)), product_version(img, c.dirs) };
        verify(img, c);
        return out;
    }
}
