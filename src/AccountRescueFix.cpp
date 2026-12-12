// Account rescue for the Conan Exiles dedicated server, Steam builds 27294868 (11 December 2026) and 27317456
// (12 December 2026; that build no longer deletes, but the same race strands the player on the empty account, see
// RemoveStrandedNewAccount).
//
// One self-contained winmm.dll. Windows loads it from the server's Win64 folder in place of the system
// winmm.dll; every winmm call the server makes is forwarded to the real System32 winmm.dll unchanged.
//
// The bug: build 27294868 moves every account from its old "A-..." id to a new master UID on the player's first
// login. Two login paths race. If the player joins before Funcom's identity check (VerifyIdentity) comes back,
// the join path creates an empty account for the new UID. The identity path then finds both the old account and
// that new one, decides the old one is a "broken account", and deletes it with every character on it
// ("Warning: Deleting broken account: <uid> dbId: <n>", then "Telling client to start Character Creation").
//
// The fix: the game's swap/delete decision is hooked. When it is about to delete the old account and the new one
// is that empty row (holds the new UID, has no characters), the empty row is deleted instead, then the game runs
// its own normal swap on the old account. The player is shown a message and kicked, and on rejoin they load their
// old character. In any other case nothing is deleted at all and both accounts are left for an admin.
//
// Every address is found at startup from the game's own code and checked; if anything doesn't match exactly
// (for example after a game update), the fix logs why and leaves the server untouched.
// Log: AccountRescueFix.log beside the DLL.
//
// Hooking uses MinHook 1.3.4 (third_party/minhook, BSD 2-clause). SQLite is Windows' own winsqlite3.dll.
#include "Engine.h"
#include "../third_party/minhook/include/MinHook.h"
#include <array>
#include <atomic>
#include <bcrypt.h>
#include <deque>
#include <fstream>
#include <memory>
#include <variant>
#include <iomanip>
#include <map>
#include <mmsystem.h>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tlhelp32.h>
#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#endif

namespace {
// Steam build 27294868 (11 Dec 2026) and 27317456 (12 Dec 2026).
constexpr std::array<const char *, 2> approvedExecutables{
    "6bfdefbd5b1d8902731230b52d0e714c61b18a93cbc55d90310566053ab8060e",
    "fae4a25c7458b0ea52c6f4738e53c2b979d89ccf682fc5eac80f8137a8daeeb8"};

HMODULE self;
std::filesystem::path directory;
void Write(const std::string &message) {
    Log(directory, "AccountRescueFix.log", message);
}
bool FileExists(const wchar_t *name) {
    return GetFileAttributesW((directory / name).c_str()) != INVALID_FILE_ATTRIBUTES;
}
[[noreturn]] void Fail(const std::string &message) {
    throw std::runtime_error(message);
}
std::string Hex(uintptr_t address) {
    std::ostringstream s;
    s << "0x" << std::hex << address;
    return s.str();
}

// ---------------------------------------------------------------------------------------------------------
// Engine discovery: the object registry, the name pool and ProcessEvent, each found by structure.
struct Engine {
    uintptr_t names{};
    Objects objects{};
    uintptr_t processEvent{};
    uintptr_t imageBase{};
    std::vector<Region> sections;
} engine;

std::string HashExecutable() {
    wchar_t path[32768]{};
    GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    auto file =
        CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE)
        return {};
    BCRYPT_ALG_HANDLE algorithm{};
    BCRYPT_HASH_HANDLE hash{};
    std::string result;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0) {
        if (BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) >= 0) {
            std::vector<unsigned char> buffer(1024 * 1024);
            DWORD count{};
            bool ok = true;
            for (;;) {
                if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) {
                    ok = false;
                    break;
                }
                if (!count)
                    break;
                if (BCryptHashData(hash, buffer.data(), count, 0) < 0) {
                    ok = false;
                    break;
                }
            }
            unsigned char digest[32]{};
            if (ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0) {
                std::ostringstream s;
                for (auto byte : digest)
                    s << std::hex << std::setw(2) << std::setfill('0') << unsigned(byte);
                result = s.str();
            }
            BCryptDestroyHash(hash);
        }
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    CloseHandle(file);
    return result;
}
std::vector<Region> Sections(uintptr_t base) {
    std::vector<Region> result;
    auto dos = Get<IMAGE_DOS_HEADER>(base);
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 4096)
        return result;
    auto nt = Get<IMAGE_NT_HEADERS64>(base + dos.e_lfanew);
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.FileHeader.NumberOfSections > 32)
        return result;
    auto start =
        base + dos.e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;
    for (unsigned i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        auto section = Get<IMAGE_SECTION_HEADER>(start + i * sizeof(IMAGE_SECTION_HEADER));
        if (section.VirtualAddress >= nt.OptionalHeader.SizeOfImage ||
            section.Misc.VirtualSize > nt.OptionalHeader.SizeOfImage - section.VirtualAddress)
            continue;
        result.push_back({base + section.VirtualAddress, section.Misc.VirtualSize,
                          bool(section.Characteristics & IMAGE_SCN_MEM_EXECUTE),
                          bool(section.Characteristics & IMAGE_SCN_MEM_WRITE)});
    }
    return result;
}
bool Contains(const std::vector<unsigned char> &code, std::initializer_list<unsigned char> pattern) {
    return std::search(code.begin(), code.end(), pattern.begin(), pattern.end()) != code.end();
}
// ProcessEvent: found through real object vtables, selected by several code signatures and a
// rip-relative reference to the object registry. No fixed address or slot.
uintptr_t ValidateProcessEvent(const Objects &objects, const std::vector<Region> &sections, uintptr_t base) {
    std::set<uintptr_t> tables;
    for (int i = 0; i < std::min(objects.count, 4096); ++i) {
        auto object = ObjectAt(objects, i);
        if (object && Get<int>(object + 0xc) == i)
            tables.insert(Get<uintptr_t>(object));
    }
    std::map<std::pair<uintptr_t, int>, int> candidates;
    std::map<uintptr_t, bool> checked;
    for (auto table : tables)
        for (int slot = 0; slot < 128; ++slot) {
            auto function = Get<uintptr_t>(table + slot * 8);
            if (std::none_of(sections.begin(), sections.end(), [function](auto s) {
                    return s.executable && function >= s.address && function - s.address < s.size;
                }))
                continue;
            if (!checked.count(function)) {
                checked[function] = false;
                DWORD64 imageBase{};
                auto unwind = RtlLookupFunctionEntry(function, &imageBase, nullptr);
                if (!unwind || imageBase != base || imageBase + unwind->BeginAddress != function)
                    continue;
                auto size = unwind->EndAddress - unwind->BeginAddress;
                if (size < 256 || size > 8192)
                    continue;
                std::vector<unsigned char> code(size);
                if (!Read(function, code.data(), size))
                    continue;
                // UFunction native, static and out-parameter flags, plus the return-value frame offset.
                if (!Contains(code, {0xf7, 0x87, 0xb0, 0, 0, 0, 0, 4, 0, 0}) ||
                    !Contains(code, {0xf7, 0x87, 0xb0, 0, 0, 0, 0, 0x80, 0, 0}) ||
                    !Contains(code, {0xf7, 0x87, 0xb0, 0, 0, 0, 0, 0, 0x40, 0}) ||
                    !Contains(code, {0x0f, 0xb7, 0x87, 0xb8, 0, 0, 0}))
                    continue;
                bool registryReference = false;
                for (size_t offset = 0; offset + 7 <= code.size(); ++offset) {
                    if (code[offset] != 0x48 || code[offset + 1] != 0x8b || code[offset + 2] != 0x05)
                        continue;
                    int32_t displacement{};
                    memcpy(&displacement, code.data() + offset + 3, 4);
                    if (function + offset + 7 + displacement == objects.address)
                        registryReference = true;
                }
                checked[function] = registryReference;
            }
            if (checked[function])
                ++candidates[{function, slot}];
        }
    int accepted = 0;
    uintptr_t selected = 0;
    for (auto &entry : candidates)
        if (entry.second >= 3) {
            ++accepted;
            selected = entry.first.first;
        }
    return accepted == 1 ? selected : 0;
}
void DiscoverEngine() {
    auto base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    auto sections = Sections(base);
    std::set<uintptr_t> pools;
    std::vector<Objects> arrays;
    for (auto section : sections) {
        if (!section.writable || section.size > 32 * 1024 * 1024)
            continue;
        std::vector<unsigned char> bytes(section.size);
        if (!Read(section.address, bytes.data(), bytes.size()))
            continue;
        for (size_t offset = 0x10; offset + 32 < bytes.size(); offset += 8) {
            uintptr_t pointer{};
            memcpy(&pointer, bytes.data() + offset, 8);
            if (pointer < 0x10000 || (pointer & 7))
                continue;
            auto candidate = section.address + offset - 0x10;
            auto block = Get<uint32_t>(candidate + 8);
            auto cursor = Get<uint32_t>(candidate + 12);
            if (block < 8192 && cursor <= 0x20000 && Name(candidate, 0) == "None" &&
                Name(candidate, 3) == "ByteProperty")
                pools.insert(candidate);
            for (int header : {8, 16})
                for (bool countFirst : {false, true}) {
                    int capacity{}, count{};
                    memcpy(&capacity, bytes.data() + offset + header, 4);
                    memcpy(&count, bytes.data() + offset + header + 4, 4);
                    if (countFirst)
                        std::swap(capacity, count);
                    if (count < 1000 || count > 4000000 || capacity < count || capacity > 16000000)
                        continue;
                    for (bool chunked : {true, false})
                        for (int stride : {24, 32})
                            for (int objectOffset : {0, 8}) {
                                Objects objects{section.address + offset, pointer, count, stride, chunked, objectOffset,
                                                header + (countFirst ? 0 : 4)};
                                int valid = 0;
                                for (int i = 0; i < std::min(count, 128); ++i) {
                                    auto object = ObjectAt(objects, i);
                                    if (object && Get<int>(object + 0xc) == i && Get<uintptr_t>(object + 0x10))
                                        ++valid;
                                }
                                if (valid >= 32)
                                    arrays.push_back(objects);
                            }
                }
        }
    }
    int anchorSets = 0;
    for (auto pool : pools)
        for (auto objects : arrays) {
            int valid = 0;
            for (int i = 0; i < std::min(objects.count, 1024); ++i) {
                auto object = ObjectAt(objects, i);
                if (!object || Get<int>(object + 0xc) != i)
                    continue;
                auto klass = Get<uintptr_t>(object + 0x10);
                auto classIndex = Get<int>(klass + 0xc);
                if (classIndex < 0 || classIndex >= objects.count || ObjectAt(objects, classIndex) != klass)
                    continue;
                if (Name(pool, Get<uint32_t>(object + 0x18)).empty() || Name(pool, Get<uint32_t>(klass + 0x18)).empty())
                    continue;
                auto function = Get<uintptr_t>(Get<uintptr_t>(object));
                if (std::none_of(sections.begin(), sections.end(), [function](auto s) {
                        return s.executable && function >= s.address && function - s.address < s.size;
                    }))
                    continue;
                ++valid;
            }
            if (valid < 64)
                continue;
            if (auto processEvent = ValidateProcessEvent(objects, sections, base)) {
                ++anchorSets;
                engine = {pool, objects, processEvent, base, sections};
            }
        }
    if (anchorSets != 1)
        Fail("engine_not_uniquely_identified:" + std::to_string(anchorSets));
    Write("Engine found: names " + Hex(engine.names - base) + ", objects " + Hex(engine.objects.address - base) +
          ", ProcessEvent " + Hex(engine.processEvent - base));
}

// ---------------------------------------------------------------------------------------------------------
// Objects. A Handle is a registry slot plus serial number, so a stale object is never used.
struct Handle {
    int index{};
    int serial{};
};
Objects CurrentObjects() {
    auto objects = engine.objects;
    objects.chunks = Get<uintptr_t>(objects.address);
    objects.count = Get<int>(objects.address + objects.countOffset);
    if (!objects.chunks || objects.count < 1000 || objects.count > 4000000)
        Fail("registry_unavailable");
    return objects;
}
uintptr_t ItemAddress(const Objects &objects, int index) {
    if (index < 0 || index >= objects.count)
        return 0;
    auto chunk = objects.chunked ? Get<uintptr_t>(objects.chunks + (index / 65536) * 8) : objects.chunks;
    return chunk + (objects.chunked ? index % 65536 : index) * objects.stride;
}
uintptr_t Resolve(Handle handle, bool allowUnassigned = false) {
    if (handle.serial <= 0 && !allowUnassigned)
        Fail("unassigned_object_serial");
    auto objects = CurrentObjects();
    auto item = ItemAddress(objects, handle.index);
    if (!item || Get<int>(item + 16) != handle.serial)
        Fail("stale_object_handle");
    if (Get<uint32_t>(item + 4) & 0x10200000)
        Fail("object_pending_gc");
    auto object = Get<uintptr_t>(item + objects.objectOffset);
    if (!object || Get<int>(object + 0xc) != handle.index)
        Fail("stale_object_handle");
    return object;
}
Handle Ref(uintptr_t object, bool allowUnassigned = false) {
    if (!object)
        Fail("null_object");
    Handle handle{Get<int>(object + 0xc), 0};
    auto objects = CurrentObjects();
    auto item = ItemAddress(objects, handle.index);
    if (!item || Get<uintptr_t>(item + objects.objectOffset) != object)
        Fail("unregistered_object");
    handle.serial = Get<int>(item + 16);
    if (Resolve(handle, allowUnassigned) != object)
        Fail("object_changed_during_lookup");
    return handle;
}
std::string ObjectName(uintptr_t object) {
    auto name = Name(engine.names, Get<uint32_t>(object + 0x18));
    auto number = Get<uint32_t>(object + 0x1c);
    if (number)
        name += "_" + std::to_string(number - 1);
    return name;
}
bool ClassIs(uintptr_t klass, uintptr_t target) {
    std::set<uintptr_t> seen;
    while (klass && seen.size() < 128 && seen.insert(klass).second) {
        if (klass == target)
            return true;
        klass = Get<uintptr_t>(klass + 0x40);
    }
    return false;
}
struct ClassEntry {
    uintptr_t klass{};
    uintptr_t cdo{};
};
std::map<std::string, ClassEntry> classes; // filled once before any hook, read-only afterwards
uintptr_t Class(const std::string &name) {
    auto found = classes.find(name);
    if (found == classes.end() || !found->second.klass)
        Fail("class_not_found:" + name);
    Ref(found->second.klass, true);
    return found->second.klass;
}
void RequireClass(uintptr_t object, const std::string &name) {
    if (!ClassIs(Get<uintptr_t>(object + 0x10), Class(name)))
        Fail("wrong_object_class:" + name);
}
template <class Visitor> void Snapshot(Visitor visit) {
    auto objects = CurrentObjects();
    for (int first = 0; first < objects.count; first += 65536) {
        auto count = std::min(65536, objects.count - first);
        auto chunk = objects.chunked ? Get<uintptr_t>(objects.chunks + (first / 65536) * 8)
                                     : objects.chunks + first * objects.stride;
        std::vector<unsigned char> items(static_cast<size_t>(count) * objects.stride);
        if (!Read(chunk, items.data(), items.size()))
            continue;
        for (int local = 0; local < count; ++local) {
            auto item = items.data() + local * objects.stride;
            uintptr_t object{};
            uint32_t flags{};
            int serial{};
            memcpy(&object, item + objects.objectOffset, 8);
            memcpy(&flags, item + 4, 4);
            memcpy(&serial, item + 16, 4);
            if (!object || (flags & 0x10200000))
                continue;
            std::array<unsigned char, 48> header{};
            if (!Read(object, header.data(), header.size()))
                continue;
            int index{};
            uintptr_t klass{};
            uint32_t objectFlags{};
            memcpy(&index, header.data() + 0xc, 4);
            memcpy(&klass, header.data() + 0x10, 8);
            memcpy(&objectFlags, header.data() + 8, 4);
            if (index != first + local || !klass)
                continue;
            visit(object, klass, objectFlags, Handle{index, serial});
        }
    }
}
void IndexClasses() {
    auto objects = CurrentObjects();
    uintptr_t metaClass{};
    for (int i = 0; i < std::min(objects.count, 4096); ++i) {
        auto klass = Get<uintptr_t>(ObjectAt(objects, i) + 0x10);
        if (Name(engine.names, Get<uint32_t>(klass + 0x18)) == "Class") {
            metaClass = klass;
            break;
        }
    }
    if (!metaClass)
        Fail("native_metaclass_not_found");
    std::map<uintptr_t, bool> isClass;
    Snapshot([&](uintptr_t object, uintptr_t klass, uint32_t, Handle) {
        auto found = isClass.find(klass);
        bool match = found != isClass.end() ? found->second : (isClass[klass] = ClassIs(klass, metaClass));
        if (!match)
            return;
        auto package = ObjectName(Get<uintptr_t>(object + 0x20));
        if (package != "/Script/ConanSandbox" && package != "/Script/Engine" && package != "/Script/CoreUObject")
            return;
        auto name = ObjectName(object);
        if (classes.count(name))
            Fail("ambiguous_native_class:" + name);
        classes[name].klass = object;
    });
    std::map<uintptr_t, std::string> classNames;
    for (auto &pair : classes)
        classNames[pair.second.klass] = pair.first;
    Snapshot([&](uintptr_t object, uintptr_t klass, uint32_t flags, Handle) {
        if ((flags & 0x10) && classNames.count(klass))
            classes[classNames.at(klass)].cdo = object;
    });
}
uintptr_t Default(const std::string &name) {
    Class(name);
    auto pointer = classes.at(name).cdo;
    if (!pointer)
        Fail("default_object_not_found:" + name);
    Ref(pointer, true);
    return pointer;
}
std::vector<Handle> FindLive(const std::string &className, size_t limit) {
    auto desired = Class(className);
    std::vector<Handle> found;
    std::map<uintptr_t, bool> matches;
    Snapshot([&](uintptr_t, uintptr_t klass, uint32_t flags, Handle h) {
        if (flags & (0x10 | 0x20) || h.serial <= 0)
            return;
        auto known = matches.find(klass);
        bool match = known != matches.end() ? known->second : (matches[klass] = ClassIs(klass, desired));
        if (match && found.size() < limit)
            found.push_back(h);
    });
    return found;
}

// ---------------------------------------------------------------------------------------------------------
// Reflection: just enough to call two game functions with checked parameter layouts.
struct Property {
    std::string name, type;
    uintptr_t address{};
    int offset{}, size{}, arrayDim{};
    uint64_t flags{};
};
Property FieldAt(uintptr_t field) {
    auto type = Get<uintptr_t>(field + 8);
    Property p{Name(engine.names, Get<uint32_t>(field + 0x20)), Name(engine.names, Get<uint32_t>(type + 8)), field,
               Get<int>(field + 0x44), Get<int>(field + 0x34), Get<int>(field + 0x30), Get<uint64_t>(field + 0x38)};
    if (p.name.empty() || p.type.empty() || p.offset < 0 || p.offset > 0x100000 || p.size <= 0 ||
        p.size > 0x100000 || p.arrayDim <= 0)
        Fail("invalid_reflection_field");
    return p;
}
std::vector<Property> Fields(uintptr_t structure) {
    std::vector<Property> fields;
    std::set<uintptr_t> seen;
    auto field = Get<uintptr_t>(structure + 0x50);
    while (field && seen.size() < 512 && seen.insert(field).second) {
        fields.push_back(FieldAt(field));
        field = Get<uintptr_t>(field + 0x18);
    }
    if (field)
        Fail("invalid_reflection_chain");
    return fields;
}
struct Function {
    uintptr_t address{};
    uint32_t flags{};
    int size{};
    std::vector<Property> parameters;
};
Function FindFunction(uintptr_t klass, const std::string &name) {
    std::set<uintptr_t> classesSeen;
    for (; klass && classesSeen.size() < 128 && classesSeen.insert(klass).second;
         klass = Get<uintptr_t>(klass + 0x40)) {
        auto field = Get<uintptr_t>(klass + 0x48);
        std::set<uintptr_t> seen;
        while (field && seen.size() < 8192 && seen.insert(field).second) {
            if (ObjectName(field) == name && Get<uintptr_t>(field + 0x20) == klass &&
                ClassIs(Get<uintptr_t>(field + 0x10), Class("Function"))) {
                Function fn{field, Get<uint32_t>(field + 0xb0), Get<uint16_t>(field + 0xb6), {}};
                if (fn.size > 512)
                    Fail("parameter_frame_too_large");
                for (auto &p : Fields(field))
                    if (p.flags & 0x80) {
                        if (p.arrayDim != 1 || p.offset + p.size > fn.size)
                            Fail("invalid_parameter_bounds");
                        fn.parameters.push_back(p);
                    }
                if (fn.parameters.size() != Get<uint8_t>(field + 0xb4))
                    Fail("parameter_count_mismatch");
                return fn;
            }
            field = Get<uintptr_t>(field + 0x28);
        }
    }
    Fail("function_not_found:" + name);
}

// ---------------------------------------------------------------------------------------------------------
// Code checks.
bool InExecutableSection(uintptr_t pointer, bool executable) {
    return std::any_of(engine.sections.begin(), engine.sections.end(), [&](auto s) {
        return s.executable == executable && pointer >= s.address && pointer - s.address < s.size;
    });
}
// Pattern bytes; -1 matches anything and -2 captures one byte into captured.
bool CodeMatches(uintptr_t code, std::initializer_list<int> pattern, int *captured = nullptr) {
    std::vector<unsigned char> bytes(pattern.size());
    if (!Read(code, bytes.data(), bytes.size()))
        return false;
    size_t i = 0;
    for (auto expected : pattern) {
        if (expected == -2 && captured)
            *captured = bytes[i];
        else if (expected >= 0 && bytes[i] != expected)
            return false;
        ++i;
    }
    return true;
}
std::vector<unsigned char> FunctionCode(uintptr_t function) {
    DWORD64 base{};
    auto unwind = RtlLookupFunctionEntry(function, &base, nullptr);
    if (!unwind || base != engine.imageBase || base + unwind->BeginAddress != function ||
        unwind->EndAddress <= unwind->BeginAddress)
        Fail("native_function_boundary_not_validated");
    auto size = unwind->EndAddress - unwind->BeginAddress;
    if (size > 4096)
        Fail("native_function_too_large");
    std::vector<unsigned char> code(size + 16);
    if (!Read(function, code.data(), size))
        Fail("native_code_unreadable");
    return code;
}
std::vector<uintptr_t> FindInSections(const std::vector<unsigned char> &pattern, bool executable) {
    std::vector<uintptr_t> found;
    for (auto section : engine.sections) {
        if (section.executable != executable)
            continue;
        std::vector<unsigned char> bytes(section.size);
        if (!Read(section.address, bytes.data(), bytes.size()))
            continue;
        for (auto at = bytes.begin();;) {
            at = std::search(at, bytes.end(), pattern.begin(), pattern.end());
            if (at == bytes.end())
                break;
            found.push_back(section.address + static_cast<uintptr_t>(at - bytes.begin()));
            ++at;
        }
    }
    return found;
}
// rip-relative `lea rcx, [target]` instructions in code.
std::vector<uintptr_t> LeaRcxTo(uintptr_t target) {
    std::vector<uintptr_t> found;
    for (auto section : engine.sections) {
        if (!section.executable)
            continue;
        std::vector<unsigned char> code(section.size);
        if (!Read(section.address, code.data(), code.size()))
            continue;
        for (size_t i = 0; i + 7 <= code.size(); ++i) {
            if (code[i] != 0x48 || code[i + 1] != 0x8d || code[i + 2] != 0x0d)
                continue;
            int32_t displacement{};
            memcpy(&displacement, &code[i + 3], 4);
            if (section.address + i + 7 + displacement == target)
                found.push_back(section.address + i);
        }
    }
    return found;
}

// ---------------------------------------------------------------------------------------------------------
// Game thread: the process's main thread, confirmed against the engine's own game-thread id global.
uintptr_t gameThreadIdAddress{};
DWORD gameThreadId{};
DWORD OldestThread() {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        Fail("thread_snapshot_failed");
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    DWORD selected{};
    uint64_t earliest = UINT64_MAX;
    if (Thread32First(snapshot, &entry))
        do {
            if (entry.th32OwnerProcessID != GetCurrentProcessId())
                continue;
            HANDLE thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ThreadID);
            if (!thread)
                continue;
            FILETIME created{}, exited{}, kernel{}, user{};
            if (GetThreadTimes(thread, &created, &exited, &kernel, &user)) {
                uint64_t time = (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
                if (time < earliest) {
                    earliest = time;
                    selected = entry.th32ThreadID;
                }
            }
            CloseHandle(thread);
        } while (Thread32Next(snapshot, &entry));
    CloseHandle(snapshot);
    if (!selected)
        Fail("main_thread_not_identified");
    return selected;
}
void DiscoverGameThread() {
    auto main = OldestThread();
    auto imported =
        reinterpret_cast<uintptr_t>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetCurrentThreadId"));
    std::set<uintptr_t> matches;
    for (auto section : engine.sections) {
        if (!section.executable)
            continue;
        std::vector<unsigned char> code(section.size);
        if (!Read(section.address, code.data(), code.size()))
            continue;
        for (size_t i = 0; i + 12 <= code.size(); ++i) {
            if (code[i] != 0xff || code[i + 1] != 0x15 || code[i + 6] != 0x3b || code[i + 7] != 0x05)
                continue;
            int32_t displacement{}, compare{};
            memcpy(&displacement, code.data() + i + 2, 4);
            memcpy(&compare, code.data() + i + 8, 4);
            if (Get<uintptr_t>(section.address + i + 6 + displacement) != imported)
                continue;
            auto global = section.address + i + 12 + compare;
            if (Get<DWORD>(global) != main)
                continue;
            int initializers = 0;
            for (size_t j = 0; j + 13 <= code.size(); ++j) {
                if (code[j] != 0xc6 || code[j + 1] != 0x05 || code[j + 6] != 1 || code[j + 7] != 0x89 ||
                    code[j + 8] != 0x05)
                    continue;
                int32_t write{};
                memcpy(&write, code.data() + j + 9, 4);
                if (section.address + j + 13 + write == global)
                    ++initializers;
            }
            if (initializers >= 2)
                matches.insert(global);
        }
    }
    if (matches.size() != 1)
        Fail("game_thread_global_not_uniquely_validated");
    gameThreadIdAddress = *matches.begin();
    gameThreadId = main;
}
bool OnGameThread() {
    return GetCurrentThreadId() == gameThreadId &&
           *reinterpret_cast<const volatile DWORD *>(gameThreadIdAddress) == gameThreadId;
}

// ---------------------------------------------------------------------------------------------------------
// Game-owned text (FText) for the message box. The game builds it with KismetTextLibrary.Conv_StringToText,
// so the engine allocates and frees it. AddRef, Release and GetSourceString are identified by their exact
// instruction bytes, and an AddRef/Release round trip must move the counter 1 -> 2 -> 1. Any mismatch turns
// the notice off; the guard keeps working.
using ProcessEventFn = void (*)(void *, void *, void *);
ProcessEventFn originalEvent{};
struct TextFactory {
    bool checked{}, valid{};
    std::string failure;
    uintptr_t library{}, function{}, vtable{}, release{};
    int refOffset{-1};
} textFactory;
using AddRefMethod = void (*)(uintptr_t);
using ReleaseMethod = void *(*)(uintptr_t, uint32_t *);
uintptr_t TextMethodAt(uintptr_t vtable, int slot) {
    auto method = Get<uintptr_t>(vtable + 8 * slot);
    if (!InExecutableSection(method, true))
        Fail("text_method_outside_code");
    return method;
}
std::vector<wchar_t> WideText(const std::string &value) {
    auto size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()),
                                    nullptr, 0);
    if (!value.empty() && size <= 0)
        Fail("invalid_utf8_text");
    std::vector<wchar_t> result(static_cast<size_t>(size) + 1, L'\0');
    if (size)
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), result.data(),
                            size);
    return result;
}
std::array<unsigned char, 16> BuildText(const std::string &text) {
    auto wide = WideText(text);
    alignas(16) std::array<unsigned char, 32> frame{};
    auto data = reinterpret_cast<uintptr_t>(wide.data());
    int count = static_cast<int>(wide.size());
    memcpy(frame.data(), &data, 8);
    memcpy(frame.data() + 8, &count, 4);
    memcpy(frame.data() + 12, &count, 4);
    originalEvent(reinterpret_cast<void *>(textFactory.library), reinterpret_cast<void *>(textFactory.function),
                  frame.data());
    std::array<unsigned char, 16> result{};
    memcpy(result.data(), frame.data() + 16, 16);
    if (!*reinterpret_cast<uintptr_t *>(result.data()))
        Fail("text_factory_returned_empty");
    return result;
}
std::wstring ReadFStringAt(uintptr_t address) {
    auto chars = Get<uintptr_t>(address);
    auto count = Get<int>(address + 8);
    if (count < 1 || count > 8192 || !chars)
        Fail("text_source_unreadable");
    std::wstring value(static_cast<size_t>(count - 1), L'\0');
    if (count > 1 && !Read(chars, value.data(), (count - 1) * sizeof(wchar_t)))
        Fail("text_source_unreadable");
    return value;
}
void ReleaseText(uintptr_t data) {
    uint32_t remaining{};
    reinterpret_cast<ReleaseMethod>(textFactory.release)(data, &remaining);
}
void ValidateTextFactory() {
    textFactory.checked = true;
    try {
        auto fn = FindFunction(Class("KismetTextLibrary"), "Conv_StringToText");
        if (!(fn.flags & 0x2000) || fn.size != 32 || fn.parameters.size() != 2 ||
            fn.parameters[0].type != "StrProperty" || fn.parameters[0].offset != 0 ||
            fn.parameters[1].type != "TextProperty" || fn.parameters[1].offset != 16 ||
            !(fn.parameters[1].flags & 0x400))
            Fail("text_factory_schema_mismatch");
        textFactory.library = Default("KismetTextLibrary");
        textFactory.function = fn.address;
        auto bytes = BuildText("AccountRescueFix text probe");
        auto data = *reinterpret_cast<uintptr_t *>(bytes.data());
        auto vtable = Get<uintptr_t>(data);
        if (!InExecutableSection(vtable, false))
            Fail("text_vtable_outside_image");
        int refOffset = -1, releaseOffset = -1, sourceOffset = -1;
        auto addRef = TextMethodAt(vtable, 1), release = TextMethodAt(vtable, 2), source = TextMethodAt(vtable, 4);
        // AddRef: lock inc dword [rcx+N]; ret
        if (!CodeMatches(addRef, {0xF0, 0xFF, 0x41, -2, 0xC3}, &refOffset))
            Fail("text_addref_not_identified");
        // Release(this, result*): mov [rsp+8], rbx; push rdi; sub rsp, 20h; mov rdi, rdx; lea rax, [rcx+N]
        if (!CodeMatches(release, {0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xFA, 0x48,
                                   0x8D, 0x41, -2},
                         &releaseOffset) ||
            releaseOffset != refOffset)
            Fail("text_release_not_identified");
        // GetSourceString: lea rax, [rcx+N]; ret
        if (!CodeMatches(source, {0x48, 0x8D, 0x41, -2, 0xC3}, &sourceOffset))
            Fail("text_source_accessor_not_identified");
        if (ReadFStringAt(data + sourceOffset) != L"AccountRescueFix text probe")
            Fail("text_source_mismatch");
        if (Get<int>(data + refOffset) != 1)
            Fail("text_refcount_not_one");
        textFactory.release = release;
        reinterpret_cast<AddRefMethod>(addRef)(data);
        auto raised = Get<int>(data + refOffset);
        ReleaseText(data);
        if (raised != 2 || Get<int>(data + refOffset) != 1)
            Fail("text_refcount_round_trip_failed");
        ReleaseText(data); // our single reference: frees the probe through the engine's own path
        textFactory.vtable = vtable;
        textFactory.refOffset = refOffset;
        textFactory.valid = true;
    } catch (const std::exception &e) {
        textFactory.failure = e.what();
        Write(std::string("Kick message unavailable: text factory not validated: ") + e.what());
    }
}
class OwnedText {
  public:
    explicit OwnedText(const std::string &text) {
        if (!OnGameThread())
            Fail("not_validated_game_thread");
        if (!textFactory.checked)
            ValidateTextFactory();
        if (!textFactory.valid)
            Fail("text_factory_unavailable:" + textFactory.failure);
        bytes = BuildText(text);
        if (Get<uintptr_t>(Data()) != textFactory.vtable) {
            bytes = {};
            Fail("text_data_type_changed");
        }
    }
    ~OwnedText() {
        auto data = Data();
        if (data && Get<int>(data + textFactory.refOffset) == 1)
            ReleaseText(data);
    }
    OwnedText(const OwnedText &) = delete;
    OwnedText &operator=(const OwnedText &) = delete;
    std::array<unsigned char, 16> bytes{};
    uintptr_t Data() const { return *reinterpret_cast<const uintptr_t *>(bytes.data()); }
};
// The game's own rich message box, on one client.
void SendMessageBox(uintptr_t controller, const std::string &title, const std::string &message) {
    Ref(controller, true);
    RequireClass(controller, "ConanPlayerController");
    auto fn = FindFunction(Get<uintptr_t>(controller + 0x10), "ClientShowRichMessageBox");
    if ((fn.flags & (0x40u | 0x1000000u)) != (0x40u | 0x1000000u) || fn.size != 32 || fn.parameters.size() != 2 ||
        fn.parameters[0].type != "TextProperty" || fn.parameters[0].offset != 0 ||
        fn.parameters[1].type != "TextProperty" || fn.parameters[1].offset != 16)
        Fail("client_message_box_schema_mismatch");
    OwnedText heading(title), body(message);
    alignas(16) std::array<unsigned char, 32> frame{};
    memcpy(frame.data(), heading.bytes.data(), 16);
    memcpy(frame.data() + 16, body.bytes.data(), 16);
    originalEvent(reinterpret_cast<void *>(controller), reinterpret_cast<void *>(fn.address), frame.data());
}

// ---------------------------------------------------------------------------------------------------------
// The kick path. The game's own BattlEye kick callback is only read, never hooked: it shows where the live
// world's game mode keeps its GameSession, and which GameSession vtable slot is KickPlayer.
using GameInstanceWorld = uintptr_t (*)(uintptr_t);
using KickPlayerFn = bool (*)(void *, void *, const void *);
GameInstanceWorld gameInstanceWorld{};
int32_t worldGameModeOffset{}, gameModeSessionOffset{}, sessionKickSlot{};
std::mutex instanceMutex; // the game thread only try-locks it
std::optional<Handle> liveInstance;
uint32_t receiveTickName{};

void FindKickPath() {
    const std::wstring text = L"BattlEyeServer: BattlEye kicked the player %d because: %s";
    std::vector<unsigned char> pattern(reinterpret_cast<const unsigned char *>(text.c_str()),
                                       reinterpret_cast<const unsigned char *>(text.c_str()) +
                                           (text.size() + 1) * sizeof(wchar_t));
    auto strings = FindInSections(pattern, false);
    if (strings.size() != 1)
        Fail("kick_callback_text_matches:" + std::to_string(strings.size()));
    std::vector<unsigned char> pointer(8);
    memcpy(pointer.data(), &strings[0], 8);
    std::set<uintptr_t> functions;
    for (auto record : FindInSections(pointer, false))
        for (auto lea : LeaRcxTo(record)) {
            DWORD64 base{};
            if (auto entry = RtlLookupFunctionEntry(lea, &base, nullptr); entry && base == engine.imageBase)
                functions.insert(base + entry->BeginAddress);
        }
    if (functions.size() != 1)
        Fail("kick_callback_matches:" + std::to_string(functions.size()));
    auto callback = *functions.begin();
    auto code = FunctionCode(callback);
    // (int player, const char *reason). Up to 27042000: mov [rsp+18h], rbx; mov [rsp+20h], rbp; push rsi;
    // push rdi; push r14. From 27294868: mov [rsp+20h], rsi; push rbp; ...
    static const unsigned char prologues[][14] = {
        {0x48, 0x89, 0x5c, 0x24, 0x18, 0x48, 0x89, 0x6c, 0x24, 0x20, 0x56, 0x57, 0x41, 0x56},
        {0x48, 0x89, 0x5c, 0x24, 0x18, 0x48, 0x89, 0x74, 0x24, 0x20, 0x55, 0x57, 0x41, 0x56}};
    bool prologueKnown = false;
    for (const auto &prologue : prologues)
        prologueKnown |= code.size() >= sizeof(prologue) && !memcmp(code.data(), prologue, sizeof(prologue));
    if (!prologueKnown)
        Fail("kick_callback_prologue_mismatch");
    // mov rcx, [slot]; call GetWorld; mov rcx, [rax + AuthorityGameMode]; mov r14, [rcx + GameSession]
    size_t site = 0, sites = 0;
    for (size_t i = 0; i + 26 <= code.size(); ++i)
        if (code[i] == 0x48 && code[i + 1] == 0x8b && code[i + 2] == 0x0d && code[i + 7] == 0xe8 &&
            code[i + 12] == 0x48 && code[i + 13] == 0x8b && code[i + 14] == 0x88 && code[i + 19] == 0x4c &&
            code[i + 20] == 0x8b && code[i + 21] == 0xb1) {
            site = i;
            ++sites;
        }
    if (sites != 1)
        Fail("kick_callback_world_lookup_matches:" + std::to_string(sites));
    int32_t callDisplacement{};
    memcpy(&callDisplacement, &code[site + 8], 4);
    memcpy(&worldGameModeOffset, &code[site + 15], 4);
    memcpy(&gameModeSessionOffset, &code[site + 22], 4);
    auto getter = callback + site + 12 + callDisplacement;
    // GetWorld: mov rax, [rcx+30h]; test rax, rax; jz; mov rax, [rax+2C0h]; ret
    if (!CodeMatches(getter, {0x48, 0x8b, 0x41, -1, 0x48, 0x85, 0xc0, 0x74, -1, 0x48, 0x8b, 0x80, -1, -1, -1, -1,
                              0xc3}))
        Fail("get_world_mismatch");
    if (worldGameModeOffset <= 0 || worldGameModeOffset > 0x2000 || gameModeSessionOffset <= 0 ||
        gameModeSessionOffset > 0x2000)
        Fail("game_mode_offsets_out_of_range");
    // Both kick paths call GameSession->KickPlayer(controller, reason) through the same vtable slot.
    std::set<int32_t> kickSlots;
    for (size_t i = 0; i + 10 <= code.size(); ++i)
        if ((code[i] == 0x49 && code[i + 1] == 0x8b && code[i + 2] == 0x0e && code[i + 3] == 0x48 &&
             code[i + 4] == 0x8b && code[i + 5] == 0x99) ||
            (code[i] == 0x48 && code[i + 1] == 0x8b && code[i + 2] == 0x17 && code[i + 3] == 0x48 &&
             code[i + 4] == 0x8b && code[i + 5] == 0x9a)) {
            int32_t kickSlot{};
            memcpy(&kickSlot, &code[i + 6], 4);
            kickSlots.insert(kickSlot);
        }
    if (kickSlots.size() != 1 || *kickSlots.begin() <= 0 || *kickSlots.begin() >= 0x2000 ||
        *kickSlots.begin() % 8 != 0)
        Fail("kick_player_slot_not_found:" + std::to_string(kickSlots.size()));
    sessionKickSlot = *kickSlots.begin();
    gameInstanceWorld = reinterpret_cast<GameInstanceWorld>(getter);
}
// Worker thread: keeps a handle to the live game instance.
void RefreshInstance() {
    {
        std::lock_guard<std::mutex> lock(instanceMutex);
        if (liveInstance)
            try {
                Resolve(*liveInstance);
                return;
            } catch (...) {
            }
    }
    auto found = FindLive("GameInstance", 4);
    std::lock_guard<std::mutex> lock(instanceMutex);
    if (found.size() == 1)
        liveInstance = found[0];
    else
        liveInstance.reset();
}
// Game thread: the live game mode and its game session, each checked by class.
uintptr_t LiveGameMode(uintptr_t *gameSessionOut) {
    if (!gameInstanceWorld)
        Fail("kick_path_not_found");
    std::optional<Handle> handle;
    {
        std::unique_lock<std::mutex> lock(instanceMutex, std::try_to_lock);
        if (!lock.owns_lock())
            Fail("game_instance_lookup_busy");
        handle = liveInstance;
    }
    if (!handle)
        Fail("game_instance_not_found");
    auto instance = Resolve(*handle);
    RequireClass(instance, "GameInstance");
    auto world = gameInstanceWorld(instance);
    if (!world)
        Fail("game_instance_has_no_world");
    RequireClass(world, "World");
    auto mode = Get<uintptr_t>(world + worldGameModeOffset);
    if (!mode)
        Fail("world_has_no_game_mode");
    RequireClass(mode, "ConanGameMode");
    auto gameSession = Get<uintptr_t>(mode + gameModeSessionOffset);
    if (!gameSession)
        Fail("game_mode_has_no_session");
    RequireClass(gameSession, "GameSession");
    *gameSessionOut = gameSession;
    return mode;
}
// A reflected member of an object's class or any of its parents.
Property Member(uintptr_t object, const std::string &name) {
    std::set<uintptr_t> seen;
    for (auto klass = Get<uintptr_t>(object + 0x10); klass && seen.size() < 128 && seen.insert(klass).second;
         klass = Get<uintptr_t>(klass + 0x40))
        for (auto &field : Fields(klass))
            if (field.name == name)
                return field;
    Fail("member_not_found:" + name);
}
std::string Utf8(const std::wstring &text) {
    if (text.empty())
        return {};
    auto size = WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr,
                                    nullptr);
    std::string result(size > 0 ? size : 0, '\0');
    if (size > 0)
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), result.data(), size, nullptr,
                            nullptr);
    return result;
}
// An engine FString (data, count including the terminator, capacity) as UTF-8.
std::string ReadEngineString(uintptr_t address) {
    auto chars = Get<uintptr_t>(address);
    auto count = Get<int>(address + 8), capacity = Get<int>(address + 12);
    if (count < 0 || count > 1024 || capacity < count)
        Fail("invalid_engine_string");
    if (count <= 1)
        return {};
    std::wstring value(static_cast<size_t>(count), L'\0');
    if (!chars || !Read(chars, value.data(), count * sizeof(wchar_t)) || value.back() != L'\0')
        Fail("invalid_engine_string");
    value.pop_back();
    return Utf8(value);
}
// Game thread: the controller of the connected player whose PlayerState holds this master account UID.
uintptr_t ControllerForAccount(const std::string &uid, uintptr_t *gameSessionOut) {
    auto mode = LiveGameMode(gameSessionOut);
    auto stateField = Member(mode, "GameState");
    if (stateField.type != "ObjectProperty" || stateField.size != 8)
        Fail("game_state_schema_mismatch");
    auto state = Get<uintptr_t>(mode + stateField.offset);
    if (!state)
        Fail("no_game_state");
    RequireClass(state, "GameStateBase");
    auto arrayField = Member(state, "PlayerArray");
    if (arrayField.type != "ArrayProperty" || arrayField.size != 16)
        Fail("player_array_schema_mismatch");
    auto players = Get<uintptr_t>(state + arrayField.offset);
    auto count = Get<int>(state + arrayField.offset + 8);
    if (count < 0 || count > 512 || (count && !players))
        Fail("player_array_invalid");
    for (int i = 0; i < count; ++i) {
        auto player = Get<uintptr_t>(players + 8 * i);
        if (!player)
            continue;
        RequireClass(player, "PlayerState");
        auto idField = Member(player, "MasterAccountId");
        if (idField.type != "StrProperty" || idField.size != 16)
            Fail("master_account_id_schema_mismatch");
        if (ReadEngineString(player + idField.offset) != uid)
            continue;
        // A player's PlayerState is owned by their PlayerController.
        auto ownerField = Member(player, "Owner");
        if (ownerField.type != "ObjectProperty" || ownerField.size != 8)
            Fail("owner_schema_mismatch");
        auto controller = Get<uintptr_t>(player + ownerField.offset);
        if (!controller)
            return 0;
        Ref(controller);
        RequireClass(controller, "ConanPlayerController");
        return controller;
    }
    return 0;
}

// ---------------------------------------------------------------------------------------------------------
// Windows' own SQLite (System32\winsqlite3.dll), so no SQLite has to be built in.
struct WinSqlite {
    HMODULE module{};
    int (*open)(const char *, void **, int, const char *){};
    int (*close)(void *){};
    int (*busyTimeout)(void *, int){};
    int (*exec)(void *, const char *, void *, void *, char **){};
    int (*prepare)(void *, const char *, int, void **, const char **){};
    int (*bindInt64)(void *, int, int64_t){};
    int (*bindText)(void *, int, const char *, int, void *){};
    int (*step)(void *){};
    int64_t (*columnInt64)(void *, int){};
    int (*finalize)(void *){};
    int (*changes)(void *){};
    const char *(*errmsg)(void *){};
} sqlite;
bool LoadWinSqlite() {
    if (sqlite.module)
        return true;
    auto module = LoadLibraryExW(L"winsqlite3.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
        return false;
    auto get = [&](auto &slot, const char *name) {
        slot = reinterpret_cast<std::remove_reference_t<decltype(slot)>>(
            reinterpret_cast<void *>(GetProcAddress(module, name)));
        return slot != nullptr;
    };
    if (!get(sqlite.open, "sqlite3_open_v2") || !get(sqlite.close, "sqlite3_close") ||
        !get(sqlite.busyTimeout, "sqlite3_busy_timeout") || !get(sqlite.exec, "sqlite3_exec") ||
        !get(sqlite.prepare, "sqlite3_prepare_v2") || !get(sqlite.bindInt64, "sqlite3_bind_int64") ||
        !get(sqlite.bindText, "sqlite3_bind_text") || !get(sqlite.step, "sqlite3_step") ||
        !get(sqlite.columnInt64, "sqlite3_column_int64") || !get(sqlite.finalize, "sqlite3_finalize") ||
        !get(sqlite.changes, "sqlite3_changes") || !get(sqlite.errmsg, "sqlite3_errmsg"))
        return false;
    sqlite.module = module;
    return true;
}
class SqliteDb {
  public:
    explicit SqliteDb(const std::filesystem::path &path) {
        if (!LoadWinSqlite())
            Fail("winsqlite3_unavailable");
        auto utf8 = Utf8(path.wstring());
        constexpr int readWrite = 0x2, noMutex = 0x8000;
        if (sqlite.open(utf8.c_str(), &db, readWrite | noMutex, nullptr) != 0) {
            std::string message = db ? sqlite.errmsg(db) : "no handle";
            Fail("database_open_failed:" + message);
        }
        sqlite.busyTimeout(db, 2000);
    }
    ~SqliteDb() {
        if (inTransaction)
            sqlite.exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
        if (db)
            sqlite.close(db);
    }
    SqliteDb(const SqliteDb &) = delete;
    SqliteDb &operator=(const SqliteDb &) = delete;
    void Exec(const char *sql) {
        if (sqlite.exec(db, sql, nullptr, nullptr, nullptr) != 0)
            Fail(std::string("sql_failed:") + sqlite.errmsg(db));
    }
    void Begin() {
        Exec("BEGIN IMMEDIATE");
        inTransaction = true;
    }
    void Commit() {
        Exec("COMMIT");
        inTransaction = false;
    }
    // One statement; binds are int64 or text, in order. Returns column 0 of the first row (0 if no row) and,
    // through changed, how many rows it changed.
    int64_t Run(const char *sql, const std::vector<std::variant<int64_t, std::string>> &binds, int *changed = nullptr) {
        void *statement{};
        if (sqlite.prepare(db, sql, -1, &statement, nullptr) != 0 || !statement)
            Fail(std::string("sql_prepare_failed:") + sqlite.errmsg(db));
        std::unique_ptr<void, int (*)(void *)> owned(statement, sqlite.finalize);
        for (int i = 0; i < static_cast<int>(binds.size()); ++i) {
            int status = std::holds_alternative<int64_t>(binds[i])
                             ? sqlite.bindInt64(statement, i + 1, std::get<int64_t>(binds[i]))
                             : sqlite.bindText(statement, i + 1, std::get<std::string>(binds[i]).c_str(), -1,
                                               reinterpret_cast<void *>(-1)); // SQLITE_TRANSIENT
            if (status != 0)
                Fail(std::string("sql_bind_failed:") + sqlite.errmsg(db));
        }
        int64_t value = 0;
        int status = sqlite.step(statement);
        if (status == 100) // SQLITE_ROW
            value = sqlite.columnInt64(statement, 0);
        else if (status != 101) // SQLITE_DONE
            Fail(std::string("sql_step_failed:") + sqlite.errmsg(db));
        if (changed)
            *changed = sqlite.changes(db);
        return value;
    }

  private:
    void *db{};
    bool inTransaction{};
};

// ---------------------------------------------------------------------------------------------------------
// The rescue. The decision function is (ctx, ids): ids = {int64 P (old account found by platform id); int64 M
// (account already holding the new master UID)}; ctx +0x08 is the platform id and +0x18 the UID, as FStrings.
// Stock: P == 0 or P == M, nothing to do; M == 0, swap P to the UID; otherwise delete P and every character on it.
using AccountDecideFn = void (*)(void *, int64_t *);
AccountDecideFn originalAccountDecide{};
uintptr_t accountDecideCode{};
std::filesystem::path database;
std::atomic<bool> rescueOff{false};
std::mutex kickMutex;
struct RescueKick {
    std::string uid;
    uint64_t firstAt{}, at{};
    bool noticed{};
};
std::deque<RescueKick> rescueKicks; // kickMutex
std::atomic<bool> rescueKicksPending{false};

// Deletes account M only if it is exactly the empty row the join path made: it holds the new UID and has no
// characters, and P exists with a different user. Returns P's character count. Throws on anything else.
int RemoveEmptyNewAccount(int64_t p, int64_t m, const std::string &uid) {
    SqliteDb db(database);
    db.Begin();
    if (db.Run("SELECT count(*) FROM account WHERE id = ?1 AND user = ?2", {m, uid}) != 1)
        Fail("new_account_not_found_with_uid");
    if (db.Run("SELECT count(*) FROM account WHERE id = ?1 AND user IS NOT ?2", {p, uid}) != 1)
        Fail("old_account_not_found");
    // characters.playerId is TEXT.
    auto mCharacters = db.Run("SELECT count(*) FROM characters WHERE playerId = ?1", {std::to_string(m)});
    if (mCharacters != 0)
        Fail("new_account_has_characters:" + std::to_string(mCharacters));
    auto pCharacters = db.Run("SELECT count(*) FROM characters WHERE playerId = ?1", {std::to_string(p)});
    int changed = 0;
    db.Run("DELETE FROM account WHERE id = ?1 AND user = ?2 AND NOT EXISTS "
           "(SELECT 1 FROM characters WHERE playerId = ?3)",
           {m, uid, std::to_string(m)}, &changed);
    if (changed != 1)
        Fail("new_account_delete_changed:" + std::to_string(changed));
    db.Commit();
    return static_cast<int>(pCharacters);
}
// Build 27317456 no longer deletes, but its lookup takes the newest row for the platform id, so in the race it
// finds the empty new row for both ids (P == M): the player lands on character creation and their characters stay
// hidden on the old row. This finds that old row: M has no characters, and exactly one other row for the same
// platform id with an old-style user ("A-..." or the platform id) and at least one character exists. M is then
// removed as above and the old row's id returned. 0 for an ordinary login (one read, no write). Throws when it
// looks stranded but something doesn't add up.
int64_t RemoveStrandedNewAccount(int64_t m, const std::string &uid, const std::string &platformId,
                                 int &oldCharacters) {
    if (platformId.empty())
        return 0;
    SqliteDb db(database);
    if (db.Run("SELECT count(*) FROM characters WHERE playerId = ?1", {std::to_string(m)}) != 0)
        return 0;
    const std::string oldRows = "FROM account WHERE platformId = ?1 AND id <> ?2 AND user IS NOT ?3 AND "
                                "(user LIKE 'A-%' OR user = ?1 OR user = 'PF' || ?1)";
    if (db.Run(("SELECT count(*) " + oldRows).c_str(), {platformId, m, uid}) == 0)
        return 0;
    db.Begin();
    if (db.Run(("SELECT count(*) " + oldRows).c_str(), {platformId, m, uid}) != 1)
        Fail("several_old_accounts");
    auto old = db.Run(("SELECT id " + oldRows).c_str(), {platformId, m, uid});
    oldCharacters = static_cast<int>(db.Run("SELECT count(*) FROM characters WHERE playerId = ?1", {std::to_string(old)}));
    if (oldCharacters == 0)
        return 0; // nothing to bring back; the destructor rolls back
    if (old > m)
        Fail("old_account_newer");
    if (db.Run("SELECT count(*) FROM account WHERE id = ?1 AND user = ?2", {m, uid}) != 1)
        Fail("new_account_not_found_with_uid");
    int changed = 0;
    db.Run("DELETE FROM account WHERE id = ?1 AND user = ?2 AND NOT EXISTS "
           "(SELECT 1 FROM characters WHERE playerId = ?3)",
           {m, uid, std::to_string(m)}, &changed);
    if (changed != 1)
        Fail("new_account_delete_changed:" + std::to_string(changed));
    db.Commit();
    return old;
}
void AccountDecideHook(void *ctx, int64_t *ids) {
    if (rescueOff || !ctx || !ids || ids[0] == 0 || ids[1] == 0)
        return originalAccountDecide(ctx, ids); // nothing to do, or the normal swap: untouched
    const bool stranded = ids[0] == ids[1];
    int64_t p = ids[0];
    const int64_t m = ids[1];
    std::string uid, platformId, problem;
    int pCharacters = -1;
    try {
        uid = ReadEngineString(reinterpret_cast<uintptr_t>(ctx) + 0x18);
        platformId = ReadEngineString(reinterpret_cast<uintptr_t>(ctx) + 0x08);
        if (uid.empty())
            Fail("no_uid");
        if (stranded) {
            p = RemoveStrandedNewAccount(m, uid, platformId, pCharacters);
            if (!p)
                return originalAccountDecide(ctx, ids); // an ordinary login of a converted account
        } else
            pCharacters = RemoveEmptyNewAccount(p, m, uid);
    } catch (const std::exception &e) {
        problem = e.what();
    } catch (...) {
        problem = "unknown_error";
    }
    if (stranded && !problem.empty()) {
        originalAccountDecide(ctx, ids); // nothing was changed; the game carries on as stock
        Write("Stranded login NOT rescued, nothing changed: new account " + std::to_string(m) + ", uid " + uid +
              ", platform " + platformId + ": " + problem + ". Left for an admin.");
        return;
    }
    if (problem.empty()) {
        // The game's own swap (UPDATE account SET user = <uid> WHERE id = P); its login continuation gets P.
        int64_t swap[2] = {p, 0};
        originalAccountDecide(ctx, swap);
        Write("Rescued: kept account " + std::to_string(p) + " (" + std::to_string(pCharacters) +
              " characters), removed the empty new account " + std::to_string(m) + ", uid " + uid + ", platform " +
              platformId);
        std::lock_guard<std::mutex> lock(kickMutex);
        auto now = GetTickCount64();
        rescueKicks.push_back({uid, now, now + 2000, false});
        rescueKicksPending = true;
        return;
    }
    // Never let the game delete P: run it as "no old account", so the player is left on M and nothing is deleted.
    int64_t keep[2] = {0, m};
    originalAccountDecide(ctx, keep);
    Write("Delete BLOCKED, nothing deleted: old account " + std::to_string(p) + ", new account " +
          std::to_string(m) + ", uid " + uid + ", platform " + platformId + ": " + problem +
          ". Both accounts are left for an admin.");
}
// Game thread. The player's session was set up on the removed account M before the rescue, so they are told
// why and then kicked; on rejoin the game finds the old account by the UID and loads their character.
void RescueKickTick() {
    auto now = GetTickCount64();
    std::lock_guard<std::mutex> lock(kickMutex);
    for (auto it = rescueKicks.begin(); it != rescueKicks.end();) {
        if (now < it->at) {
            ++it;
            continue;
        }
        bool done = false;
        try {
            uintptr_t gameSession = 0;
            auto controller = ControllerForAccount(it->uid, &gameSession);
            if (!controller) {
                if (now - it->firstAt > 60000) {
                    Write("Kick dropped: no player with uid " + it->uid + " after 60 s (they left; they're fine on rejoin)");
                    done = true;
                } else
                    it->at = now + 1000;
            } else if (!it->noticed) {
                it->noticed = true;
                it->at = now + 4000;
                SendMessageBox(controller, "Account updated",
                               "Your account was moved to the new server version and your characters are safe.\n\n"
                               "You will be disconnected in a few seconds. Please rejoin to load your character.");
            } else {
                auto kick = reinterpret_cast<KickPlayerFn>(Get<uintptr_t>(Get<uintptr_t>(gameSession) + sessionKickSlot));
                if (!InExecutableSection(reinterpret_cast<uintptr_t>(kick), true))
                    Fail("kick_outside_code");
                OwnedText reason("Your account was updated for the new server version. Please rejoin.");
                kick(reinterpret_cast<void *>(gameSession), reinterpret_cast<void *>(controller), reason.bytes.data());
                Write("Kick done: uid " + it->uid + " (they rejoin onto their old character)");
                done = true;
            }
        } catch (const std::exception &e) {
            if (now - it->firstAt > 60000) {
                Write("Kick dropped: uid " + it->uid + ": " + e.what() + ". Ask the player to rejoin.");
                done = true;
            } else
                it->at = now + 1000;
        }
        it = done ? rescueKicks.erase(it) : std::next(it);
    }
    rescueKicksPending = !rescueKicks.empty();
}
// ProcessEvent passes straight through; actor ticks on the game thread drive the kicks.
void EventHook(void *object, void *function, void *parameters) {
    thread_local int depth = 0;
    ++depth;
    originalEvent(object, function, parameters);
    --depth;
    if (!depth && function && rescueKicksPending && GetCurrentThreadId() == gameThreadId &&
        *reinterpret_cast<const uint32_t *>(reinterpret_cast<uintptr_t>(function) + 0x18) == receiveTickName &&
        OnGameThread())
        RescueKickTick();
}
// Every function whose static log record points at this UTF-16 text, as unwind entry starts.
std::set<uintptr_t> FunctionsLogging(const std::wstring &text) {
    std::vector<unsigned char> pattern(reinterpret_cast<const unsigned char *>(text.c_str()),
                                       reinterpret_cast<const unsigned char *>(text.c_str()) +
                                           (text.size() + 1) * sizeof(wchar_t));
    std::set<uintptr_t> functions;
    for (auto string : FindInSections(pattern, false)) {
        std::vector<unsigned char> pointer(8);
        memcpy(pointer.data(), &string, 8);
        for (auto record : FindInSections(pointer, false))
            for (auto lea : LeaRcxTo(record)) {
                DWORD64 base{};
                if (auto entry = RtlLookupFunctionEntry(lea, &base, nullptr); entry && base == engine.imageBase)
                    functions.insert(base + entry->BeginAddress);
            }
    }
    return functions;
}
// The decision function is found from both of its log lines, then every part of it the hook relies on is checked.
void FindAccountDecision() {
    auto deleting = FunctionsLogging(L"Deleting broken account: %s dbId: %d");
    auto swapping = FunctionsLogging(L"Account swap from %s to %s dbId: %d");
    if (deleting.size() != 1 || swapping.size() != 1)
        Fail("decision_function_matches:" + std::to_string(deleting.size()) + "/" + std::to_string(swapping.size()));
    if (*deleting.begin() != *swapping.begin())
        Fail("log_lines_in_different_functions");
    auto function = *deleting.begin();
    auto code = FunctionCode(function);
    auto count = [&](std::initializer_list<int> pattern) {
        int found = 0;
        for (size_t i = 0; i + pattern.size() <= code.size(); ++i) {
            size_t j = 0;
            for (auto b : pattern) {
                if (b >= 0 && code[i + j] != b)
                    break;
                ++j;
            }
            found += j == pattern.size();
        }
        return found;
    };
    // mov [rsp+18h],rbx; push rbp/rsi/rdi/r12-r15; lea rbp,[rsp-140h]; sub rsp,240h
    if (!CodeMatches(function, {0x48, 0x89, 0x5c, 0x24, 0x18, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56,
                                0x41, 0x57, 0x48, 0x8d, 0xac, 0x24, -1, -1, -1, -1, 0x48, 0x81, 0xec}))
        Fail("decision_prologue_mismatch");
    // 27294868: mov rax,[rdx] (P); lea r13,[rdx+8] (&M); test rax,rax; jz out; cmp rax,[r13]; jz out
    // 27317456: mov rcx,[rdx] (P); test rcx,rcx; jz out; mov rax,[rdx+8] (M); cmp rcx,rax; jz out
    if (count({0x48, 0x8b, 0x02, 0x4c, 0x8d, 0x6a, 0x08, 0x48, 0x85, 0xc0, 0x0f, 0x84, -1, -1, -1, -1, 0x49, 0x3b,
               0x45, 0x00, 0x0f, 0x84}) +
            count({0x48, 0x8b, 0x0a, 0x48, 0x85, 0xc9, 0x0f, 0x84, -1, -1, -1, -1, 0x48, 0x8b, 0x42, 0x08, 0x48, 0x3b,
                   0xc8, 0x0f, 0x84}) !=
        1)
        Fail("decision_entry_checks_mismatch");
    // 27294868: cmp qword [r13],0; jz swap. 27317456: cmp qword [r12+8],0; jz swap
    if (count({0x49, 0x83, 0x7d, 0x00, 0x00, 0x0f, 0x84}) + count({0x49, 0x83, 0x7c, 0x24, 0x08, 0x00, 0x0f, 0x84}) !=
        1)
        Fail("decision_swap_check_mismatch");
    // The log lines read the UID (FString count at ctx+0x20) and the platform id (count at ctx+0x10) via r14 = ctx.
    if (count({0x41, 0x83, 0x7e, 0x20, 0x00}) < 1 || count({0x41, 0x83, 0x7e, 0x10, 0x00}) < 1)
        Fail("decision_context_reads_mismatch");
    accountDecideCode = function;
}
// The game database: AccountRescueFix.database beside the DLL (one line, a full path) if present, otherwise
// ConanSandbox\Saved\game_0.db, otherwise game.db.
std::filesystem::path FindDatabase() {
    auto overrideFile = directory / L"AccountRescueFix.database";
    if (GetFileAttributesW(overrideFile.c_str()) != INVALID_FILE_ATTRIBUTES) {
        std::ifstream in(overrideFile);
        std::string line;
        std::getline(in, line);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '"'))
            line.pop_back();
        while (!line.empty() && (line.front() == ' ' || line.front() == '"'))
            line.erase(line.begin());
        auto wide = std::filesystem::u8path(line);
        if (GetFileAttributesW(wide.c_str()) == INVALID_FILE_ATTRIBUTES)
            Fail("database_in_AccountRescueFix.database_not_found:" + line);
        return wide;
    }
    auto saved = directory.parent_path().parent_path() / L"Saved";
    for (auto name : {L"game_0.db", L"game.db"})
        if (GetFileAttributesW((saved / name).c_str()) != INVALID_FILE_ATTRIBUTES)
            return saved / name;
    Fail("database_not_found_in:" + Utf8(saved.wstring()));
}

DWORD WINAPI Run(void *) {
    try {
        directory = ModuleDirectory(self);
        Write("AccountRescueFix starting");
        if (FileExists(L"AccountRescueFix.disabled")) {
            Write("AccountRescueFix.disabled found: fix off, server runs unchanged");
            return 0;
        }
        auto hash = HashExecutable();
        if (std::find(approvedExecutables.begin(), approvedExecutables.end(), hash) == approvedExecutables.end()) {
            Write("Server executable is not Steam build 27294868 or 27317456 (SHA-256 " + hash +
                  "): fix off, server runs unchanged");
            return 0;
        }
        database = FindDatabase();
        if (!LoadWinSqlite())
            Fail("winsqlite3_unavailable");
        // Let the engine set up its object registry. Players can't join for minutes yet.
        Sleep(30000);
        DiscoverEngine();
        DiscoverGameThread();
        IndexClasses();
        FindAccountDecision();
        rescueOff = FileExists(L"AccountRescueFix.off");
        auto status = MH_Initialize();
        if (status != MH_OK)
            Fail("minhook_initialize:" + std::to_string(status));
        if (MH_CreateHook(reinterpret_cast<void *>(accountDecideCode), reinterpret_cast<void *>(&AccountDecideHook),
                          reinterpret_cast<void **>(&originalAccountDecide)) != MH_OK ||
            MH_EnableHook(reinterpret_cast<void *>(accountDecideCode)) != MH_OK)
            Fail("decision_hook_failed");
        Write("Fix armed: a player joining before VerifyIdentity can no longer lose their account (decision function " +
              Hex(accountDecideCode - engine.imageBase) + ", database " + Utf8(database.wstring()) + ")" +
              (rescueOff ? ". AccountRescueFix.off is present, so it's switched off for now" : ""));
        try {
            FindKickPath();
            receiveTickName = Get<uint32_t>(FindFunction(Class("Actor"), "ReceiveTick").address + 0x18);
            if (MH_CreateHook(reinterpret_cast<void *>(engine.processEvent), reinterpret_cast<void *>(&EventHook),
                              reinterpret_cast<void **>(&originalEvent)) != MH_OK ||
                MH_EnableHook(reinterpret_cast<void *>(engine.processEvent)) != MH_OK) {
                originalEvent = nullptr;
                Fail("process_event_hook_failed");
            }
            Write("Kick armed: a rescued player is told why, then kicked so they rejoin onto their character");
        } catch (const std::exception &e) {
            receiveTickName = 0;
            Write(std::string("Kick off (the rescue still works; a rescued player has to rejoin by themselves): ") +
                  e.what());
        }
        for (uint64_t tick = 0;; ++tick) {
            Sleep(250);
            rescueOff = FileExists(L"AccountRescueFix.off");
            if (receiveTickName && tick % 40 == 20)
                try {
                    RefreshInstance();
                } catch (...) {
                }
        }
    } catch (const std::exception &e) {
        Write(std::string("Fix off, server runs unchanged: ") + e.what());
    } catch (...) {
        Write("Fix off, server runs unchanged: unexpected failure");
    }
    return 0;
}
} // namespace


// ---------------------------------------------------------------------------------------------------------
// winmm.dll proxy. DllMain only records our handle; the patch starts on the first forwarded call.
static INIT_ONCE systemOnce = INIT_ONCE_STATIC_INIT;
static INIT_ONCE patchOnce = INIT_ONCE_STATIC_INIT;
static HMODULE systemWinmm;
static decltype(&timeGetTime) realTimeGetTime;
static decltype(&timeBeginPeriod) realTimeBeginPeriod;
static decltype(&timeEndPeriod) realTimeEndPeriod;

static BOOL CALLBACK ResolveSystem(PINIT_ONCE, PVOID, PVOID *) {
    wchar_t path[32768]{};
    auto n = GetSystemDirectoryW(path, ARRAYSIZE(path));
    if (!n || n >= ARRAYSIZE(path) - 11)
        return FALSE;
    wcscat_s(path, L"\\winmm.dll");
    auto module = LoadLibraryExW(path, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module)
        return FALSE;
    systemWinmm = module;
    realTimeGetTime = reinterpret_cast<decltype(realTimeGetTime)>(GetProcAddress(module, "timeGetTime"));
    realTimeBeginPeriod = reinterpret_cast<decltype(realTimeBeginPeriod)>(GetProcAddress(module, "timeBeginPeriod"));
    realTimeEndPeriod = reinterpret_cast<decltype(realTimeEndPeriod)>(GetProcAddress(module, "timeEndPeriod"));
    return realTimeGetTime && realTimeBeginPeriod && realTimeEndPeriod;
}
static BOOL CALLBACK QueuePatch(PINIT_ONCE, PVOID, PVOID *) {
    // No wait: safe even if the caller is another module's initialization routine.
    auto thread = CreateThread(nullptr, 0, Run, nullptr, 0, nullptr);
    if (!thread)
        return FALSE;
    CloseHandle(thread);
    return TRUE;
}
static void EnsureReady() {
    if (!InitOnceExecuteOnce(&systemOnce, ResolveSystem, nullptr, nullptr))
        RaiseFailFastException(nullptr, nullptr, 0); // cannot emulate a missing Windows timer
    InitOnceExecuteOnce(&patchOnce, QueuePatch, nullptr, nullptr);
}
extern "C" DWORD WINAPI ProxyTimeGetTime() {
    EnsureReady();
    return realTimeGetTime();
}
extern "C" MMRESULT WINAPI ProxyTimeBeginPeriod(UINT period) {
    EnsureReady();
    return realTimeBeginPeriod(period);
}
extern "C" MMRESULT WINAPI ProxyTimeEndPeriod(UINT period) {
    EnsureReady();
    return realTimeEndPeriod(period);
}
#define FORWARD(name, signature, arguments)                                                                            \
    extern "C" MMRESULT WINAPI Proxy_##name signature {                                                                \
        EnsureReady();                                                                                                 \
        static auto fn = reinterpret_cast<decltype(&name)>(GetProcAddress(systemWinmm, #name));                        \
        if (!fn)                                                                                                       \
            RaiseFailFastException(nullptr, nullptr, 0);                                                               \
        return fn arguments;                                                                                           \
    }
FORWARD(waveOutGetDevCapsW, (UINT_PTR a, LPWAVEOUTCAPSW b, UINT c), (a, b, c))
FORWARD(mixerSetControlDetails, (HMIXEROBJ a, LPMIXERCONTROLDETAILS b, DWORD c), (a, b, c))
FORWARD(mixerGetControlDetailsA, (HMIXEROBJ a, LPMIXERCONTROLDETAILS b, DWORD c), (a, b, c))
FORWARD(mixerGetLineControlsA, (HMIXEROBJ a, LPMIXERLINECONTROLSA b, DWORD c), (a, b, c))
FORWARD(mixerGetID, (HMIXEROBJ a, LPUINT b, DWORD c), (a, b, c))
FORWARD(mixerGetLineInfoA, (HMIXEROBJ a, LPMIXERLINEA b, DWORD c), (a, b, c))
FORWARD(mixerClose, (HMIXER a), (a))
FORWARD(mixerOpen, (LPHMIXER a, UINT b, DWORD_PTR c, DWORD_PTR d, DWORD e), (a, b, c, d, e))
FORWARD(mixerGetDevCapsA, (UINT_PTR a, LPMIXERCAPSA b, UINT c), (a, b, c))
FORWARD(waveInMessage, (HWAVEIN a, UINT b, DWORD_PTR c, DWORD_PTR d), (a, b, c, d))
FORWARD(waveInClose, (HWAVEIN a), (a))
FORWARD(waveInOpen, (LPHWAVEIN a, UINT b, LPCWAVEFORMATEX c, DWORD_PTR d, DWORD_PTR e, DWORD f), (a, b, c, d, e, f))
FORWARD(waveOutMessage, (HWAVEOUT a, UINT b, DWORD_PTR c, DWORD_PTR d), (a, b, c, d))
FORWARD(waveOutClose, (HWAVEOUT a), (a))
FORWARD(waveOutOpen, (LPHWAVEOUT a, UINT b, LPCWAVEFORMATEX c, DWORD_PTR d, DWORD_PTR e, DWORD f), (a, b, c, d, e, f))
FORWARD(timeKillEvent, (UINT a), (a))
FORWARD(timeSetEvent, (UINT a, UINT b, LPTIMECALLBACK c, DWORD_PTR d, UINT e), (a, b, c, d, e))
#undef FORWARD
BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH)
        self = module;
    return TRUE;
}
