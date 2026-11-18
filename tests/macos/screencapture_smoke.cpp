// Smoke test of the macOS ScreenCapture component. Loads the built dylib through the 1C Native API as the
// platform does, shows a window of its own (smoke_window.mm) and calls CaptureWindow with the cases the toolkit
// uses: full window with grid and a highlight rectangle, a scaled region, and the error answers. PNG snapshots
// are written to <out dir> for a look at the drawing.
//
// Usage: screencapture_smoke <ScreenCapture.dylib> <out dir>; exit code 1 on any failed check.

#include "AddInDefBase.h"
#include "ComponentBase.h"
#include "IMemoryManager.h"

#include <dlfcn.h>
#include <sys/stat.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

extern "C" void ShowTestWindow();
extern "C" void PumpEvents(double seconds);

namespace {

int g_failures = 0;

bool Check(bool ok, const std::string& what) {
    std::printf("%s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    if (!ok) ++g_failures;
    return ok;
}

std::vector<WCHAR_T> Wide(const char16_t* s) {
    std::vector<WCHAR_T> out;
    while (*s) out.push_back(static_cast<WCHAR_T>(*s++));
    out.push_back(0);
    return out;
}

std::string Narrow(const WCHAR_T* s, size_t len) {
    std::string out;
    for (size_t i = 0; s && i < len; ++i) out += s[i] < 128 ? static_cast<char>(s[i]) : '?';
    return out;
}

std::string Narrow(const WCHAR_T* s) {
    size_t len = 0;
    while (s && s[len]) ++len;
    return Narrow(s, len);
}

class Memory : public IMemoryManager {
public:
    bool ADDIN_API AllocMemory(void** memory, unsigned long size) override {
        *memory = std::calloc(1, size);
        return *memory != nullptr;
    }
    void ADDIN_API FreeMemory(void** memory) override {
        std::free(*memory);
        *memory = nullptr;
    }
};

// The platform side: only AddError matters to ScreenCapture
class Host : public IAddInDefBase {
public:
    std::string error;
    bool ADDIN_API AddError(unsigned short, const WCHAR_T* source, const WCHAR_T* descr, long) override {
        error = Narrow(source) + ": " + Narrow(descr);
        return true;
    }
    bool ADDIN_API Read(WCHAR_T*, tVariant*, long*, WCHAR_T**) override { return false; }
    bool ADDIN_API Write(WCHAR_T*, tVariant*) override { return false; }
    bool ADDIN_API RegisterProfileAs(WCHAR_T*) override { return false; }
    bool ADDIN_API SetEventBufferDepth(long) override { return false; }
    long ADDIN_API GetEventBufferDepth() override { return 0; }
    bool ADDIN_API ExternalEvent(WCHAR_T*, WCHAR_T*, WCHAR_T*) override { return false; }
    void ADDIN_API CleanEventBuffer() override {}
    bool ADDIN_API SetStatusLine(WCHAR_T*) override { return false; }
    void ADDIN_API ResetStatusLine() override {}
};

struct Call {
    int scale;
    bool grid;
    int regionX, regionY, regionW, regionH;
    std::u16string rects;
};

std::string Capture(IComponentBase* component, long method, Memory& memory, Host& host, const Call& call) {
    host.error.clear();
    tVariant params[7];
    std::memset(params, 0, sizeof params);
    TV_VT(&params[0]) = VTYPE_I4;
    TV_I4(&params[0]) = call.scale;
    TV_VT(&params[1]) = VTYPE_BOOL;
    TV_BOOL(&params[1]) = call.grid;
    const int region[4] = {call.regionX, call.regionY, call.regionW, call.regionH};
    for (int i = 0; i < 4; ++i) {
        TV_VT(&params[2 + i]) = VTYPE_I4;
        TV_I4(&params[2 + i]) = region[i];
    }
    std::vector<WCHAR_T> rects = Wide(call.rects.c_str());
    TV_VT(&params[6]) = VTYPE_PWSTR;
    params[6].pwstrVal = rects.data();
    params[6].wstrLen = static_cast<uint32_t>(rects.size() - 1);
    tVariant result;
    std::memset(&result, 0, sizeof result);
    if (!component->CallAsFunc(method, &result, params, 7)) return "<false: " + host.error + ">";
    std::string answer = Narrow(result.pwstrVal, result.wstrLen);
    memory.FreeMemory(reinterpret_cast<void**>(&result.pwstrVal));
    return answer;
}

std::vector<std::string> Split(const std::string& s, char separator) {
    std::vector<std::string> parts(1);
    for (char c : s) {
        if (c == separator) parts.emplace_back();
        else parts.back() += c;
    }
    return parts;
}

std::vector<uint8_t> Base64Decode(const std::string& text) {
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    uint32_t buffer = 0;
    int bits = 0;
    for (char c : text) {
        const int v = value(c);
        if (v < 0) continue;
        buffer = (buffer << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFF));
        }
    }
    return out;
}

uint32_t BigEndian(const std::vector<uint8_t>& data, size_t offset) {
    return (uint32_t(data[offset]) << 24) | (uint32_t(data[offset + 1]) << 16) | (uint32_t(data[offset + 2]) << 8) |
           uint32_t(data[offset + 3]);
}

// "left|top|width|height[|gridX|gridY]|<base64 PNG>": checks the fields and the PNG size, saves the PNG
void CheckImage(const std::string& answer, bool grid, int width, int height, int pngWidth, int pngHeight,
                const std::string& file, const std::string& name) {
    const auto parts = Split(answer, '|');
    const size_t fields = grid ? 7 : 5;
    if (!Check(parts.size() == fields,
               name + ": answer has " + std::to_string(parts.size()) + " fields: " + answer.substr(0, 120))) {
        return;
    }
    std::printf("     %s: left %s top %s width %s height %s%s\n", name.c_str(), parts[0].c_str(), parts[1].c_str(),
                parts[2].c_str(), parts[3].c_str(),
                grid ? (" gridX " + parts[4] + " gridY " + parts[5]).c_str() : "");
    Check(std::stoi(parts[2]) == width && std::stoi(parts[3]) >= height,
          name + ": captured size " + parts[2] + "x" + parts[3]);
    const auto png = Base64Decode(parts.back());
    const bool isPng = png.size() > 24 && std::memcmp(png.data(), "\x89PNG\r\n\x1a\n", 8) == 0;
    Check(isPng, name + ": PNG signature, " + std::to_string(png.size()) + " bytes");
    if (!isPng) return;
    Check(int(BigEndian(png, 16)) == pngWidth && int(BigEndian(png, 20)) >= pngHeight,
          name + ": PNG " + std::to_string(BigEndian(png, 16)) + "x" + std::to_string(BigEndian(png, 20)));
    std::ofstream(file, std::ios::binary).write(reinterpret_cast<const char*>(png.data()), png.size());
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <ScreenCapture.dylib> <out dir>\n", argv[0]);
        return 2;
    }
    const std::string out = argv[2];
    mkdir(out.c_str(), 0755);
    void* library = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        std::fprintf(stderr, "dlopen: %s\n", dlerror());
        return 1;
    }
    auto classNames = reinterpret_cast<const WCHAR_T* (*)()>(dlsym(library, "GetClassNames"));
    auto classObject = reinterpret_cast<long (*)(const WCHAR_T*, IComponentBase**)>(dlsym(library, "GetClassObject"));
    if (!classNames || !classObject) {
        std::fprintf(stderr, "no Native API entry points\n");
        return 1;
    }
    IComponentBase* component = nullptr;
    Check(classObject(classNames(), &component) && component, "GetClassObject(" + Narrow(classNames()) + ")");
    if (!component) return 1;
    Memory memory;
    Host host;
    component->setMemManager(&memory);
    Check(component->Init(&host), "Init");
    const long method = component->FindMethod(Wide(u"CaptureWindow").data());
    Check(method >= 0, "FindMethod(CaptureWindow)");
    Check(component->FindMethod(Wide(u"ЗахватитьОкно").data()) == method, "FindMethod(ЗахватитьОкно)");
    if (method < 0) return 1;

    Check(Capture(component, method, memory, host, {100, false, -1, -1, -1, -1, u""}).empty() && host.error.empty(),
          "no window yet: empty answer");

    ShowTestWindow();
    std::string answer = Capture(component, method, memory, host, {100, true, -1, -1, -1, -1, u"20,40,200,60"});
    Check(host.error.empty(), "full window: no AddError " + host.error);
    CheckImage(answer, true, 640, 400, 640, 400, out + "/full_grid.png", "full window, grid, highlight");

    answer = Capture(component, method, memory, host, {50, false, 0, 0, 320, 200, u""});
    CheckImage(answer, false, 320, 200, 160, 100, out + "/region_half.png", "region 320x200 at 50%");

    answer = Capture(component, method, memory, host, {100, true, 100, 50, 300, 200, u"150,100,80,40"});
    CheckImage(answer, true, 300, 200, 300, 200, out + "/region_grid.png", "region with grid and highlight");

    answer = Capture(component, method, memory, host, {100, false, 600, 0, 100, 100, u""});
    Check(answer == "ERROR:region_oob", "region outside the window: " + answer.substr(0, 60));
    answer = Capture(component, method, memory, host, {100, false, -1, -1, -1, -1, u"0,0,50,50;10,10,50,50"});
    Check(answer == "ERROR:highlight_fmt", "overlapping highlights: " + answer.substr(0, 60));
    answer = Capture(component, method, memory, host, {100, false, 0, 0, 100, 100, u"200,200,10,10"});
    Check(answer == "ERROR:highlight_oob:1", "highlight outside the region: " + answer.substr(0, 60));

    component->Done();
    std::printf("%d failed check(s)\n", g_failures);
    return g_failures ? 1 : 0;
}
