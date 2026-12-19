/* Independent WebView2 rendering probe built with Microsoft's public Win32 SDK.
 *
 * Tests local, inline HTML and JavaScript with no external network navigation.
 * Captures the visible WebView into a PNG in the current working directory.
 * A separate, strict Python validator verifies PNG pixels, not merely file
 * existence. Never use this screenshot to capture user/application content.
 */
#ifdef SWCOMPAT_MFC_HOST
#include <afxwin.h>
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif
#include <objbase.h>
#include <wrl.h>
#include <wincrypt.h>
#include <WebView2.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cwchar>
#include <string>
#include <vector>
#include <memory>
#include "synthetic_local_assets.h"

#ifdef SWCOMPAT_MFC_HOST
// Console MFC host for the synthetic WebView2 comparison only.
static CWinApp swcompat_mfc_app;
#include "mfc_host_window.h"
#include "synthetic_browser_shape.h"
#endif

using Microsoft::WRL::Callback;
using Microsoft::WRL::ComPtr;

using CreateEnvironment = HRESULT(STDAPICALLTYPE *)(
    PCWSTR, PCWSTR, ICoreWebView2EnvironmentOptions *,
    ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler *);

struct Result {
    bool environment_done = false;
    bool controller_done = false;
    bool navigation_done = false;
    bool script_done = false;
    bool preview_done = false;
    bool cdp_done = false;
    HRESULT environment_hr = E_UNEXPECTED;
    HRESULT controller_hr = E_UNEXPECTED;
    HRESULT navigation_hr = E_UNEXPECTED;
    HRESULT script_hr = E_UNEXPECTED;
    HRESULT preview_hr = E_UNEXPECTED;
    HRESULT cdp_hr = E_UNEXPECTED;
    std::wstring cdp_reply;
    bool dom_ok = false;
    ComPtr<ICoreWebView2Environment> environment;
    ComPtr<ICoreWebView2Controller> controller;
    ComPtr<ICoreWebView2> webview;
};

static LRESULT CALLBACK wndproc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CLOSE) { DestroyWindow(w); return 0; }
    if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(w, msg, wp, lp);
}

static void pump_once() {
    MSG msg = {};
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
        if (msg.message != WM_QUIT) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

static bool wait_for(const bool &done, DWORD timeout_ms) {
    DWORD started = GetTickCount();
    while (!done && GetTickCount() - started < timeout_ms) {
        pump_once();
        Sleep(10);
    }
    return done;
}

static void pump_for(DWORD duration_ms) {
    DWORD started = GetTickCount();
    while (GetTickCount() - started < duration_ms) {
        pump_once();
        Sleep(10);
    }
}

static int fail(const char *stage, HRESULT code) {
    std::printf("SWCOMPAT_WV2_RENDER_STAGE=%s\n", stage);
    std::printf("SWCOMPAT_WV2_RENDER_HRESULT=0x%08lX\n",
                static_cast<unsigned long>(static_cast<DWORD>(code)));
    puts("SWCOMPAT_WV2_RENDER_PROBE=FAIL");
    std::fflush(stdout);
    return 1;
}

static bool save_preview(IStream *stream) {
    STATSTG stat = {};
    if (FAILED(stream->Stat(&stat, STATFLAG_NONAME)) ||
        stat.cbSize.QuadPart < 64 || stat.cbSize.QuadPart > 16 * 1024 * 1024) {
        return false;
    }
    LARGE_INTEGER zero = {};
    if (FAILED(stream->Seek(zero, STREAM_SEEK_SET, nullptr))) return false;
    HANDLE file = CreateFileW(L"swcompat-webview2-preview.png", GENERIC_WRITE, 0,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    unsigned char buffer[65536];
    ULONGLONG remaining = static_cast<ULONGLONG>(stat.cbSize.QuadPart);
    bool good = true;
    while (remaining != 0) {
        ULONG request = remaining > sizeof(buffer) ? sizeof(buffer) :
                        static_cast<ULONG>(remaining);
        ULONG read = 0;
        if (FAILED(stream->Read(buffer, request, &read)) || read != request) {
            good = false;
            break;
        }
        DWORD written = 0;
        if (!WriteFile(file, buffer, read, &written, nullptr) || written != read) {
            good = false;
            break;
        }
        remaining -= read;
    }
    if (!CloseHandle(file)) good = false;
    if (!good) DeleteFileW(L"swcompat-webview2-preview.png");
    return good;
}

/* The Chromium DevTools protocol returns a JSON object containing base64 PNG.
 * Parse only its fixed "data" string, reject unexpectedly sized responses,
 * and decode using Windows Crypt32. This is not an external-browser download.
 */
static bool save_cdp_preview(const std::wstring &reply) {
    if (reply.size() > 24 * 1024 * 1024) return false;
    size_t at = reply.find(L"\"data\"");
    if (at == std::wstring::npos) return false;
    at = reply.find(L':', at + 6);
    if (at == std::wstring::npos) return false;
    ++at;
    while (at < reply.size() && (reply[at] == L' ' || reply[at] == L'\t')) ++at;
    if (at >= reply.size() || reply[at] != L'"') return false;
    size_t begin = ++at;
    while (at < reply.size() &&
           ((reply[at] >= L'A' && reply[at] <= L'Z') ||
            (reply[at] >= L'a' && reply[at] <= L'z') ||
            (reply[at] >= L'0' && reply[at] <= L'9') ||
            reply[at] == L'+' || reply[at] == L'/' || reply[at] == L'=')) {
        ++at;
    }
    if (at >= reply.size() || reply[at] != L'"' || at - begin < 64) return false;
    std::wstring encoded = reply.substr(begin, at - begin);
    DWORD size = 0;
    if (!CryptStringToBinaryW(encoded.c_str(), static_cast<DWORD>(encoded.size()),
                              CRYPT_STRING_BASE64, nullptr, &size, nullptr, nullptr) ||
        size < 64 || size > 16 * 1024 * 1024) return false;
    std::vector<BYTE> bytes(size);
    if (!CryptStringToBinaryW(encoded.c_str(), static_cast<DWORD>(encoded.size()),
                              CRYPT_STRING_BASE64, bytes.data(), &size, nullptr, nullptr)) return false;
    const unsigned char signature[] = {137, 80, 78, 71, 13, 10, 26, 10};
    if (size < sizeof(signature) ||
        std::memcmp(bytes.data(), signature, sizeof(signature)) != 0) return false;
    HANDLE out = CreateFileW(L"swcompat-webview2-preview.png", GENERIC_WRITE, 0,
                              nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (out == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = WriteFile(out, bytes.data(), size, &written, nullptr) && written == size;
    if (!CloseHandle(out)) ok = false;
    if (!ok) DeleteFileW(L"swcompat-webview2-preview.png");
    return ok;
}


/* Two independent GDI readbacks, not WebView2 screenshot APIs.
 *
 * GetDC(window) reads the HWND client area; GetDC(NULL) reads the desktop
 * at the HWND's translated client coordinates. Chromium's composited
 * surface may be invisible to one or both interfaces. Record each answer
 * independently and never treat a BitBlt return value alone as pixel proof.
 *
 * Only the known synthetic page is ever sampled. No image is saved.
 */
static bool colors_match(BYTE *pixel, BYTE r, BYTE g, BYTE b) {
    return abs(static_cast<int>(pixel[2]) - r) <= 20 &&
           abs(static_cast<int>(pixel[1]) - g) <= 20 &&
           abs(static_cast<int>(pixel[0]) - b) <= 20;
}

static const char *gdi_sample(HDC source, int left, int top) {
    if (!source) return "API_FAILED";
    const int w = 480, h = 320;
    HDC buffer = CreateCompatibleDC(source);
    if (!buffer) return "API_FAILED";
    BITMAPINFO info = {};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = w;
    info.bmiHeader.biHeight = -h;  // Top-down 32-bit BGRA.
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void *bits = nullptr;
    HBITMAP bitmap = CreateDIBSection(buffer, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bitmap || !bits) {
        if (bitmap) DeleteObject(bitmap);
        DeleteDC(buffer);
        return "API_FAILED";
    }
    HGDIOBJ previous = SelectObject(buffer, bitmap);
    bool copied = previous && previous != HGDI_ERROR &&
                  BitBlt(buffer, 0, 0, w, h, source, left, top, SRCCOPY | CAPTUREBLT);
    bool matching = false;
    if (copied) {
        BYTE *data = static_cast<BYTE *>(bits);
        BYTE *background = data + ((h / 10) * w + (w / 10)) * 4;
        BYTE *foreground = data + ((h / 2) * w + (w / 2)) * 4;
        matching = colors_match(background, 19, 83, 147) &&
                   colors_match(foreground, 29, 205, 91);
    }
    if (previous && previous != HGDI_ERROR) SelectObject(buffer, previous);
    DeleteObject(bitmap);
    DeleteDC(buffer);
    return !copied ? "API_FAILED" : (matching ? "PIXELS_MATCH" : "NO_MATCH");
}

static void capture_gdi_diagnostic(HWND window) {
    HDC client = GetDC(window);
    const char *client_result = gdi_sample(client, 0, 0);
    if (client) ReleaseDC(window, client);

    POINT origin = {0, 0};
    const char *desktop_result = "API_FAILED";
    if (ClientToScreen(window, &origin)) {
        HDC desktop = GetDC(nullptr);
        desktop_result = gdi_sample(desktop, origin.x, origin.y);
        if (desktop) ReleaseDC(nullptr, desktop);
    }
    puts("SWCOMPAT_WV2_GDI_SCHEMA=1");
    puts("SWCOMPAT_WV2_GDI_DOM=PASS");
    printf("SWCOMPAT_WV2_GDI_CLIENT=%s\n", client_result);
    printf("SWCOMPAT_WV2_GDI_DESKTOP=%s\n", desktop_result);
    puts("SWCOMPAT_WV2_GDI_PROBE=COMPLETE");
    fflush(stdout);
}

/* An independent browser-internal Canvas 2D check. It uses ExecuteScript
 * and reads pixels from the Canvas backing store, not the native window,
 * compositor, GetDC, CapturePreview, or Chromium DevTools screenshot APIs.
 */
static HRESULT verify_script_result(ICoreWebView2 *webview, LPCWSTR script,
                                    LPCWSTR expected_json) {
    struct Completion {
        bool done = false;
        HRESULT status = E_UNEXPECTED;
        bool matched = false;
    };
    auto state = std::make_shared<Completion>();
    std::wstring expected(expected_json);
    auto callback = Callback<ICoreWebView2ExecuteScriptCompletedHandler>(
        [state, expected](HRESULT code, LPCWSTR json) -> HRESULT {
            state->status = code;
            state->matched = SUCCEEDED(code) && json && wcscmp(json, expected.c_str()) == 0;
            state->done = true;
            return S_OK;
        });
    HRESULT request = webview->ExecuteScript(script, callback.Get());
    if (FAILED(request)) return request;
    if (!wait_for(state->done, 20000)) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
    if (FAILED(state->status)) return state->status;
    return state->matched ? S_OK : E_FAIL;
}

static HRESULT verify_canvas_2d(ICoreWebView2 *webview, bool cpu_readback=false) {
    std::wstring script =
        L"(() => {"
        L"const c = document.createElement('canvas');"
        L"c.width=64; c.height=48;"
        L"const x = c.getContext('2d');"
        L"if (!x) return 'SWCOMPAT_CANVAS_NO_CONTEXT';"
        L"x.fillStyle='rgb(19,83,147)'; x.fillRect(0,0,64,48);"
        L"x.fillStyle='rgb(29,205,91)'; x.fillRect(16,12,32,24);"
        L"const b = x.getImageData(6,5,1,1).data;"
        L"const f = x.getImageData(32,24,1,1).data;"
        L"const eq = (p,r,g,bl) => p[0]===r && p[1]===g && "
        L"p[2]===bl && p[3]===255;"
        L"window.__swcompatCanvas = c;"
        L"return eq(b,19,83,147) && eq(f,29,205,91)"
        L" ? 'SWCOMPAT_CANVAS_PIXELS_OK' : 'SWCOMPAT_CANVAS_PIXELS_BAD';"
        L"})()";
    if(cpu_readback){
        const std::wstring needle=L"getContext('2d')";
        auto pos=script.find(needle);
        if(pos==std::wstring::npos)return E_UNEXPECTED;
        script.replace(pos,needle.size(),L"getContext('2d',{willReadFrequently:true})");
    }
    return verify_script_result(webview, script.c_str(), L"\"SWCOMPAT_CANVAS_PIXELS_OK\"");
}

static HRESULT verify_canvas_png_encoding(ICoreWebView2 *webview) {
    const wchar_t *script =
        L"(() => {"
        L"const c = window.__swcompatCanvas;"
        L"if (!c || c.width!==64 || c.height!==48)"
        L" return 'SWCOMPAT_CANVAS_MISSING';"
        L"const png = c.toDataURL('image/png');"
        L"return typeof png==='string' &&"
        L" png.startsWith('data:image/png;base64,iVBORw0KGgo') &&"
        L" png.length>100"
        L" ? 'SWCOMPAT_CANVAS_PNG_OK' : 'SWCOMPAT_CANVAS_PNG_BAD';"
        L"})()";
    return verify_script_result(webview, script, L"\"SWCOMPAT_CANVAS_PNG_OK\"");
}

/* Browser layout and animation callbacks are probed independently from
 * Canvas pixels, GDI and Chromium's screenshot APIs.
 *
 * A computed DOM rectangle proves layout geometry, not paint.
 * requestAnimationFrame callbacks are sampled through a later ExecuteScript
 * call after pumping Win32 messages. A stalled frame callback is a diagnostic,
 * not proof of a particular compositor defect.
 */
static HRESULT verify_css_layout(ICoreWebView2 *webview) {
    const wchar_t *script =
        L"(() => {"
        L"const e=document.getElementById('swcompat-marker');"
        L"if (!e) return 'SWCOMPAT_LAYOUT_BAD';"
        L"const r=e.getBoundingClientRect();"
        L"const w=innerWidth,h=innerHeight;"
        L"const near=(a,b)=>Math.abs(a-b)<2;"
        L"const dimensions=w>=200 && h>=150 &&"
        L"near(r.left,w/4)&&near(r.top,h/4)&&"
        L"near(r.width,w/2)&&near(r.height,h/2);"
        L"const hit=document.elementFromPoint(w/2,h/2)===e;"
        L"const outside=document.elementFromPoint(w/10,h/10)!==e;"
        L"const css=getComputedStyle(e);"
        L"return dimensions&&hit&&outside&&"
        L"css.position==='absolute'&&"
        L"css.backgroundColor==='rgb(29, 205, 91)'"
        L" ? 'SWCOMPAT_LAYOUT_OK' : 'SWCOMPAT_LAYOUT_BAD';"
        L"})()";
    return verify_script_result(webview, script, L"\"SWCOMPAT_LAYOUT_OK\"");
}

// Enumerate only descendants of our own synthetic host. Record topology
// categories, never HWNDs, process IDs, titles or arbitrary class names.
struct Topology {
    HWND root;
    unsigned total=0, foreign=0, visible_foreign=0, chrome=0, nested=0, empty=0;
    bool truncated=false;
    unsigned exact=0, exact_visible=0, exact_self_hidden=0, exact_ancestor_hidden=0;
    unsigned exact_unknown=0;
    bool class_unreadable=false;
};
static bool topology_visible_style(HWND child, bool &shown) {
    SetLastError(ERROR_SUCCESS);
    const LONG_PTR style=GetWindowLongPtrW(child,GWL_STYLE);
    if (!style && GetLastError()!=ERROR_SUCCESS) return false;
    shown=(style & WS_VISIBLE)!=0;
    return true;
}
static BOOL CALLBACK topology_child(HWND child, LPARAM data) {
    auto &t=*reinterpret_cast<Topology*>(data);
    if(t.total>=128){t.truncated=true;return FALSE;}
    ++t.total;
    DWORD pid=0;
    GetWindowThreadProcessId(child,&pid);
    if(pid && pid!=GetCurrentProcessId()){
        ++t.foreign;
        if(IsWindowVisible(child))++t.visible_foreign;
        if(GetAncestor(child,GA_PARENT)!=t.root)++t.nested;
    }
    wchar_t name[128]={};
    const int n=GetClassNameW(child,name,128);
    if(n>0 && wcsncmp(name,L"Chrome_",7)==0)++t.chrome;
    if(n<=0 || n>=127) t.class_unreadable=true;
    else if(!wcscmp(name,L"Chrome_WidgetWin_0") ||
            !wcscmp(name,L"Chrome_WidgetWin_1") ||
            !wcscmp(name,L"Chrome_RenderWidgetHostHWND")){
        ++t.exact;
        const bool visible=IsWindowVisible(child)!=FALSE;
        bool style=false, again=false;
        const bool style_ok=topology_visible_style(child,style);
        wchar_t check[128]={};
        DWORD check_pid=0;
        const int checked=GetClassNameW(child,check,128);
        if(!pid || !IsChild(t.root,child) ||
           !GetWindowThreadProcessId(child,&check_pid) || check_pid!=pid ||
           checked!=n || wcscmp(check,name) ||
           visible!=(IsWindowVisible(child)!=FALSE)){
            ++t.exact_unknown;
        } else if(visible) ++t.exact_visible;
        else if(!style_ok || !topology_visible_style(child,again) || style!=again)
            ++t.exact_unknown;
        else if(style) ++t.exact_ancestor_hidden;
        else ++t.exact_self_hidden;
    }
    RECT rect={};
    if(!GetClientRect(child,&rect)||rect.right<=rect.left||rect.bottom<=rect.top)++t.empty;
    return TRUE;
}
static void record_topology(HWND root) {
    Topology t={};t.root=root;
    EnumChildWindows(root,topology_child,reinterpret_cast<LPARAM>(&t));
    printf("SWCOMPAT_WV2_HOST_TOPOLOGY=%u,%u,%u,%u,%u,%u,%u\n",
        t.total,t.foreign,t.visible_foreign,t.chrome,t.nested,t.empty,t.truncated?1u:0u);
    // Same class allowlist and style categories as the private root observer,
    // but synthetic ancestry only; do not imply genuine process authentication.
    printf("SWCOMPAT_WV2_HOST_EXACT_VISIBILITY=%u,%u,%u,%u,%u,%u\n",
        t.exact,t.exact_visible,t.exact_self_hidden,t.exact_ancestor_hidden,
        t.exact_unknown,(t.truncated||t.class_unreadable)?1u:0u);
    fflush(stdout);
}

// Only the self-authored local browser host is mutated, after the ordinary
// rendering/capture checks. This test never operates on a vendor HWND.
static bool visibility_phase(const char *phase, HWND window,
                             ICoreWebView2Controller *controller,
                             bool expect_host, int expect_controller) {
    pump_for(1000);
    BOOL flag=FALSE;
    HRESULT hr=controller->get_IsVisible(&flag);
    const bool host=IsWindowVisible(window)!=FALSE && !IsIconic(window);
    Topology t={}; t.root=window;
    EnumChildWindows(window,topology_child,reinterpret_cast<LPARAM>(&t));
    printf("SWCOMPAT_WV2_VISIBILITY_PHASE=%s,%s,%s,%u,%u,%u,%u,%u,%u\n",
        phase,host?"VISIBLE":"HIDDEN",FAILED(hr)?"UNKNOWN":flag?"VISIBLE":"HIDDEN",
        t.exact,t.exact_visible,t.exact_self_hidden,t.exact_ancestor_hidden,
        t.exact_unknown,(t.truncated||t.class_unreadable)?1u:0u);
    fflush(stdout);
    return SUCCEEDED(hr) && host==expect_host &&
        (expect_controller<0 || (flag!=FALSE)==(expect_controller!=0));
}
static bool synthetic_visibility_lifecycle(HWND window, Result *result) {
    if(!window || !result || !result->controller || !result->webview) return false;
    auto *controller=result->controller.Get();
    bool ok=visibility_phase("BASELINE",window,controller,true,1);
    const HRESULT hide=controller->put_IsVisible(FALSE);
    ok=visibility_phase("CONTROLLER_HIDDEN",window,controller,true,0)&&SUCCEEDED(hide)&&ok;
    const HRESULT show=controller->put_IsVisible(TRUE);
    ok=visibility_phase("CONTROLLER_RESTORED",window,controller,true,1)&&SUCCEEDED(show)&&ok;
    ShowWindow(window,SW_HIDE);
    // Controller visibility on a hidden parent is an observation, not assumed.
    ok=visibility_phase("PARENT_HIDDEN",window,controller,false,-1)&&ok;
    ShowWindow(window,SW_SHOWNORMAL);
    const HRESULT notify=controller->NotifyParentWindowPositionChanged();
    // Do not set IsVisible again: observe whether restoring the parent suffices.
    ok=visibility_phase("PARENT_RESTORED",window,controller,true,1)&&SUCCEEDED(notify)&&ok;
    const bool dom=SUCCEEDED(verify_css_layout(result->webview.Get())) &&
        SUCCEEDED(verify_script_result(result->webview.Get(),L"document.visibilityState",L"\"visible\""));
    puts(dom?"SWCOMPAT_WV2_VISIBILITY_RESTORED_DOM=PASS":"SWCOMPAT_WV2_VISIBILITY_RESTORED_DOM=FAIL");
    puts(ok&&dom?"SWCOMPAT_WV2_VISIBILITY_LIFECYCLE=PASS":"SWCOMPAT_WV2_VISIBILITY_LIFECYCLE=FAIL");
    fflush(stdout);
    return ok&&dom;
}

static HRESULT arm_animation_frames(ICoreWebView2 *webview) {
    const wchar_t *script =
        L"(() => {"
        L"window.__swcompatRaf={count:0,last:0,timers:0};"
        L"function timer(){const s=window.__swcompatRaf;s.timers++;"
        L"if(s.timers<3)setTimeout(timer,100);}"
        L"setTimeout(timer,100);"
        L"function tick(ts){const s=window.__swcompatRaf;"
        L"s.count++;s.last=ts;"
        L"if(s.count<3)requestAnimationFrame(tick);}"
        L"requestAnimationFrame(tick);"
        L"return 'SWCOMPAT_RAF_ARMED';"
        L"})()";
    return verify_script_result(webview, script, L"\"SWCOMPAT_RAF_ARMED\"");
}

static const char *sample_animation_frames(ICoreWebView2 *webview) {
    const wchar_t *script =
        L"(() => {"
        L"const s=window.__swcompatRaf;"
        L"if(!s||typeof s.count!=='number')"
        L" return 'SWCOMPAT_RAF_INVALID';"
        L"return s.count>=2 && Number.isFinite(s.last)"
        L" ? 'SWCOMPAT_RAF_TICKED' : 'SWCOMPAT_RAF_STALLED';"
        L"})()";
    struct Sample {
        bool done = false;
        HRESULT hr = E_UNEXPECTED;
        bool ticked = false;
        bool stalled = false;
    };
    auto state = std::make_shared<Sample>();
    auto callback = Callback<ICoreWebView2ExecuteScriptCompletedHandler>(
        [state](HRESULT hr, LPCWSTR value) -> HRESULT {
            state->hr = hr;
            if (SUCCEEDED(hr) && value) {
                state->ticked = wcscmp(value, L"\"SWCOMPAT_RAF_TICKED\"") == 0;
                state->stalled = wcscmp(value, L"\"SWCOMPAT_RAF_STALLED\"") == 0;
            }
            state->done = true;
            return S_OK;
        });
    HRESULT request = webview->ExecuteScript(script, callback.Get());
    if (FAILED(request) || !wait_for(state->done, 20000) || FAILED(state->hr)) {
        return "SCRIPT_FAILED";
    }
    return state->ticked ? "TICKED" : (state->stalled ? "STALLED" : "SCRIPT_FAILED");
}

int main(int argc, char **argv) {
#ifdef SWCOMPAT_MFC_HOST
    const bool host_only = argc == 2 && !std::strcmp(argv[1], "--mfc-host-self-test");
    if (!AfxWinInit(GetModuleHandleW(nullptr), nullptr, GetCommandLineW(), SW_HIDE)) {
        if (host_only) { puts("SWCOMPAT_MFC_HOST_CONTROL=INIT"); return 1; }
        return fail("MFC_INIT", E_FAIL);
    }
    if (host_only) {
        HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        if (FAILED(com)) { puts("SWCOMPAT_MFC_HOST_CONTROL=COM"); return 1; }
        SwcompatMfcHost host;
        const char *stage = host.create_frame();
        if (!stage) {
            RECT size = {0, 0, 480, 320};
            if (!AdjustWindowRectEx(&size, WS_OVERLAPPEDWINDOW, FALSE, 0) ||
                !SetWindowPos(host.window, nullptr, 0, 0, size.right-size.left, size.bottom-size.top,
                              SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)) stage = "SIZE";
        }
        if (!stage) stage = host.create_child();
        host.close();
        CoUninitialize();
        std::printf("SWCOMPAT_MFC_HOST_CONTROL=%s\n", stage ? stage : "PASS");
        return stage ? 1 : 0;
    }
#else
    (void)argc;
    (void)argv;
#endif
    HMODULE dll = LoadLibraryW(L"WebView2Loader.dll");
    if (!dll) return fail("LOADER", HRESULT_FROM_WIN32(GetLastError()));
    auto create = reinterpret_cast<CreateEnvironment>(
        GetProcAddress(dll, "CreateCoreWebView2EnvironmentWithOptions"));
    if (!create) return fail("LOADER_EXPORT", HRESULT_FROM_WIN32(GetLastError()));
    HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (FAILED(com)) return fail("COM", com);

#ifdef SWCOMPAT_MFC_HOST
    SwcompatMfcHost mfc_host;
    if (mfc_host.create_frame()) return fail("MFC_FRAME", E_FAIL);
    HWND window = mfc_host.window;
#else
    WNDCLASSW klass = {};
    klass.lpfnWndProc = wndproc;
    klass.hInstance = GetModuleHandleW(nullptr);
    klass.lpszClassName = L"SWCompatWebView2InlineRender";
    if (!RegisterClassW(&klass)) return fail("WINDOW_CLASS", HRESULT_FROM_WIN32(GetLastError()));
    HWND window = CreateWindowExW(0, klass.lpszClassName, L"WebView2 local synthetic render",
                                  WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                                  640, 480, nullptr, nullptr, klass.hInstance, nullptr);
#endif
    if (!window) return fail("WINDOW_CREATE", HRESULT_FROM_WIN32(GetLastError()));
    WCHAR native_flag[4]={};
    bool native_trial=GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_NATIVE_CAPTURE",native_flag,4)==1 && native_flag[0]==L'1';
    if(native_trial){
        RECT size={0,0,480,320};
        if(!AdjustWindowRectEx(&size,WS_OVERLAPPEDWINDOW,FALSE,0) ||
           !SetWindowPos(window,nullptr,0,0,size.right-size.left,size.bottom-size.top,SWP_NOMOVE|SWP_NOZORDER|SWP_NOACTIVATE))
            return fail("WINDOW_CREATE",HRESULT_FROM_WIN32(GetLastError()));
    }
    HWND controller_parent = window;
#if defined(SWCOMPAT_MFC_HOST) || defined(SWCOMPAT_CHILD_HOST)
    RECT client = {};
    if (!GetClientRect(window, &client)) return fail("HOST_CLIENT", E_FAIL);
#ifdef SWCOMPAT_MFC_HOST
    const char *mfc_stage = mfc_host.create_child();
    if (mfc_stage) return fail(!std::strcmp(mfc_stage, "CLASS") ? "MFC_CLASS" :
                               !std::strcmp(mfc_stage, "CLIENT") ? "HOST_CLIENT" : "MFC_CHILD", E_FAIL);
    controller_parent = mfc_host.parent;
    puts("SWCOMPAT_WV2_HOST_STRUCTURE=MFC_FRAME_CHILD");
#else
    controller_parent = CreateWindowExW(0, klass.lpszClassName, L"",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
        0, 0, client.right - client.left, client.bottom - client.top,
        window, nullptr, klass.hInstance, nullptr);
    if (!controller_parent) return fail("HOST_CHILD", E_FAIL);
    puts("SWCOMPAT_WV2_HOST_STRUCTURE=WIN32_FRAME_CHILD");
#endif
#else
    puts("SWCOMPAT_WV2_HOST_STRUCTURE=WIN32_DIRECT");
#endif
    ShowWindow(window, SW_SHOWNORMAL);
    UpdateWindow(window);

    WCHAR temporary[MAX_PATH + 1] = {};
    DWORD count = GetTempPathW(MAX_PATH, temporary);
    if (count == 0 || count >= MAX_PATH) return fail("TEMP_DIRECTORY", E_FAIL);
    std::wstring profile(temporary);
    profile += L"swcompat-webview2-html-";
    profile += std::to_wstring(GetCurrentProcessId());

    SyntheticLocalAssets local_assets;
    auto result = std::make_shared<Result>();
    auto environment_cb = Callback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>(
        [result](HRESULT code, ICoreWebView2Environment *env) -> HRESULT {
            result->environment_done = true;
            result->environment_hr = code;
            if (SUCCEEDED(code) && env) result->environment = env;
            else if (SUCCEEDED(code)) result->environment_hr = E_POINTER;
            return S_OK;
        });
    HRESULT request = create(nullptr, profile.c_str(), nullptr, environment_cb.Get());
    if (FAILED(request)) return fail("ENVIRONMENT_REQUEST", request);
    if (!wait_for(result->environment_done, 30000)) return fail("ENVIRONMENT_TIMEOUT", HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    if (FAILED(result->environment_hr) || !result->environment)
        return fail("ENVIRONMENT_CALLBACK", result->environment_hr);

    auto controller_cb = Callback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>(
        [result](HRESULT code, ICoreWebView2Controller *controller) -> HRESULT {
            result->controller_done = true;
            result->controller_hr = code;
            if (SUCCEEDED(code) && controller) result->controller = controller;
            else if (SUCCEEDED(code)) result->controller_hr = E_POINTER;
            return S_OK;
        });
    request = result->environment->CreateCoreWebView2Controller(controller_parent, controller_cb.Get());
    if (FAILED(request)) return fail("CONTROLLER_REQUEST", request);
    if (!wait_for(result->controller_done, 30000)) return fail("CONTROLLER_TIMEOUT", HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    if (FAILED(result->controller_hr) || !result->controller)
        return fail("CONTROLLER_CALLBACK", result->controller_hr);

    HRESULT hr = result->controller->get_CoreWebView2(&result->webview);
    if (FAILED(hr) || !result->webview) return fail("WEBVIEW_INTERFACE", FAILED(hr) ? hr : E_POINTER);
    RECT bounds = {0, 0, 480, 320};
#if defined(SWCOMPAT_MFC_HOST) || defined(SWCOMPAT_CHILD_HOST)
    if (!GetClientRect(controller_parent, &bounds)) return fail("HOST_CLIENT", E_FAIL);
#endif
    hr = result->controller->put_Bounds(bounds);
    if (FAILED(hr)) return fail("CONTROLLER_BOUNDS", hr);
    hr = result->controller->put_IsVisible(TRUE);
    if (FAILED(hr)) return fail("CONTROLLER_VISIBLE", hr);

    auto navigation_cb = Callback<ICoreWebView2NavigationCompletedEventHandler>(
        [result](ICoreWebView2 *, ICoreWebView2NavigationCompletedEventArgs *args) -> HRESULT {
            BOOL success = FALSE;
            HRESULT code = args ? args->get_IsSuccess(&success) : E_POINTER;
            result->navigation_hr = FAILED(code) ? code : (success ? S_OK : E_FAIL);
            result->navigation_done = true;
            return S_OK;
        });
    EventRegistrationToken navigation_token = {};
    hr = result->webview->add_NavigationCompleted(navigation_cb.Get(), &navigation_token);
    if (FAILED(hr)) return fail("NAVIGATION_HANDLER", hr);
    const wchar_t *html =
        L"<!doctype html><html data-swcompat='ready'><head><meta charset='utf-8'>"
        L"<meta name='viewport' content='width=device-width, initial-scale=1'>"
        L"<style>html,body{margin:0;width:100%;height:100%;"
        L"background:rgb(19,83,147)}"
        L"#swcompat-marker{position:absolute;left:25%;top:25%;width:50%;height:50%;"
        L"background:rgb(29,205,91)}</style></head>"
        L"<body><div id='swcompat-marker'>render-test</div></body></html>";
    wchar_t origin[16] = {};
    DWORD origin_size = GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_LOCAL_ORIGIN", origin, 16);
    if (origin_size >= 16) return fail("LOCAL_ORIGIN", E_INVALIDARG);
    if (!origin_size) {
        puts("SWCOMPAT_WV2_LOCAL_ORIGIN=INLINE");
        hr = result->webview->NavigateToString(html);
    } else if (!wcscmp(origin, L"file") || !wcscmp(origin, L"mapped")) {
        if (!local_assets.create()) return fail("LOCAL_ASSETS", E_FAIL);
        if (!wcscmp(origin, L"file")) {
            std::wstring uri;
            if (!local_assets.file_url(uri)) return fail("LOCAL_FILE_URL", E_FAIL);
            puts("SWCOMPAT_WV2_LOCAL_ORIGIN=FILE");
            hr = result->webview->Navigate(uri.c_str());
        } else {
            ComPtr<ICoreWebView2_3> mapping;
            hr = result->webview.As(&mapping);
            if (FAILED(hr) || !mapping) return fail("LOCAL_MAPPING_INTERFACE", FAILED(hr) ? hr : E_POINTER);
            hr = mapping->SetVirtualHostNameToFolderMapping(L"swcompat.example", local_assets.folder(),
                COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_DENY);
            if (FAILED(hr)) return fail("LOCAL_MAPPING", hr);
            puts("SWCOMPAT_WV2_LOCAL_ORIGIN=MAPPED");
            hr = result->webview->Navigate(L"https://swcompat.example/page.html");
        }
    } else return fail("LOCAL_ORIGIN", E_INVALIDARG);
    if (FAILED(hr)) return fail("NAVIGATION_REQUEST", hr);
    if (!wait_for(result->navigation_done, 30000))
        return fail("NAVIGATION_TIMEOUT", HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    if (FAILED(result->navigation_hr)) return fail("NAVIGATION_CALLBACK", result->navigation_hr);
    result->webview->remove_NavigationCompleted(navigation_token);

    auto script_cb = Callback<ICoreWebView2ExecuteScriptCompletedHandler>(
        [result](HRESULT code, LPCWSTR json) -> HRESULT {
            result->script_hr = code;
            result->dom_ok = SUCCEEDED(code) && json &&
                            wcscmp(json, L"\"SWCOMPAT_DOM_OK\"") == 0;
            result->script_done = true;
            return S_OK;
        });
    const wchar_t *javascript =
        L"(() => { const e = document.getElementById('swcompat-marker');"
        L"return e && e.textContent === 'render-test' &&"
        L"document.documentElement.dataset.swcompat === 'ready' &&"
        L"getComputedStyle(e).backgroundColor === 'rgb(29, 205, 91)'"
        L" ? 'SWCOMPAT_DOM_OK' : 'SWCOMPAT_DOM_BAD'; })()";
    hr = result->webview->ExecuteScript(javascript, script_cb.Get());
    if (FAILED(hr)) return fail("SCRIPT_REQUEST", hr);
    if (!wait_for(result->script_done, 30000))
        return fail("SCRIPT_TIMEOUT", HRESULT_FROM_WIN32(ERROR_TIMEOUT));
    if (FAILED(result->script_hr) || !result->dom_ok)
        return fail("SCRIPT_DOM", FAILED(result->script_hr) ? result->script_hr : E_FAIL);

    if(native_trial){
#ifdef SWCOMPAT_MFC_HOST
        synthetic_browser_shape(window);
#endif
        record_topology(window);
        // Arm the scheduler before the independent 20-second capture window,
        // instead of taking a screenshot before requesting any animation.
        hr=arm_animation_frames(result->webview.Get());
        if(FAILED(hr))return fail("RAF_ARM",hr);
    }

    // Only the self-authored page, after genuine navigation and DOM success,
    // is exposed to the exact-title native window observer.
    if(native_trial){
        if(!SetWindowTextW(window,L"SWCOMPAT local browser pixel control"))
            return fail("WINDOW_CREATE",HRESULT_FROM_WIN32(GetLastError()));
        puts("SWCOMPAT_WV2_HOST_NATIVE_READY=YES");fflush(stdout);
        // The observer starts only after this flushed readiness marker.
        // Keep the HWND and its real page alive while pumping STA messages
        // throughout the independent bounded native capture interval.
        pump_for(20000);
    }

    wchar_t phase_flag[4]={};
    const bool phase_trial=native_trial &&
        GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_PRESENT_PHASES",phase_flag,4)==1 && phase_flag[0]==L'1';
    if(phase_trial){
        // Sample the original armed rAF after the untouched early capture.
        printf("SWCOMPAT_WV2_HOST_PRE_CANVAS_RAF=%s\n",sample_animation_frames(result->webview.Get()));
        fflush(stdout);
    }

    // These checks deliberately precede *all* screenshot or GDI readbacks.
    // Explicit separate CPU Canvas profile; the default test remains strict.
    wchar_t cpu_flag[4]={};
    bool cpu_profile=GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_CPU_CANVAS",cpu_flag,4)==1&&cpu_flag[0]==L'1';
    printf("SWCOMPAT_WV2_HOST_CANVAS_MODE=%s\n",cpu_profile?"CPU_REQUESTED":"DEFAULT");fflush(stdout);
    hr = verify_canvas_2d(result->webview.Get(),cpu_profile);
    if (FAILED(hr)) {
        HRESULT cpu=verify_canvas_2d(result->webview.Get(),true);
        printf("SWCOMPAT_WV2_HOST_CPU_CANVAS=%s\n",SUCCEEDED(cpu)?"PASS":"FAIL");fflush(stdout);
        // Preserve the original failure; this is an independent diagnostic.
        return fail("CANVAS_2D", hr);
    }
    puts("SWCOMPAT_WV2_CANVAS_2D=PASS");
    std::fflush(stdout);
    hr = verify_canvas_png_encoding(result->webview.Get());
    if (FAILED(hr)) return fail("CANVAS_PNG", hr);
    puts("SWCOMPAT_WV2_CANVAS_PNG=PASS");
    puts("SWCOMPAT_WV2_CANVAS_PROBE=COMPLETE");
    std::fflush(stdout);

    // Only this self-authored local page is eligible for the activation trial.
    wchar_t focus_flag[4]={};
    bool focus_trial=GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_FOCUS",focus_flag,4)==1
        && focus_flag[0]==L'1';
    if(focus_trial){
        ShowWindow(window,SW_RESTORE);
        SetForegroundWindow(window);
        SetActiveWindow(window);
        RedrawWindow(window,nullptr,nullptr,RDW_INVALIDATE|RDW_ALLCHILDREN|RDW_UPDATENOW);
        HRESULT position=result->controller->NotifyParentWindowPositionChanged();
        HRESULT focus=result->controller->MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC);
        printf("SWCOMPAT_WV2_HOST_POSITION=%s\n",SUCCEEDED(position)?"PASS":"FAIL");
        printf("SWCOMPAT_WV2_HOST_FOCUS=%s\n",SUCCEEDED(focus)?"PASS":"FAIL");
        pump_for(500);
    }
    BOOL visible=FALSE;
    HRESULT visible_hr=result->controller->get_IsVisible(&visible);
    printf("SWCOMPAT_WV2_HOST_HWND=%s\n",IsWindowVisible(window)&&!IsIconic(window)?"VISIBLE":"HIDDEN");
    printf("SWCOMPAT_WV2_HOST_FOREGROUND=%s\n",GetForegroundWindow()==window?"YES":"NO");
    printf("SWCOMPAT_WV2_HOST_CONTROLLER=%s\n",FAILED(visible_hr)?"UNKNOWN":visible?"VISIBLE":"HIDDEN");
    HRESULT page=verify_script_result(result->webview.Get(),
        L"document.visibilityState",L"\"visible\"");
    printf("SWCOMPAT_WV2_HOST_PAGE=%s\n",SUCCEEDED(page)?"VISIBLE":"NOT_VERIFIED");
    fflush(stdout);

    // CSS layout and compositor scheduling are separate from Canvas backing store.
    hr = verify_css_layout(result->webview.Get());
    if (FAILED(hr)) return fail("CSS_LAYOUT", hr);
    puts("SWCOMPAT_WV2_LAYOUT_CSS=PASS");
    std::fflush(stdout);
    if(!native_trial){
        hr = arm_animation_frames(result->webview.Get());
        if (FAILED(hr)) return fail("RAF_ARM", hr);
        pump_for(1800);
    }
    HRESULT timers=verify_script_result(result->webview.Get(),
        L"window.__swcompatRaf && window.__swcompatRaf.timers>=2",L"true");
    printf("SWCOMPAT_WV2_HOST_JS_TIMERS=%s\n",SUCCEEDED(timers)?"TICKED":"NOT_VERIFIED");
    const char *raf = sample_animation_frames(result->webview.Get());
    std::printf("SWCOMPAT_WV2_LAYOUT_RAF=%s\n", raf);
    puts("SWCOMPAT_WV2_LAYOUT_PROBE=COMPLETE");
    std::fflush(stdout);

    if(phase_trial){
        puts("SWCOMPAT_WV2_HOST_NATIVE_PRE_GDI_READY=YES");fflush(stdout);
        pump_for(20000);
    }
    // Compare the same observation window with and without GDI stimulation.
    // In the passive arm run the original GDI diagnostics afterwards.
    wchar_t passive_flag[4]={};
    const bool passive_gdi=phase_trial &&
        GetEnvironmentVariableW(L"SWCOMPAT_SYNTHETIC_DEFER_GDI",passive_flag,4)==1 && passive_flag[0]==L'1';
    if(phase_trial){
        puts(passive_gdi?"SWCOMPAT_WV2_HOST_GDI_ORDER=DEFERRED":"SWCOMPAT_WV2_HOST_GDI_ORDER=NORMAL");
        fflush(stdout);
    }
    if(!passive_gdi) capture_gdi_diagnostic(window);
    if(phase_trial){
        puts("SWCOMPAT_WV2_HOST_NATIVE_POST_GDI_READY=YES");fflush(stdout);
        pump_for(20000);
    }
    if(passive_gdi) capture_gdi_diagnostic(window);
    ComPtr<IStream> png;
    hr = CreateStreamOnHGlobal(nullptr, TRUE, &png);
    if (FAILED(hr) || !png) return fail("PREVIEW_STREAM", FAILED(hr) ? hr : E_POINTER);
    auto preview_cb = Callback<ICoreWebView2CapturePreviewCompletedHandler>(
        [result](HRESULT code) -> HRESULT {
            result->preview_hr = code;
            result->preview_done = true;
            return S_OK;
        });
    const char *capture_status = "PASS";
    const char *method = "CAPTURE_PREVIEW";
    hr = result->webview->CapturePreview(
        COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG, png.Get(), preview_cb.Get());
    bool native_capture_ok = false;
    if (FAILED(hr)) {
        capture_status = "REQUEST_FAILED";
    } else if (!wait_for(result->preview_done, 15000)) {
        capture_status = "TIMEOUT";
    } else if (FAILED(result->preview_hr)) {
        capture_status = "CALLBACK_FAILED";
    } else if (!save_preview(png.Get())) {
        capture_status = "WRITE_FAILED";
    } else {
        native_capture_ok = true;
    }

    if (!native_capture_ok) {
        method = "CDP_FALLBACK";
        auto cdp_cb = Callback<ICoreWebView2CallDevToolsProtocolMethodCompletedHandler>(
            [result](HRESULT code, LPCWSTR reply) -> HRESULT {
                result->cdp_done = true;
                result->cdp_hr = code;
                if (SUCCEEDED(code) && reply) result->cdp_reply = reply;
                return S_OK;
            });
        hr = result->webview->CallDevToolsProtocolMethod(
            L"Page.captureScreenshot", L"{\"format\":\"png\",\"captureBeyondViewport\":false}",
            cdp_cb.Get());
        if (FAILED(hr)) return fail("CDP_REQUEST", hr);
        if (!wait_for(result->cdp_done, 30000))
            return fail("CDP_TIMEOUT", HRESULT_FROM_WIN32(ERROR_TIMEOUT));
        if (FAILED(result->cdp_hr)) return fail("CDP_CALLBACK", result->cdp_hr);
        if (!save_cdp_preview(result->cdp_reply)) return fail("CDP_DECODE", E_FAIL);
    }

    // A second independent capture starts only after genuine browser
    // screenshot acquisition. No preview bytes are painted into the HWND.
    if(native_trial){
        puts("SWCOMPAT_WV2_HOST_NATIVE_LATE_READY=YES");fflush(stdout);
        pump_for(20000);
        printf("SWCOMPAT_WV2_HOST_LATE_RAF=%s\n",sample_animation_frames(result->webview.Get()));
        fflush(stdout);
    }
    wchar_t visibility_flag[4]={};
    const bool visibility_trial=GetEnvironmentVariableW(
        L"SWCOMPAT_SYNTHETIC_VISIBILITY_LIFECYCLE",visibility_flag,4)==1 && visibility_flag[0]==L'1';
    if(visibility_trial) {
        puts("SWCOMPAT_WV2_VISIBILITY_BEGIN=YES");fflush(stdout);
        const bool restored=synthetic_visibility_lifecycle(window,result.get());
        if(native_trial && restored){
            puts("SWCOMPAT_WV2_HOST_NATIVE_RESTORED_READY=YES");fflush(stdout);
            pump_for(20000);
        }
    }
    puts("SWCOMPAT_WV2_RENDER_SCHEMA=1");
    puts("SWCOMPAT_WV2_RENDER_ENVIRONMENT=READY");
    puts("SWCOMPAT_WV2_RENDER_CONTROLLER=READY");
    puts("SWCOMPAT_WV2_RENDER_NAVIGATION=PASS");
    puts("SWCOMPAT_WV2_RENDER_DOM=PASS");
    std::printf("SWCOMPAT_WV2_RENDER_CAPTURE_PREVIEW=%s\n", capture_status);
    std::printf("SWCOMPAT_WV2_RENDER_PREVIEW=%s\n", method);
    puts("SWCOMPAT_WV2_RENDER_PROBE=PASS");
    std::fflush(stdout);
    result->webview.Reset();
    result->controller.Reset();
    result->environment.Reset();
    png.Reset();
    DestroyWindow(window);
#ifndef SWCOMPAT_MFC_HOST
    UnregisterClassW(klass.lpszClassName, klass.hInstance);
#endif
    CoUninitialize();
    FreeLibrary(dll);
    return 0;
}
