// zc_ui smoke app: the zc/app.h shell with a few widgets. Dev flags: --shot <png> [--after <ms>] --exit-after <ms>.
//     zc-example-hello.exe --shot %TEMP%\hello.png --after 500 --exit-after 1500
#include "zc/app.h"
#include "zc/chord.h"
#include "zc/colors.h"
#include "zc/fonts.h"
#include "imgui.h"
#include <windows.h>
#include <stdio.h>

namespace {
struct Hello {
    ImFont* ui;
    ImFont* mono;
    f32 zoom = 1.0f;
    bool check = true;
    int counter;
    f32 slider = 0.5f;
    char text[128] = "Hello, libzcomms";
    WinPlacement placement;
};
}  // namespace

static Hello s_hello;

static bool init(void* user) {
    Hello* h = (Hello*)user;
    // Segoe UI + symbol fallbacks, Cascadia Mono / Consolas; ImGui's default font when none exists.
    h->ui = add_file_font(L"segoeui.ttf", false);
    if (h->ui) {
        u32 n = 0;
        const wchar_t* const* fb = default_fallback_fonts(&n);
        add_fallback_fonts(fb, n);
    }
    h->mono = add_mono_font();
    if (!h->ui) h->ui = ImGui::GetIO().Fonts->AddFontDefault();
    if (!h->mono) h->mono = h->ui;
    ImGui::GetIO().FontDefault = h->ui;
    return true;
}

static void colors(void*, ZcAppColors* c) {
    c->dark = true;
    rgb3(0x1B1B1B, c->bg);
    rgb3(0xE6E6E6, c->text);
}

static void style(void* user, f32 dpi_scale) {
    const Hello* h = (const Hello*)user;
    const f32 scale = dpi_scale * h->zoom;
    ImGuiStyle& s = ImGui::GetStyle();
    s = ImGuiStyle();
    ImGui::StyleColorsDark(&s);
    s.WindowRounding = 6;
    s.FrameRounding = 4;
    s.Colors[ImGuiCol_WindowBg] = rgb(0x202020);
    s.Colors[ImGuiCol_Button] = mix(rgb(0x202020), rgb(0x4A90E2), 0.5f);
    s.ScaleAllSizes(scale);
    s.FontScaleDpi = scale;
    s.FontSizeBase = snap_font_size(15.0f, scale);
}

static void zoom(void* user, i32 steps) {
    Hello* h = (Hello*)user;
    h->zoom = steps > 0 ? (h->zoom < 2.0f ? h->zoom + 0.1f : h->zoom) : (h->zoom > 0.6f ? h->zoom - 0.1f : h->zoom);
    zc_app_restyle();
}

static void draw(void* user) {
    Hello* h = (Hello*)user;
    const ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    ImGui::Begin("##hello", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings);
    ImGui::Text("zc_app_run: Win32 + D3D11 + Dear ImGui %s", ImGui::GetVersion());
    ImGui::Text("DPI scale %.2f, zoom %.0f %% (Ctrl+wheel)", zc_app_dpi_scale(), h->zoom * 100.0f);
    ImGui::Separator();
    ImGui::Checkbox("A checkbox", &h->check);
    if (ImGui::Button("Count")) ++h->counter;
    ImGui::SameLine();
    ImGui::Text("%d", h->counter);
    ImGui::SliderFloat("Slider", &h->slider, 0.0f, 1.0f);
    ImGui::InputText("Text", h->text, sizeof(h->text));
    char chord[64];
    chord_name(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_P, chord, sizeof(chord));
    ImGui::Text("Chord: %s", chord);
    const ImVec4 a = rgb(0x1B1B1B), b = rgb(0xE6E6E6);
    ImGui::Text("Contrast of text on background: %.1f : 1", contrast(a, b));
    ImGui::PushFont(h->mono, 0.0f);
    ImGui::TextUnformatted("mono: 0123456789 {}[]() -> != == ─│┌┐ ✓");
    ImGui::PopFont();
    if (ImGui::Button("Quit")) zc_app_quit(0);
    ImGui::End();
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    ZcAppDesc d;
    d.class_name = L"zc-example-hello";
    d.title = L"libzcomms hello";
    d.width = 720;
    d.height = 460;
    d.min_width = 360;
    d.min_height = 240;
    d.dev_args = true;
    d.placement = &s_hello.placement;
    d.user = &s_hello;
    d.init = init;
    d.colors = colors;
    d.style = style;
    d.draw = draw;
    d.on_zoom = zoom;
    return zc_app_run(&d);
}
