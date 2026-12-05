# Third-party code

| Library | Version | Source | Files kept |
|---|---|---|---|
| Dear ImGui (MIT) | v1.93.1-docking (`144727f`) | https://github.com/ocornut/imgui | core sources + headers (no `imgui_demo.cpp`), `backends/imgui_impl_win32.*`, `backends/imgui_impl_dx11.*`, LICENSE.txt |

Byte-identical to the copies in peregrine-decomp, multi-acc-ade, lw-github-gui and sane-win-term. Built only by the
standalone build (simpbuild.sb: tests and examples); apps bring their own `imgui` target.

Update: copy the same files from a newer `vX.Y.Z-docking` tag, bump the table, rebuild both presets warning-free and
run the tests + `zc-example-hello --shot`. Never edit these files by hand.
