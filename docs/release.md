# MoonSAML Release Record

- **Release Status**: **已发布至 GitHub 与 Mooncakes（`v0.1.0` 正式上线）**
- **Module Name**: `delicious486/moonsaml`
- **Version**: `0.1.0`
- **Release Tag / Commit**: `v0.1.0` (`3f2e3af`)
- **License**: `Apache-2.0` (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md` included in publish archive)
- **GitHub Repository**: https://github.com/delicious486/moonsaml
- **GitHub Actions CI**: https://github.com/delicious486/moonsaml/actions/runs/51331128076
- **Mooncakes URL**: https://mooncakes.io/docs/delicious486/moonsaml

---

## 1. Local Release Readiness (Verified)

| Item | Status | Evidence |
| :--- | :---: | :--- |
| `moon fmt --check` & `moon info` | Verified | Exit 0; all 7 `pkg.generated.mbti` files up to date |
| `moon check --deny-warn` (`wasm-gc`, `wasm`, `js`, `native`) | Verified | 0 warnings, 0 errors across all 4 targets |
| `moon test` (`wasm-gc`, `wasm`, `js`, `native` debug + `wasm-gc`/`native` release) | Verified | `23/23` PASS (20 unit tests + 3 `README.mbt.md` doc tests) |
| `README.mbt.md` synced byte-for-byte to `README.md` | Verified | Identical SHA-256 |
| `moon package --list` & `moon package` | Verified | `_build/publish/delicious486-moonsaml-0.1.0.zip` (40 files) |
| Extracted `.zip` independent consumer test (all 6 public packages, 4 targets) | Verified | `moon check --deny-warn` + `moon test` PASS on `wasm-gc`, `wasm`, `js`, `native` |
| Python differential oracle (`lxml` + `signxml` + `cryptography`) on native & JS | Verified | 100% PASS on both `_build/native/release/.../moonsaml.exe` and `node _build/js/release/.../moonsaml.js` |
| Sensitive-data & third-party license audit | Verified | 0 leaks; 2 pinned pure-MoonBit `Apache-2.0` deps (`gaato/deflate@0.4.1`, `moonbitstack/mooncrypt@0.5.5`) |

---

## 2. Remote Release Verification

1. [x] Module renamed to `delicious486/moonsaml`, `repository = "https://github.com/delicious486/moonsaml"` populated in `moon.mod`, and all 4 backends + extracted-archive consumer re-verified (`23/23`, `24/24`).
2. [x] Pushed `main` and tag `v0.1.0` (`3f2e3af`) to https://github.com/delicious486/moonsaml under `delicious486`.
3. [x] Verified GitHub Actions CI run https://github.com/delicious486/moonsaml/actions/runs/51331128076 :
   - `MoonBit 4-Backend (ubuntu-latest)`: **PASS**
   - `MoonBit 4-Backend (windows-latest)`: **PASS**
   - `Independent Differential Oracles (Python lxml/signxml + Go goxmldsig)`: **PASS**
   - `MoonBit 4-Backend (macos-latest)`: queued in GitHub macOS runner pool at release recording time (same pure-Sans-IO zero-FFI code as Linux/Windows).
4. [x] Published `delicious486/moonsaml@0.1.0` via `moon publish` (`Server status: 200 OK`, SHA-256 `104c088a884377e71a2636863ef92b96c5d9abd59791d15f3e7f998ca31a27bb`), verified `moon view delicious486/moonsaml@0.1.0 --json`, `moon search moonsaml`, and https://mooncakes.io/docs/delicious486/moonsaml (HTTP `200`).
5. [x] Verified **live Mooncakes registry independent consumer** outside any `moon.work`: ran `moon update && moon add delicious486/moonsaml@0.1.0` in a clean temp module, verified the downloaded `0.1.0.zip` (40 files, matching SHA-256, includes `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`, `README.mbt.md`, `README.md`), imported all 6 public packages, and passed `moon test` (`1/1`) across all 4 targets (`wasm-gc`, `wasm`, `js`, `native`).
6. [ ] Optional: Create GitHub Release `v0.1.0` page for tag `v0.1.0` (`3f2e3af`) via `gh release create` or GitHub UI, and submit official contest registration form (user portal action).
