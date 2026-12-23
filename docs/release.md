# MoonSAML Release Record

- **Release Status**: **包名与仓库已绑定，待推送 GitHub、跑通远端 CI 并发布至 Mooncakes**
- **Module Name**: `delicious486/moonsaml`
- **Version**: `0.1.0`
- **License**: `Apache-2.0` (`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md` included in publish archive)
- **GitHub Repository**: https://github.com/delicious486/moonsaml
- **Mooncakes URL**: https://mooncakes.io/docs/delicious486/moonsaml *(待执行 `moon publish` 后生效)*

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

## 2. Remote Release Checklist

1. [x] Rename module to `delicious486/moonsaml`, populate `repository = "https://github.com/delicious486/moonsaml"` in `moon.mod`, and re-verify `moon info`, `moon fmt --check`, 4-backend `moon check --deny-warn` & `moon test`, and `moon package`.
2. [ ] Push `main` and tag `v0.1.0` to https://github.com/delicious486/moonsaml using `delicious486` credentials.
3. [ ] Confirm `.github/workflows/ci.yml` passes all jobs on GitHub Actions (`ubuntu-latest`, `macos-latest`, `windows-latest` 4-backend matrix + Python & Go differential oracles).
4. [ ] Run `moon login` and `moon publish` under `delicious486` and confirm https://mooncakes.io/docs/delicious486/moonsaml renders cleanly.
5. [ ] Complete official contest registration with the live repository and Mooncakes URLs.
