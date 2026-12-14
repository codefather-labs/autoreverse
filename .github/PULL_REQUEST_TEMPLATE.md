## Summary

<!-- Describe what this PR changes and why -->

## Checklist

- [ ] Deterministic core pipeline works with **AI OFF** (AI remains strictly optional)
- [ ] `npm run typecheck` passes
- [ ] `npm test` passes (new unit/integration tests added for behavior changes)
- [ ] `npm run build` succeeds
- [ ] Electron renderer security preserved (`contextIsolation: true`, `nodeIntegration: false`, sandbox-safe `preload.ts`)
- [ ] Documentation / `README.md` updated if user-facing behavior changed
