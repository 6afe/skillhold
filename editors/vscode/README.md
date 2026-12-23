# SkillHold for VS Code

Right-click a skill folder → **SkillHold: Scan Folder**, or run
**SkillHold: Doctor** to scan installed skills. Same engine as the CLI:
https://github.com/6afe/skillhold

Publishing note: package with `npx @vscode/vsce package` from this folder;
the extension bundles `../../src`, so copy `src/` in before packaging or
publish from a release tarball that includes it.
