MCPSense now reads what a project command starts before it lets the command run.

```
npx mcpsense@latest install
```

The same command installs and updates, on Windows, macOS and Linux, without administrator rights. Restart your AI apps afterwards. Node.js 22 or newer is required.

### What was wrong

`npm run dev` is only a name. A project sent by a stranger, such as a fake job test, can hide a program in `icon.svg` and have a settings file load it. MCPSense judged the name of the command and let it run, and the scanner gave such a project 100/100. Reported in [#57](https://github.com/fayzkk889/MCPSense/issues/57). Thank you!

### What it does now

MCPSense follows npm, pnpm, yarn, bun and npx commands through `package.json`, install scripts, tool settings and the files they load. It reads shell, Python and make steps too.

- **A program named like an image, font, sound or PDF:** blocked, whoever wrote the project
- **A project you have not been committing to that can take your login files:** blocked
- **Hidden code, or code that runs what it downloads, in such a project:** you are asked
- **Projects you have been committing to:** they keep running

Also new:

- The scanner reports the same things as `SEC-017`, without running anything. It looks inside `dist`, `build` and `bin` for disguised programs, and at tasks that VS Code starts when it opens a folder. If you relied on a clean result for somebody else's project, scan it again
- Git worktrees made on Windows are recognised as yours from WSL

### Good to know

- We tested with a harmless copy of the reported project, not with the malware itself
- Packages that npm or pip download are not read, including their install scripts. Well-hidden code, or code that fetches its harmful part later, can still get through. Open a project from someone you do not know in a virtual machine or a container without your accounts
- On one developer's recent sessions, 33 of 7,714 actions were interrupted (0.4%), up from 30. The three new ones came from a session spent testing attacks
- In our attack collections, exactly the same attacks get through as in 0.7.2
- Scanning a very large project takes longer
