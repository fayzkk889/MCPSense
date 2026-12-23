`mcpsense scan .` now finds what it used to miss, stops complaining about ordinary code, and tells you what it left out.

```
npx mcpsense@latest install
```

The same command installs and updates, on Windows, macOS and Linux, without administrator rights. Restart your AI apps afterwards. Node.js 22 or newer is required.

### What was wrong

In 0.6.1 and earlier, the scanner could give 100/100 to a JavaScript server that ran a caller's text in a shell. It did not read `.mjs`, `.cjs` and `.tsx` files at all. It also gave ordinary projects a bad score for importing `../lib` or calling a fixed web address. If you relied on a clean result, scan again.

### The scanner

- **It follows values instead of words.** For JavaScript, TypeScript, Python and Go, it looks at where a value comes from: a tool call, a web request or your own fixed text. Comments and text inside strings no longer count
- **It follows them between files.** Most servers receive a value in one file and use it in another. This works for JavaScript, TypeScript and Python
- **It finds more:** shell commands and code built from a caller's text, requests to any address, unchecked file paths, database queries, unsafe `pickle` and `yaml` loading, login keys or your whole environment being sent out, and real keys written into the code
- **It reads more files:** `.mjs`, `.cjs`, `.mts`, `.cts`, `.jsx` and `.tsx`, and `dist` or `build` when the source they were built from is not there. Most installed servers are only that
- **A folder scan now checks your packages.** It reads npm lockfiles and looks up known vulnerabilities
- **It says what it left out**, such as a `yarn.lock`, a very large file or a `dist` folder
- **One odd file no longer stops the scan.** A web app's `manifest.json`, comments in `mcp.json`, the same server name in two apps or a linked `CLAUDE.md` used to end it with an error
- A wrong name now gets a plain answer, and `mcpsense scan` on its own tells you what to type

### Protection

- `mcpsense status` lists every protected app and server right after installing, including Claude Desktop, VS Code and servers no app has started yet
- `mcpsense uninstall` no longer leaves its own in-between copies behind when you changed your settings. It keeps one copy from before MCPSense and tells you where it is
- **Mac with Homebrew:** updating Node.js no longer stops your protected servers. If that already happened to you, run the install command again
- `mcpsense uninstall` now also cleans up Codex when MCPSense was its only MCP server
- If no AI app is found, the installer says what to do next
- If MCPSense cannot save its records, for example on a full disk, it no longer blocks harmless tools, and `status` tells you about the problem

### What changes for you

- **`mcpsense scan .` now sends package names.** The names and versions of the public npm packages in your lockfile go to the public database [OSV.dev](https://osv.dev). Add `--offline` or `--no-cve` to send nothing
- **Results will differ from 0.6.1.** A build that uses the exit code can start to fail, or stop failing. Compare saved reports only if the same version made them
- A file that cannot be read is now listed in the report. Before, it ended the scan with exit code 2. A broken MCP configuration still does

### Good to know

- No scanner finds everything, and this one still misses things. On 56 small dangerous servers written after the rules, it found 44 on the first try, and it raised 2 false alarms on 52 ordinary ones. Those cases are fixed, but expect new ones
- We also tried it on real MCP packages with a published security report, comparing whether it warns about the reported kind of problem in the vulnerable version:

  | | 0.6.1 | 0.7.0, first try | 0.7.0, after we studied the misses |
  | --- | --- | --- | --- |
  | 78 npm reports | 11 | 38 | 57 |
  | 73 Python reports | 38 | 32 | 46 |

  The last column is measured on the same packages we learned from, so expect the middle one for packages it has never seen. A warning of the right kind does not prove that it points at the exact reported line. Most scans took under 2 seconds; the slowest, a 43 MB package, took 55
- It is weakest at checks that exist but can be tricked, such as an address filter with a gap
- Python and other packages outside npm lockfiles are not looked up yet, and the report says so
- Every command on mcpsense.site and in the documentation is now run by a test before release
