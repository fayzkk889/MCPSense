## MCPSense 0.5.2

- `mcpsense mcp install` works without flags. It finds Claude Code, Claude Desktop, Cursor, Codex and Copilot and connects each one.
- Claude Code setup covers every project. Previously it wrote `.mcp.json` in one folder and waited there for approval.
- Claude Desktop setup on Windows also writes the settings folders used by packaged builds. Previously setup could report success while the app read a different file.
- `--replace` updates an existing MCPSense entry, for example to switch projects. A backup is kept.
- `npx mcpsense@latest mcp install` installs the package globally, then connects your apps.

[Setup guide](https://mcpsense.site/docs/#mcp)
