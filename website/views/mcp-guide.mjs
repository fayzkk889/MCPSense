export function mcpGuide({command, product}) {
  return `<section id="mcp"><h2>03 / Connect your coding assistant</h2>
    <p>Two commands. The second one finds Claude Code, Claude Desktop, Cursor, Codex and Copilot on your computer and connects MCPSense to each.</p>
    ${command('npm install -g mcpsense@latest\nmcpsense mcp install','Copy install and connect commands')}
    <p>Run it from the project you want to inspect. Requires Node.js 22+ and <strong>MCPSense 0.5.2 or newer</strong>. Go users can install with Go, then run the same second command. Your existing MCP servers and settings are kept, with a backup.</p>
    <ul>
      <li><strong>Claude Code:</strong> start a new session and run <code>/mcp</code> to check the connection. MCPSense follows whichever project you open.</li>
      <li><strong>Claude Desktop:</strong> quit it fully from the tray or menu bar, then reopen it.</li>
      <li><strong>Cursor, Codex and Copilot:</strong> restart the app and approve MCPSense if asked.</li>
    </ul>
    <p>Then ask your assistant to run <code>mcpsense_status</code>.</p>
    <div id="vscode">
      <h3>Open in VS Code</h3>
      <p>Open a local project in desktop VS Code. With Node.js 22+ and npm available, enter that project’s full folder path to review the MCPSense configuration in VS Code.</p>
      <form class="vscode-install" data-vscode-install="${product.stable}" hidden>
        <label for="vscode-project">Project folder</label>
        <input id="vscode-project" type="text" required maxlength="4096" autocomplete="off" spellcheck="false" aria-describedby="vscode-install-note">
        <button class="button primary" type="submit">Add to VS Code</button>
        <p class="vscode-status" role="status"></p>
      </form>
      <p id="vscode-install-note">The path goes directly to VS Code. First start downloads npm version ${product.stable}. Scanning is offline and read-only by default. This link sets up an editor-managed MCP connection. For the native Copilot harness or shared CLI updates, use terminal setup below.</p>
    </div>
    <h3>Choose one app or change its project</h3>
    ${command('mcpsense mcp install --client cursor','Copy Cursor MCP setup command')}
    <p>Replace <code>cursor</code> with <code>vscode</code>, <code>copilot</code>, <code>claude-code</code>, <code>claude-desktop</code> or <code>codex</code>. Except in Claude Code, each connection covers one project. To switch, open the other project and add <code>--replace</code>. Other clients that support local stdio MCP can use the command and arguments printed by <code>mcpsense mcp config --client generic --root .</code> in their own settings. Restart the client’s MCP connection after setup.</p>
    <p>For OpenCode, see the <a href="${product.github}/blob/main/docs/mcp.md#connect-once">connection guide</a> for the 1.x and V2 configuration formats.</p>
    <h3>Ask for one real inspection</h3>
    <p>For a first scan in any client, connect a disposable project and run <code>mcpsense init --example</code> in its folder. Then ask your assistant:</p>
    <blockquote>Use <code>mcpsense_scan</code> to scan <code>mcp.json</code> with <code>mode: "manifest"</code>, <code>offline: true</code>, and <code>severity: "info"</code>. Give me the findings and what was inspected.</blockquote>
    <p><a href="/blog/first-mcp-scan-in-your-assistant/">Try a guided scan with a finding and a fix →</a></p>
    <h3>Permissions start small</h3>
    <p>The default server is <strong>offline and read-only</strong>, scoped to the selected root. It does not start commands found in inspected configurations or silently accept baselines. Optional network, executable startup and file-writing grants must be explicitly enabled at setup and requested by the operation. A reviewed baseline also requires human approval. A running assistant or authorized child process is not an OS sandbox.</p>
    <p>Clients that support MCP Apps can display an optional findings panel. Other clients receive the same structured report and readable findings.</p>
    <h3>Update once for both interfaces</h3>
    ${command('mcpsense update\nmcpsense version','Copy shared CLI and MCP update commands')}
    <p>Restart the client’s MCP connection to load the installed update. The client configuration continues to use the same installed command. A running connection does not silently replace its engine.</p>
    <p><a href="${product.github}/blob/main/docs/mcp.md">Full client, permission and generic stdio setup guide →</a></p>
  </section>`;
}
