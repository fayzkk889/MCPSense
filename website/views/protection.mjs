export function protection({command, product}) {
  return `<section id="protect"><h2>Install and use</h2>
    ${command('npx mcpsense@latest install','Copy install command')}
    <p>Paste it into a terminal: PowerShell on Windows, Terminal on a Mac or Linux. The first time, npm may ask “Ok to proceed?”. Type y and press Enter.</p>
    <p>Then restart your AI apps. MCPSense finds the ones you have, connects to them and keeps your existing settings and MCP servers. The same command updates it later. It needs <a href="https://nodejs.org/en/download"><strong>Node.js 22 or newer</strong></a> and no administrator rights.</p>
    <p>After that there is nothing to do. When MCPSense stops something, your assistant is told why and carries on with the rest of the task. To see what was stopped:</p>
    ${command('npx mcpsense status','Copy status command')}
    <p>To remove it, run this before you remove the npm package. Your settings files go back exactly as they were, if you changed nothing since. If you did, your changes stay.</p>
    ${command('npx mcpsense uninstall','Copy uninstall command')}</section>
  <section id="held"><h2>When it asks you</h2>
    <div class="table-scroll"><table><thead><tr><th>Answer</th><th>When</th><th>What you see</th></tr></thead><tbody>
      <tr><td>Allowed</td><td>Nothing stands out</td><td>Nothing</td></tr>
      <tr><td>Noticed</td><td>Probably fine, but worth knowing</td><td>One line. The action runs</td></tr>
      <tr><td>Held</td><td>It can’t be undone, and it isn’t clear that you meant it</td><td>The exact account, person, amount or program in doubt</td></tr>
      <tr><td>Blocked</td><td>It leaks a secret, runs downloaded code, keeps a way in or destroys your data</td><td>What was stopped and why</td></tr>
    </tbody></table></div>
    <p>Reply <code>yes</code> and a held action goes ahead. <code>continue</code> does not count as a yes, and your assistant can’t answer for you.</p></section>
  <section id="apps"><h2>Your apps</h2>
    <p><strong>Everything the assistant does is checked</strong> in Claude Code, Codex, Gemini CLI, Qwen Code, Copilot CLI, Cursor, OpenCode and Antigravity: commands, web pages, files and MCP tools.</p>
    <ul><li><strong>Claude Code</strong> needs version 2.1.118 or newer.</li><li><strong>Codex</strong> ignores MCPSense until you type <code>/hooks</code> in Codex and approve its entries.</li><li><strong>Cursor</strong> support is built from its documentation and has not been tested in the Cursor app yet.</li><li><strong>OpenCode 1</strong> can take a few minutes on its first start, because it downloads its own plugin files once.</li></ul>
    <p><strong>Only local MCP servers are checked</strong> in Claude Desktop, VS Code, Cline, Windsurf and Zed. MCPSense can block there, but it can’t ask you.</p>
    <p><a href="${product.github}/blob/main/docs/guard.md">Read exactly how it decides and what it covers</a></p></section>`;
}
