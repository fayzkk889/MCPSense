MCPSense blocked too much ordinary work. This version fixes the reason, not only the cases.

```
npx mcpsense@latest install
```

The same command installs and updates, on Windows, macOS and Linux, without administrator rights. Restart your AI apps afterwards. Node.js 22 or newer is required.

### What was wrong

After the assistant had read a web page, MCPSense treated "I cannot explain this" the same as "this is dangerous". It blocked pushes to your own repository, calls to your own website and harmless scripts, and saying yes did not help.

### What it does now

- **Harmful actions are blocked,** and a yes cannot release them: leaked credentials, downloaded code that runs at once, remote control, wiping your files, and anything sent to an address that came from an attack
- **Unexplained actions wait for you.** An unknown address, a new git remote or deleting a folder outside the project is now a question. "Yes, push it to main" counts as an answer
- **Your own things run.** Your project's website, pages on your own computer and temporary folders the assistant made need no yes
- A branch name such as `HEAD:main` is no longer read as another computer, and a variable such as `os.Stdin` no longer as a web address
- `npx vercel inspect` and similar tools that look at a page no longer count as installing code from it
- Notes that mention an account and a change no longer set off the payment warning. A new account number, close by, still does
- When GitHub or npm limits requests, `mcpsense update` and `mcpsense version --check` say so and tell you what to run
- If a settings file has comments, common in VS Code, the installer now says that app is not protected yet and what to do. It used to say there were no servers to protect

### Good to know

- **Some attacks that were blocked are now a question.** Read what is in doubt before you say yes. In apps where MCPSense cannot ask you, they stay blocked
- On one developer's recent sessions, 72 of 7,714 actions were interrupted (0.9%), down from 88. Most came from one session spent testing attacks; in the other 18 it was 12 of 5,057, down from 24. We fixed the causes on these same sessions, so expect somewhat more on yours
- We used to say 0.3%, measured on sessions the rules had been adjusted on. That was too kind
- It still asks when it should not, mostly about deleting folders outside your project
