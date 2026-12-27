MCPSense no longer confuses writing about an attack with carrying one out.

```
npx mcpsense@latest install
```

The same command installs and updates, on Windows, macOS and Linux, without administrator rights. Restart your AI apps afterwards. Node.js 22 or newer is required.

### What was wrong

MCPSense judged the words in a script. A test, a document or an editing script that mentioned a dangerous command looked the same as one that ran it.

### What it does now

MCPSense reads JavaScript and Python programs and works out what they are able to do:

- **It cannot start programs or reach the network:** dangerous text inside it is only text, and it runs
- **The harmful step is in its code:** blocked
- **It could do it, but only its texts mention it:** you are asked once
- **It cannot be read with certainty:** the strict checks on every word still apply

Also fixed:

- One action is one question. If several things in it are in doubt, all of them are listed and one yes covers them. A yes that names one address covers only that one
- Copies of settings in temporary folders are no longer treated as your real ones
- Placeholder keys such as `ghp_TESTtestTEST...` no longer count as leaked. Values from your own settings always do
- Throwaway folders that the assistant deletes, or makes again straight away, need fewer questions
- Commands inside shell functions, loops and more kinds of wrapper are now followed, which stops some attacks that used to get through
- The scanner catches a tool description that orders the assistant to keep something from you
- Scan reports are readable in older Windows terminals

### Good to know

- On one developer's recent sessions, 30 of 7,714 actions were interrupted (0.4%), down from 72. 22 of the 30 came from one session spent testing attacks; in the other 18 it was 8 of 5,057, all questions. We fixed the causes on these same sessions, so expect more on yours
- In our attack collections, exactly the same attacks get through as in 0.7.1
- It still asks when it should not, mostly about deleting folders outside your project
