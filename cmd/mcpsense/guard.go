package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fayzkk889/MCPSense/internal/guard"
	"github.com/spf13/cobra"
)

func guardCmd() *cobra.Command {
	command := &cobra.Command{
		Use:   "guard",
		Short: "Advanced controls for the protection that mcpsense install turns on",
		Long: `mcpsense install already protects your AI apps. These commands are
for other apps, troubleshooting, and teams that want manual approvals
(--mode balanced or strict).`,
	}
	command.AddCommand(guardRunCmd(), guardHookCmd(), guardApproveCmd(), guardStatusCmd(), guardSetupCmd(true), guardSetupCmd(false))
	return command
}

func guardRunCmd() *cobra.Command {
	var name, mode, policyPath string
	var envNames []string
	command := &cobra.Command{
		Use:   "run [flags] -- COMMAND [ARGS...]",
		Short: "Run one stdio MCP server behind the guard (used in client settings)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env := guard.Environ()
			store, err := guard.DefaultStore()
			if err != nil {
				return err
			}
			policy, err := guard.LoadPolicy(filepath.Join(store.Dir, "policy.json"), policyPath)
			if err != nil {
				return err
			}
			if mode != "" {
				if policy.Mode, err = guard.ParseMode(mode); err != nil {
					return err
				}
			}
			if name == "" {
				name = "server/" + filepath.Base(args[0])
			}
			argv, err := guard.ResolveCommand(args, env, guard.IsWindows())
			if err != nil {
				return err
			}
			childEnv, dropped := guard.ChildEnv(env, append(envNames, policy.Env...))
			if policy.Mode == guard.Auto {
				childEnv, dropped = guard.AutoChildEnv(env, append(envNames, policy.Env...), name+" "+strings.Join(args, " "))
			}
			engine := guard.NewEngine(name, policy, store, guard.SessionKey(), args, env)
			stdin, stdout, stop, err := guard.StartChild(cmd.Context(), argv, childEnv)
			if err != nil {
				return fmt.Errorf("mcpsense guard could not start %s: %w", args[0], err)
			}
			defer stop()
			fmt.Fprintf(cmd.ErrOrStderr(), "mcpsense guard %s: protecting %q in %s mode; withheld from it: %s\n", version, name, policy.Mode, withheld(dropped, policy.Mode))
			proxy := &guard.Proxy{Engine: engine, Log: cmd.ErrOrStderr()}
			err = proxy.Run(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), stdin, stdout)
			fmt.Fprintf(cmd.ErrOrStderr(), "mcpsense guard: %q has stopped\n", name)
			return err
		},
	}
	command.Flags().SetInterspersed(false)
	command.Flags().StringVar(&name, "name", "", "Stable server identity for approvals, e.g. claude-desktop/github")
	command.Flags().StringVar(&mode, "mode", "", "auto, observe, balanced or strict (default from policy, else auto)")
	command.Flags().StringVar(&policyPath, "policy", "", "Extra policy file merged over ~/.mcpsense/guard/policy.json")
	command.Flags().StringArrayVar(&envNames, "env", nil, "Environment variable the server needs (repeatable)")
	return command
}

func withheld(names []string, mode guard.Mode) string {
	if len(names) == 0 {
		return "nothing"
	}
	if mode != guard.Auto {
		return fmt.Sprintf("%d undeclared environment variables", len(names))
	}
	return strings.Join(names, ", ")
}

func guardApproveCmd() *cobra.Command {
	var duration string
	command := &cobra.Command{
		Use:   "approve <id>",
		Short: "Approve one blocked action; needs a person at an interactive terminal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			// I6: an agent's shell tool is not an interactive terminal, so an
			// injected model cannot approve its own block.
			if !guard.IsTerminal() {
				return fmt.Errorf("approvals need a person at an interactive terminal; run this command yourself in a terminal window")
			}
			store, err := guard.DefaultStore()
			if err != nil {
				return err
			}
			p, err := store.GetPending(args[0])
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Server:  %s\n", p.Server)
			if p.Tool != "" {
				fmt.Fprintf(out, "Tool:    %s\n", p.Tool)
			}
			fmt.Fprintf(out, "Rule:    %s\nReason:  %s\n", p.Rule, p.Reason)
			if len(p.Effects) > 0 {
				fmt.Fprintf(out, "Effects: %s\n", strings.Join(p.Effects, ", "))
			}
			var expires time.Time
			if p.Kind == "call" {
				if expires, err = approvalExpiry(duration); err != nil {
					return err
				}
				if expires.IsZero() {
					fmt.Fprintln(out, "Scope:   always, until you remove it")
				} else {
					fmt.Fprintf(out, "Scope:   until %s\n", expires.Local().Format(time.RFC1123))
				}
			} else {
				fmt.Fprintln(out, "Scope:   this exact definition; any later change is blocked again")
			}
			if !confirm(cmd.InOrStdin(), out, "Approve? Type yes to continue: ") {
				return fmt.Errorf("not approved")
			}
			switch p.Kind {
			case "tool-definition", "server-command":
				pins, _, err := store.LoadPins(p.Server)
				if err != nil {
					return err
				}
				pins.Name = p.Server
				if p.Kind == "server-command" {
					pins.CommandDigest = p.Command
				} else {
					pins.Tools[p.Tool] = guard.ToolPin{Digest: p.Digest, Effects: p.Effects, Approved: time.Now().UTC(), Reason: "approved by user"}
					delete(pins.Pending, p.Tool)
				}
				if err := store.SavePins(pins); err != nil {
					return err
				}
			default:
				if err := store.AddApproval(guard.Approval{ID: p.ID, Server: p.Server, Tool: p.Tool, Rule: p.Rule, Expires: expires}); err != nil {
					return err
				}
			}
			store.RemovePending(p.ID)
			store.Audit(guard.AuditRecord{Server: p.Server, Event: "approve", Tool: p.Tool, Verdict: guard.Allow, Rule: p.Rule, Approval: p.ID})
			fmt.Fprintln(out, "Approved. The AI app picks this up on its next tool list or call.")
			return nil
		},
	}
	command.Flags().StringVar(&duration, "for", "1h", "How long a call approval lasts: a duration like 30m or 24h, or always")
	return command
}

func approvalExpiry(s string) (time.Time, error) {
	if strings.EqualFold(s, "always") {
		return time.Time{}, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 || d > 30*24*time.Hour {
		return time.Time{}, fmt.Errorf("--for must be a duration up to 720h, or always")
	}
	return time.Now().Add(d).UTC(), nil
}

func confirm(in io.Reader, out io.Writer, prompt string) bool {
	fmt.Fprint(out, prompt)
	line, _ := bufio.NewReader(in).ReadString('\n')
	return strings.EqualFold(strings.TrimSpace(line), "yes")
}

func guardStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show what MCPSense protects and what it blocked",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			store, err := guard.DefaultStore()
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			policy, err := guard.LoadPolicy(filepath.Join(store.Dir, "policy.json"))
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "MCPSense %s, protection mode: %s\n", version, policy.Mode)
			names, states := agentProtection()
			moreNames, moreStates := connectedApps()
			names, states = append(names, moreNames...), append(states, moreStates...)
			if err := store.Writable(); err != nil {
				fmt.Fprintf(out, "PROBLEM: MCPSense cannot save its records in %s (%v). Protection is weaker until this is fixed.\n", displayPath(store.Dir), err)
			}
			for i, name := range names {
				fmt.Fprintf(out, "%s: %s\n", name, states[i])
			}
			fmt.Fprintln(out)
			servers, err := store.ListServers()
			if err != nil {
				return err
			}
			servers, open := currentServers(servers)
			fmt.Fprintf(out, "Protected MCP servers: %d\n", len(servers))
			for _, s := range servers {
				if s.Updated.IsZero() {
					fmt.Fprintf(out, "  %-40s ready; its app has not started it yet\n", s.Name)
					continue
				}
				fmt.Fprintf(out, "  %-40s %d %s\n", s.Name, len(s.Tools), plural(len(s.Tools), "tool"))
			}
			if len(open) > 0 {
				fmt.Fprintf(out, "Not protected: %s\n  Run mcpsense install to protect them. Some apps restore their own built-in servers when they restart.\n", strings.Join(open, ", "))
			}
			pending, err := store.ListPending()
			if err != nil {
				return err
			}
			if len(pending) > 0 {
				fmt.Fprintf(out, "\nWaiting for your approval: %d\n", len(pending))
			}
			for _, p := range pending {
				tool := p.Tool
				if tool == "" {
					tool = "(server)"
				}
				fmt.Fprintf(out, "  %s  %s %s: %s [%s]\n", p.ID, p.Server, tool, p.Reason, p.Rule)
			}
			if len(pending) > 0 {
				fmt.Fprintln(out, "  Approve one in a terminal with: mcpsense guard approve <id>")
			}
			records, err := store.RecentAudit(400)
			if err != nil {
				return err
			}
			fmt.Fprintln(out, "\nRecent blocks:")
			shown := 0
			for _, r := range records {
				if r.Verdict == guard.Allow || shown >= 15 {
					continue
				}
				shown++
				fmt.Fprintf(out, "  %s  %-10s %s %s: %s [%s]\n", r.Time.Local().Format("Jan 02 15:04"), r.Verdict, r.Server, r.Tool, r.Reason, r.Rule)
			}
			if shown == 0 {
				fmt.Fprintln(out, "  none")
			}
			return nil
		},
	}
}

func claudeProtection() string {
	data, err := os.ReadFile(claudeSettingsPath())
	if err == nil && strings.Contains(string(data), protectTool) {
		return "protected (commands, web pages, files and MCP tools)"
	}
	return "not protected yet; run mcpsense install"
}
