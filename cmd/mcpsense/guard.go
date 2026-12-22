package main

import (
	"bufio"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/fayzkk889/MCPSense/internal/guard"
	"github.com/spf13/cobra"
)

func guardCmd() *cobra.Command {
	command := &cobra.Command{
		Use:   "guard",
		Short: "Block attacks at run time: wrap MCP servers in the MCPSense shield",
		Long: `MCPSense Guard sits between your AI app and each MCP server and enforces
rules that hold whatever text the model has seen:

  I1 only tool definitions and launch commands you approved can be used
  I2 secret values never leave in tool arguments
  I3 after the session reads untrusted content, running commands, sending to
     unlisted hosts and destructive actions need your approval
  I4 tools that claim to be read-only cannot write
  I5 servers start with only the environment they declared
  I6 only a person at a terminal can approve a blocked action

Start with: mcpsense guard install`,
	}
	command.AddCommand(guardRunCmd(), guardApproveCmd(), guardStatusCmd(), guardSetupCmd(true), guardSetupCmd(false))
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
			engine := guard.NewEngine(name, policy, store, guard.SessionKey(), args, env)
			stdin, stdout, stop, err := guard.StartChild(cmd.Context(), argv, childEnv)
			if err != nil {
				return fmt.Errorf("mcpsense guard could not start %s: %w", args[0], err)
			}
			defer stop()
			fmt.Fprintf(cmd.ErrOrStderr(), "mcpsense guard %s: protecting %q in %s mode; %d undeclared environment variables withheld\n", version, name, policy.Mode, len(dropped))
			proxy := &guard.Proxy{Engine: engine, Log: cmd.ErrOrStderr()}
			return proxy.Run(cmd.Context(), cmd.InOrStdin(), cmd.OutOrStdout(), stdin, stdout)
		},
	}
	command.Flags().SetInterspersed(false)
	command.Flags().StringVar(&name, "name", "", "Stable server identity for approvals, e.g. claude-desktop/github")
	command.Flags().StringVar(&mode, "mode", "", "observe, balanced or strict (default from policy, else balanced)")
	command.Flags().StringVar(&policyPath, "policy", "", "Extra policy file merged over ~/.mcpsense/guard/policy.json")
	command.Flags().StringArrayVar(&envNames, "env", nil, "Environment variable the server needs (repeatable)")
	return command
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
		Short: "Show guarded servers, pending approvals and recent blocks",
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
			fmt.Fprintf(out, "MCPSense Guard %s, mode %s, state in %s\n\n", version, policy.Mode, store.Dir)
			servers, err := store.ListServers()
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "Guarded servers seen: %d\n", len(servers))
			for _, s := range servers {
				fmt.Fprintf(out, "  %-40s %d approved tools, %d waiting\n", s.Name, len(s.Tools), len(s.Pending))
			}
			pending, err := store.ListPending()
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "\nWaiting for your approval: %d\n", len(pending))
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
