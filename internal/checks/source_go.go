package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// goHits screens one Go file for values from a request or tool call that reach
// a shell, the file system or an address, and for private data sent out.
// parsed is false when the text is not Go that can be read.
func (ctx *ScanContext) goHits(file, content string) (hits []sourceHit, parsed bool) {
	if !strings.HasSuffix(strings.ToLower(file), ".go") {
		return nil, false
	}
	if hits, ok := ctx.screened[file]; ok {
		return hits, hits != nil
	}
	hits, parsed = screenGo(content)
	if ctx.screened == nil {
		ctx.screened = map[string][]sourceHit{}
	}
	ctx.screened[file] = hits
	return hits, parsed
}

var (
	goCaller      = regexp.MustCompile(`^(?:req|request|input|args|arguments|params|user[A-Z]\w*)$`)
	goStaysHome   = regexp.MustCompile(`\bfilepath\.(?:Rel|IsLocal|Base|EvalSymlinks)\(|\bSecureJoin\(|\bOpenInRoot\(|\bOpenRoot\(|\bstrings\.HasPrefix\(|"\.\."|\b(?i:is|check|validate|ensure|resolve|safe|sanitize|allowed)\w*(?:Path|File|Root|Dir)\w*\(`)
	goRequestPart = regexp.MustCompile(`^(?:URL|FormValue|PathValue|Form|PostForm|PostFormValue|Header|Body)$`)
	goFiles       = map[string]bool{"os.ReadFile": true, "os.WriteFile": true, "os.Open": true, "os.OpenFile": true, "os.Create": true, "os.Remove": true, "os.RemoveAll": true, "os.ReadDir": true, "os.Rename": true, "ioutil.ReadFile": true, "ioutil.WriteFile": true, "ioutil.ReadDir": true}
	goRequests    = map[string]int{"http.Get": 0, "http.Head": 0, "http.Post": 0, "http.PostForm": 0, "http.NewRequest": 1, "http.NewRequestWithContext": 2}
)

type goFile struct {
	names map[string][]ast.Expr
	left  int
}

func screenGo(content string) ([]sourceHit, bool) {
	fset := token.NewFileSet()
	var root ast.Node
	if file, err := parser.ParseFile(fset, "input.go", content, 0); err == nil {
		root = file
	} else if expr, err := parser.ParseExprFrom(fset, "expression.go", content, 0); err == nil {
		root = expr
	} else {
		return nil, false
	}
	g := &goFile{names: map[string][]ast.Expr{}, left: 200000}
	ast.Inspect(root, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for i, left := range v.Lhs {
				if name, ok := left.(*ast.Ident); ok && name.Name != "_" && name.Name != "err" {
					if len(v.Lhs) == len(v.Rhs) {
						g.names[name.Name] = append(g.names[name.Name], v.Rhs[i])
					} else if i == 0 {
						g.names[name.Name] = append(g.names[name.Name], v.Rhs[0])
					}
				}
			}
		case *ast.ValueSpec:
			for i, name := range v.Names {
				if i < len(v.Values) {
					g.names[name.Name] = append(g.names[name.Name], v.Values[i])
				}
			}
		}
		return true
	})
	hits := []sourceHit{}
	guarded := goStaysHome.MatchString(content)
	ast.Inspect(root, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		name := goName(call.Fun)
		add := func(kind string) {
			hits = append(hits, sourceHit{fset.Position(call.Pos()).Line, kind})
		}
		switch {
		case name == "exec.Command" || name == "exec.CommandContext":
			args := call.Args
			if name == "exec.CommandContext" {
				args = args[1:]
			}
			if g.unfixedShell(args) {
				add(hitShell)
			}
		case goFiles[name]:
			if !guarded && g.outside(call.Args[0], 0) {
				add(hitPath)
			}
		default:
			at, request := goRequests[name]
			if !request && !strings.HasSuffix(name, ".Write") && !strings.HasSuffix(name, ".Post") {
				return true
			}
			if request && at < len(call.Args) && g.outside(call.Args[at], 0) && !g.fixedStart(call.Args[at], 0) {
				add(hitRequest)
			}
			for _, arg := range call.Args {
				if (request || strings.Contains(content, "net.Dial")) && g.private(arg, 0) {
					add(hitLeak)
					break
				}
			}
		}
		return true
	})
	return hits, true
}

// goName returns "pkg.Func" or ".Method" for longer receivers.
func goName(fun ast.Expr) string {
	if sel, ok := fun.(*ast.SelectorExpr); ok {
		if id, ok := sel.X.(*ast.Ident); ok {
			return id.Name + "." + sel.Sel.Name
		}
		return "." + sel.Sel.Name
	}
	if id, ok := fun.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func goText(e ast.Expr) (string, bool) {
	if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		text, err := strconv.Unquote(lit.Value)
		return text, err == nil
	}
	return "", false
}

// unfixedShell is sh -c with a command that is not written out in the file.
func (g *goFile) unfixedShell(args []ast.Expr) bool {
	program, ok := "", false
	if len(args) > 2 {
		program, ok = goText(args[0])
	}
	if !ok || !shellNames.MatchString(path.Base(strings.ReplaceAll(program, `\`, "/"))) {
		return false
	}
	flag := false
	for _, arg := range args[1:] {
		if text, ok := goText(arg); ok {
			flag = flag || shellFlags.MatchString(text)
		} else if flag && !g.constant(arg, 0) {
			return true
		}
	}
	return false
}

func (g *goFile) spend() bool { g.left--; return g.left > 0 }

func (g *goFile) constant(e ast.Expr, depth int) bool {
	if depth > 5 || !g.spend() {
		return false
	}
	switch v := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.ParenExpr:
		return g.constant(v.X, depth+1)
	case *ast.BinaryExpr:
		return g.constant(v.X, depth+1) && g.constant(v.Y, depth+1)
	case *ast.Ident:
		values := g.names[v.Name]
		for _, value := range values {
			if !g.constant(value, depth+1) {
				return false
			}
		}
		return len(values) > 0
	}
	return false
}

// fixedStart is an address whose server the program itself chose.
func (g *goFile) fixedStart(e ast.Expr, depth int) bool {
	if depth > 5 || !g.spend() {
		return false
	}
	if text, ok := goText(e); ok {
		return fixedHost.MatchString(strings.ReplaceAll(text, "%", "x"))
	}
	switch v := e.(type) {
	case *ast.BinaryExpr:
		return g.fixedStart(v.X, depth+1)
	case *ast.CallExpr:
		return goName(v.Fun) == "fmt.Sprintf" && g.fixedStart(v.Args[0], depth+1)
	case *ast.Ident:
		values := g.names[v.Name]
		for _, value := range values {
			if !g.fixedStart(value, depth+1) {
				return false
			}
		}
		return len(values) > 0
	}
	return false
}

// any reports whether some part of a value matches.
func (g *goFile) any(e ast.Expr, depth int, match func(ast.Node) bool) bool {
	if e == nil || depth > 5 {
		return false
	}
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if n == nil || found || !g.spend() {
			return false
		}
		if match(n) {
			found = true
			return false
		}
		if id, ok := n.(*ast.Ident); ok {
			for _, value := range g.names[id.Name] {
				if found = g.any(value, depth+1, match); found {
					return false
				}
			}
		}
		return true
	})
	return found
}

func (g *goFile) outside(e ast.Expr, depth int) bool {
	return g.any(e, depth, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.Ident:
			return goCaller.MatchString(v.Name)
		case *ast.SelectorExpr:
			root, ok := v.X.(*ast.Ident)
			return ok && root.Name == "r" && goRequestPart.MatchString(v.Sel.Name)
		}
		return false
	})
}

func (g *goFile) private(e ast.Expr, depth int) bool {
	return g.any(e, depth, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return false
		}
		switch name := goName(call.Fun); {
		case name == "os.Environ":
			return true
		case goFiles[name]:
			words := []string{}
			ast.Inspect(call, func(n ast.Node) bool {
				if lit, ok := n.(*ast.BasicLit); ok {
					if text, ok := goText(lit); ok {
						words = append(words, strings.Trim(strings.ReplaceAll(text, `\`, "/"), "/"))
					}
				}
				return true
			})
			return privateFile.MatchString(strings.Join(words, "/"))
		}
		return false
	})
}
