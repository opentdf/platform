// check-jwx-api keeps implementation dependencies out of new public contracts.
package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// These released contracts remain pinned to v2 for source compatibility.
var legacy = map[string]bool{
	"sdk/options.go:WithDPoPJWK":                                 true,
	"sdk/auth/access_token_source.go:AccessTokenSource":          true,
	"sdk/auth/dpop_transport.go:DPoPTransport":                   true,
	"sdk/auth/dpop_transport.go:NewDPoPHTTPClient":               true,
	"sdk/auth/oauth/oauth.go:GetAccessToken":                     true,
	"sdk/auth/oauth/oauth.go:DoTokenExchange":                    true,
	"sdk/auth/oauth/oauth.go:DoCertExchange":                     true,
	"sdk/idp_access_token_source.go:MakeToken":                   true,
	"sdk/idp_oauth_access_token_source.go:MakeToken":             true,
	"sdk/idp_token_exchange_token_source.go:MakeToken":           true,
	"sdk/idp_cert_exchange.go:MakeToken":                         true,
	"service/pkg/auth/context_auth.go:ContextWithAuthNInfo":      true,
	"service/pkg/auth/context_auth.go:GetJWKFromContext":         true,
	"service/pkg/auth/context_auth.go:GetAccessTokenFromContext": true,
	"service/pkg/authz/role_provider.go:RoleProvider":            true,
}

func main() {
	failed := false
	for _, root := range []string{"sdk", "service"} {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if entry.Name() == "internal" || entry.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			imports := map[string]string{}
			for _, imp := range file.Imports {
				value, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					return err
				}
				alias := filepath.Base(value)
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				imports[alias] = value
			}
			check := func(name string, node ast.Node) {
				ast.Inspect(node, func(n ast.Node) bool {
					selector, ok := n.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					alias, ok := selector.X.(*ast.Ident)
					if !ok {
						return true
					}
					imp := imports[alias.Name]
					if strings.HasPrefix(imp, "github.com/lestrrat-go/jwx/") && !(legacy[path+":"+name] && strings.HasPrefix(imp, "github.com/lestrrat-go/jwx/v2/")) {
						fmt.Fprintf(os.Stderr, "%s:%s exposes %s.%s\n", path, name, imp, selector.Sel.Name)
						failed = true
					}
					return true
				})
			}
			for _, decl := range file.Decls {
				switch decl := decl.(type) {
				case *ast.FuncDecl:
					if decl.Recv != nil {
						receiver := decl.Recv.List[0].Type
						if pointer, ok := receiver.(*ast.StarExpr); ok {
							receiver = pointer.X
						}
						if name, ok := receiver.(*ast.Ident); ok && !name.IsExported() {
							continue
						}
					}
					if decl.Name.IsExported() {
						check(decl.Name.Name, decl.Type)
					}
				case *ast.GenDecl:
					for _, spec := range decl.Specs {
						if ts, ok := spec.(*ast.TypeSpec); ok && ts.Name.IsExported() {
							if st, ok := ts.Type.(*ast.StructType); ok {
								for _, field := range st.Fields.List {
									if len(field.Names) == 0 || field.Names[0].IsExported() {
										check(ts.Name.Name, field.Type)
									}
								}
							} else {
								check(ts.Name.Name, ts.Type)
							}
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}
