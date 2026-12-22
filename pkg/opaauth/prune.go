package opaauth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/wundergraph/cosmo/router/core"
)

// PruneResult describes the outcome of pre-planning GraphQL AST field pruning.
type PruneResult struct {
	PrunedQuery  string
	PrunedFields []string // Canonical coordinates removed, e.g. ["Order.paymentCardLast4", "User.ssn", "Order.user (empty)"]
	Changed      bool
	AllEmpty     bool
}

// PruneGraphQLQuery removes unauthorized fields (given as "TypeName.fieldName" coordinates)
// from a GraphQL query document BEFORE Cosmo Router parses, plans, or calls any subgraph.
//
// It handles:
//   - Direct fields and aliased fields (matching canonical field name, never alias)
//   - Named fragments and inline fragments (including nested fragments)
//   - Bottom-up empty selection set pruning (e.g. if `user { ssn }` loses `ssn`, `user` is
//     pruned too so Cosmo skips the cross-subgraph `users` `_entities` fetch entirely!)
//   - Removal of empty fragment definitions and unreferenced fragment spreads
//   - Removal of unused operation variable definitions so validation stays clean
//   - Preserving `allEmpty = true` when the entire root operation has no remaining fields
func PruneGraphQLQuery(
	rawQuery string,
	operationName string,
	pruneSet map[string]bool,
	schemaIdx *SchemaDirectiveIndex,
) (*PruneResult, error) {
	if rawQuery == "" || len(pruneSet) == 0 {
		return &PruneResult{PrunedQuery: rawQuery}, nil
	}

	doc, err := parser.ParseQuery(&ast.Source{Name: "client.graphql", Input: rawQuery})
	if err != nil {
		return nil, fmt.Errorf("parse query for pruning: %w", err)
	}
	if len(doc.Operations) == 0 {
		return &PruneResult{PrunedQuery: rawQuery}, nil
	}

	// Select target operation (if multiple and no operationName, fall back to Middleware ambiguity check).
	var targetOp *ast.OperationDefinition
	if len(doc.Operations) == 1 {
		targetOp = doc.Operations[0]
	} else {
		if operationName == "" {
			return &PruneResult{PrunedQuery: rawQuery}, nil
		}
		for _, op := range doc.Operations {
			if op.Name == operationName {
				targetOp = op
				break
			}
		}
		if targetOp == nil {
			return &PruneResult{PrunedQuery: rawQuery}, nil
		}
	}

	frags := make(map[string]*ast.FragmentDefinition, len(doc.Fragments))
	for _, f := range doc.Fragments {
		frags[f.Name] = f
	}

	res := &PruneResult{}
	prunedFragCache := make(map[string]bool) // fragmentName -> isEmptyAfterPruning
	pruningInProgress := make(map[string]bool)

	var pruneFragment func(f *ast.FragmentDefinition) bool
	var pruneSelSet func(parentType string, sels ast.SelectionSet) ast.SelectionSet

	pruneSelSet = func(parentType string, sels ast.SelectionSet) ast.SelectionSet {
		kept := make(ast.SelectionSet, 0, len(sels))
		for _, sel := range sels {
			switch s := sel.(type) {
			case *ast.Field:
				coord := parentType + "." + s.Name
				if pruneSet[coord] {
					res.PrunedFields = append(res.PrunedFields, coord)
					res.Changed = true
					continue
				}
				if len(s.SelectionSet) > 0 {
					childType := parentType
					if schemaIdx != nil {
						if rt, ok := schemaIdx.FieldReturnTypes[coord]; ok && rt != "" {
							childType = rt
						}
					}
					newChildren := pruneSelSet(childType, s.SelectionSet)
					if len(newChildren) == 0 {
						// Bottom-up pruning: eliminate parent field whose nested selection became empty.
						// Crucial for cross-subgraph pruning (drops `user { }` so `users` subgraph is skipped!).
						res.PrunedFields = append(res.PrunedFields, coord+" (empty)")
						res.Changed = true
						continue
					}
					s.SelectionSet = newChildren
				}
				kept = append(kept, s)

			case *ast.InlineFragment:
				fragType := parentType
				if s.TypeCondition != "" {
					fragType = s.TypeCondition
				}
				newChildren := pruneSelSet(fragType, s.SelectionSet)
				if len(newChildren) == 0 {
					res.Changed = true
					continue
				}
				s.SelectionSet = newChildren
				kept = append(kept, s)

			case *ast.FragmentSpread:
				frag, ok := frags[s.Name]
				if !ok {
					kept = append(kept, s)
					continue
				}
				isEmpty := pruneFragment(frag)
				if isEmpty {
					res.Changed = true
					continue
				}
				kept = append(kept, s)

			default:
				kept = append(kept, sel)
			}
		}
		return kept
	}

	pruneFragment = func(f *ast.FragmentDefinition) bool {
		if empty, done := prunedFragCache[f.Name]; done {
			return empty
		}
		if pruningInProgress[f.Name] {
			return false // cycle guard
		}
		pruningInProgress[f.Name] = true
		f.SelectionSet = pruneSelSet(f.TypeCondition, f.SelectionSet)
		delete(pruningInProgress, f.Name)
		isEmpty := len(f.SelectionSet) == 0
		prunedFragCache[f.Name] = isEmpty
		return isEmpty
	}

	rootType := "Query"
	switch targetOp.Operation {
	case ast.Mutation:
		rootType = "Mutation"
	case ast.Subscription:
		rootType = "Subscription"
	}

	targetOp.SelectionSet = pruneSelSet(rootType, targetOp.SelectionSet)
	if !res.Changed {
		res.PrunedQuery = rawQuery
		return res, nil
	}

	if len(targetOp.SelectionSet) == 0 {
		res.AllEmpty = true
		return res, nil
	}

	// Retain only fragments still reachable from targetOp (keeps doc valid & avoids unused fragment errors).
	usedFrags := collectUsedFragments(targetOp.SelectionSet, frags)
	keptFrags := make(ast.FragmentDefinitionList, 0, len(doc.Fragments))
	for _, f := range doc.Fragments {
		if usedFrags[f.Name] && len(f.SelectionSet) > 0 {
			keptFrags = append(keptFrags, f)
		}
	}
	doc.Fragments = keptFrags
	doc.Operations = ast.OperationList{targetOp}

	// Drop variable definitions no longer referenced anywhere in the pruned query.
	if len(targetOp.VariableDefinitions) > 0 {
		usedVars := collectUsedVariables(targetOp.SelectionSet, keptFrags)
		keptVars := make(ast.VariableDefinitionList, 0, len(targetOp.VariableDefinitions))
		for _, vd := range targetOp.VariableDefinitions {
			if usedVars[vd.Variable] {
				keptVars = append(keptVars, vd)
			}
		}
		targetOp.VariableDefinitions = keptVars
	}

	var buf strings.Builder
	formatter.NewFormatter(&buf).FormatQueryDocument(doc)
	res.PrunedQuery = buf.String()
	return res, nil
}

func collectUsedFragments(root ast.SelectionSet, frags map[string]*ast.FragmentDefinition) map[string]bool {
	used := make(map[string]bool)
	var walk func(sels ast.SelectionSet)
	walk = func(sels ast.SelectionSet) {
		for _, sel := range sels {
			switch s := sel.(type) {
			case *ast.Field:
				walk(s.SelectionSet)
			case *ast.InlineFragment:
				walk(s.SelectionSet)
			case *ast.FragmentSpread:
				if !used[s.Name] {
					used[s.Name] = true
					if f, ok := frags[s.Name]; ok {
						walk(f.SelectionSet)
					}
				}
			}
		}
	}
	walk(root)
	return used
}

func collectUsedVariables(root ast.SelectionSet, frags ast.FragmentDefinitionList) map[string]bool {
	used := make(map[string]bool)
	var walkValue func(v *ast.Value)
	walkValue = func(v *ast.Value) {
		if v == nil {
			return
		}
		if v.Kind == ast.Variable {
			used[v.Raw] = true
			return
		}
		for _, ch := range v.Children {
			walkValue(ch.Value)
		}
	}
	var walkDirs func(dirs ast.DirectiveList)
	walkDirs = func(dirs ast.DirectiveList) {
		for _, d := range dirs {
			for _, a := range d.Arguments {
				walkValue(a.Value)
			}
		}
	}
	var walk func(sels ast.SelectionSet)
	walk = func(sels ast.SelectionSet) {
		for _, sel := range sels {
			switch s := sel.(type) {
			case *ast.Field:
				for _, a := range s.Arguments {
					walkValue(a.Value)
				}
				walkDirs(s.Directives)
				walk(s.SelectionSet)
			case *ast.InlineFragment:
				walkDirs(s.Directives)
				walk(s.SelectionSet)
			case *ast.FragmentSpread:
				walkDirs(s.Directives)
			}
		}
	}
	walk(root)
	for _, f := range frags {
		walk(f.SelectionSet)
	}
	return used
}

// tryPruneRequest asks OPA (stage="prune") which GraphQL field coordinates the caller
// lacks permission to read, rewrites req.Body with the pruned AST before Cosmo validates
// or plans the query, and returns true if the response was already written (all fields pruned).
func (m *Module) tryPruneRequest(ctx core.RequestContext, req *http.Request, p *rawGQLPayload) bool {
	authInput := m.authn.ExtractAuth(req, ctx.Authentication())
	if authInput.AuthError != "" || authInput.AuthType == "none" {
		// Do not prune unauthenticated/invalid-credential requests; let Middleware return 401.
		return false
	}

	var schemaIdx *SchemaDirectiveIndex
	if execCfg := core.ExecutionConfigFromContext(req.Context()); execCfg != nil {
		schemaIdx = m.schemaCache.GetOrParse(execCfg, execCfg.Schema())
	}

	extracted, err := ExtractGraphQLOperation(p.Query, p.OperationName, string(p.Variables), schemaIdx)
	if err != nil || extracted.MultiOperationAmbiguous || len(extracted.RootFields) == 0 {
		return false
	}

	pruneIn := &PolicyInput{
		Stage: "prune",
		Request: RequestInput{
			Method:       req.Method,
			Path:         req.URL.Path,
			ClientIP:     m.authn.ExtractClientIP(req),
			Headers:      SanitizedHeaders(req),
			TimestampSec: m.clockFn().Unix(),
		},
		Auth: authInput,
		Operation: OperationInput{
			Name:                    extracted.OperationName,
			Type:                    extracted.OperationType,
			IsIntrospection:         extracted.IsIntrospection,
			MultiOperationAmbiguous: extracted.MultiOperationAmbiguous,
			RootFields:              extracted.RootFields,
			Fields:                  extracted.Fields,
			Arguments:               extracted.Arguments,
			Directives:              extracted.Directives,
			RequiredRolesFromSchema: extracted.RequiredRoles,
		},
	}

	decision := m.evaluateWithResilience(req.Context(), "prune", "", pruneIn)
	if decision == nil || len(decision.Obligations.PruneFields) == 0 {
		return false
	}

	pruneSet := make(map[string]bool, len(decision.Obligations.PruneFields))
	for _, f := range decision.Obligations.PruneFields {
		pruneSet[f] = true
	}

	pruned, err := PruneGraphQLQuery(p.Query, p.OperationName, pruneSet, schemaIdx)
	if err != nil || !pruned.Changed {
		return false
	}

	ctx.ResponseWriter().Header().Set("X-OPA-Pruned-Fields", strings.Join(pruned.PrunedFields, ","))

	if pruned.AllEmpty {
		ctx.ResponseWriter().Header().Set("X-OPA-Decision-ID", decision.DecisionID)
		writePolicyError(ctx, &Decision{
			Allow:      false,
			HTTPStatus: http.StatusForbidden,
			Code:       "ALL_FIELDS_PRUNED",
			Reasons:    []string{"no permitted fields remain after authorization pruning: " + strings.Join(pruned.PrunedFields, ", ")},
			DecisionID: decision.DecisionID,
		})
		return true
	}

	updatedPayload := rawGQLPayload{
		Query:         pruned.PrunedQuery,
		OperationName: p.OperationName,
		Variables:     p.Variables,
	}
	newBody, err := json.Marshal(updatedPayload)
	if err != nil {
		return false
	}

	req.Body = io.NopCloser(bytes.NewReader(newBody))
	req.ContentLength = int64(len(newBody))
	req.Header.Set("Content-Length", strconv.Itoa(len(newBody)))
	ctx.Set(ctxKeyRawGQL, &updatedPayload)
	return false
}
