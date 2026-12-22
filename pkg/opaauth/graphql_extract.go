package opaauth

import (
	"encoding/json"
	"sort"
	"strconv"
	"sync"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

// SchemaDirectiveIndex stores parsed custom authorization directives from a composed Router ExecutionConfig SDL.
type SchemaDirectiveIndex struct {
	// Directives maps "TypeName.fieldName" -> ["@public", "@requiresMFA", "@internalOnly", ...]
	Directives map[string][]string
	// RequiredRoles maps "TypeName.fieldName" -> role name from @requiresRole(role: "...")
	RequiredRoles map[string]string
	// Types maps parent "TypeName.fieldName" -> unwrapped return type name (for nested field traversal).
	FieldReturnTypes map[string]string
}

// SchemaCache caches parsed SchemaDirectiveIndex keyed by ExecutionConfig pointer (bounded).
type SchemaCache struct {
	mu      sync.RWMutex
	entries map[any]*SchemaDirectiveIndex
	maxSize int
}

func NewSchemaCache(maxSize int) *SchemaCache {
	if maxSize <= 0 {
		maxSize = 16
	}
	return &SchemaCache{
		entries: make(map[any]*SchemaDirectiveIndex),
		maxSize: maxSize,
	}
}

func (sc *SchemaCache) GetOrParse(cacheKey any, sdl string) *SchemaDirectiveIndex {
	if cacheKey == nil || sdl == "" {
		return nil
	}
	sc.mu.RLock()
	if idx, ok := sc.entries[cacheKey]; ok {
		sc.mu.RUnlock()
		return idx
	}
	sc.mu.RUnlock()

	idx := parseSchemaDirectives(sdl)

	sc.mu.Lock()
	if len(sc.entries) >= sc.maxSize {
		clear(sc.entries)
	}
	sc.entries[cacheKey] = idx
	sc.mu.Unlock()
	return idx
}

func parseSchemaDirectives(sdl string) *SchemaDirectiveIndex {
	idx := &SchemaDirectiveIndex{
		Directives:       make(map[string][]string),
		RequiredRoles:    make(map[string]string),
		FieldReturnTypes: make(map[string]string),
	}
	doc, err := parser.ParseSchema(&ast.Source{Name: "router-schema.graphql", Input: sdl})
	if err != nil || doc == nil {
		return idx
	}
	for _, def := range doc.Definitions {
		for _, field := range def.Fields {
			key := def.Name + "." + field.Name
			if field.Type != nil {
				idx.FieldReturnTypes[key] = unwrapTypeName(field.Type)
			}
			for _, dir := range field.Directives {
				idx.Directives[key] = append(idx.Directives[key], "@"+dir.Name)
				if dir.Name == "requiresRole" {
					if arg := dir.Arguments.ForName("role"); arg != nil && arg.Value != nil {
						idx.RequiredRoles[key] = arg.Value.Raw
					}
				}
			}
		}
	}
	return idx
}

func unwrapTypeName(t *ast.Type) string {
	for t.Elem != nil {
		t = t.Elem
	}
	return t.NamedType
}

// ExtractedOperation holds canonical AST details extracted from a GraphQL request document + variables.
type ExtractedOperation struct {
	OperationType           string
	OperationName           string
	IsIntrospection         bool
	MultiOperationAmbiguous bool
	RootFields              []string
	Fields                  []string
	Arguments               map[string]map[string]any
	Directives              map[string][]string
	RequiredRoles           map[string]string
}

// ExtractGraphQLOperation parses the operation document, resolves named & inline fragments,
// ignores aliases (recording canonical field names only!), resolves literal and variable arguments,
// and attaches schema directives for all referenced fields.
func ExtractGraphQLOperation(
	content string,
	operationName string,
	variablesJSON string,
	schemaIdx *SchemaDirectiveIndex,
) (*ExtractedOperation, error) {
	out := &ExtractedOperation{
		Arguments:     make(map[string]map[string]any),
		Directives:    make(map[string][]string),
		RequiredRoles: make(map[string]string),
	}
	if content == "" {
		return out, nil
	}

	doc, err := parser.ParseQuery(&ast.Source{Name: "operation.graphql", Input: content})
	if err != nil {
		return nil, err
	}

	var vars map[string]any
	if variablesJSON != "" && variablesJSON != "null" {
		_ = json.Unmarshal([]byte(variablesJSON), &vars)
	}

	var op *ast.OperationDefinition
	if len(doc.Operations) == 0 {
		return out, nil
	} else if len(doc.Operations) == 1 {
		op = doc.Operations[0]
	} else {
		if operationName == "" {
			out.MultiOperationAmbiguous = true
			return out, nil
		}
		for _, candidate := range doc.Operations {
			if candidate.Name == operationName {
				op = candidate
				break
			}
		}
		if op == nil {
			out.MultiOperationAmbiguous = true
			return out, nil
		}
	}

	out.OperationType = string(op.Operation)
	out.OperationName = op.Name
	if out.OperationName == "" {
		out.OperationName = operationName
	}

	rootType := "Query"
	switch op.Operation {
	case ast.Mutation:
		rootType = "Mutation"
	case ast.Subscription:
		rootType = "Subscription"
	}

	// Collect default variable values from operation definition.
	resolvedVars := make(map[string]any, len(vars)+len(op.VariableDefinitions))
	for _, vd := range op.VariableDefinitions {
		if vd.DefaultValue != nil {
			resolvedVars[vd.Variable] = evalASTValue(vd.DefaultValue, nil)
		}
	}
	for k, v := range vars {
		resolvedVars[k] = v
	}

	fragments := make(map[string]*ast.FragmentDefinition, len(doc.Fragments))
	for _, f := range doc.Fragments {
		fragments[f.Name] = f
	}

	rootFieldSet := make(map[string]struct{})
	fieldSet := make(map[string]struct{})
	visitedFragments := make(map[string]struct{})

	var walk func(parentType string, sels ast.SelectionSet, isRoot bool)
	walk = func(parentType string, sels ast.SelectionSet, isRoot bool) {
		for _, sel := range sels {
			switch s := sel.(type) {
			case *ast.Field:
				canonicalName := s.Name // Always canonical name, never s.Alias (prevents alias bypass!).
				if canonicalName == "__schema" || canonicalName == "__type" {
					out.IsIntrospection = true
				}
				fieldPath := parentType + "." + canonicalName
				fieldSet[fieldPath] = struct{}{}
				if isRoot {
					rootFieldSet[canonicalName] = struct{}{}
				}

				if len(s.Arguments) > 0 {
					argsMap := out.Arguments[fieldPath]
					if argsMap == nil {
						argsMap = make(map[string]any, len(s.Arguments))
						out.Arguments[fieldPath] = argsMap
					}
					for _, arg := range s.Arguments {
						argsMap[arg.Name] = evalASTValue(arg.Value, resolvedVars)
					}
				}

				if schemaIdx != nil {
					if dirs, ok := schemaIdx.Directives[fieldPath]; ok && len(dirs) > 0 {
						out.Directives[fieldPath] = dirs
					}
					if role, ok := schemaIdx.RequiredRoles[fieldPath]; ok && role != "" {
						out.RequiredRoles[fieldPath] = role
					}
					if nextType, ok := schemaIdx.FieldReturnTypes[fieldPath]; ok && len(s.SelectionSet) > 0 {
						walk(nextType, s.SelectionSet, false)
						continue
					}
				}
				if len(s.SelectionSet) > 0 {
					// Fallback when schema type index is unavailable: walk with unknown child type.
					walk(parentType, s.SelectionSet, false)
				}

			case *ast.InlineFragment:
				fragType := parentType
				if s.TypeCondition != "" {
					fragType = s.TypeCondition
				}
				walk(fragType, s.SelectionSet, isRoot)

			case *ast.FragmentSpread:
				if _, seen := visitedFragments[s.Name]; seen {
					continue // Guard against cyclic fragment spreads.
				}
				frag, ok := fragments[s.Name]
				if !ok {
					continue
				}
				visitedFragments[s.Name] = struct{}{}
				fragType := parentType
				if frag.TypeCondition != "" {
					fragType = frag.TypeCondition
				}
				walk(fragType, frag.SelectionSet, isRoot)
				delete(visitedFragments, s.Name)
			}
		}
	}

	walk(rootType, op.SelectionSet, true)

	for f := range rootFieldSet {
		out.RootFields = append(out.RootFields, f)
	}
	sort.Strings(out.RootFields)

	for f := range fieldSet {
		out.Fields = append(out.Fields, f)
	}
	sort.Strings(out.Fields)

	return out, nil
}

func evalASTValue(val *ast.Value, vars map[string]any) any {
	if val == nil {
		return nil
	}
	switch val.Kind {
	case ast.Variable:
		if vars != nil {
			if v, ok := vars[val.Raw]; ok {
				return v
			}
		}
		return nil
	case ast.IntValue:
		if i, err := strconv.ParseInt(val.Raw, 10, 64); err == nil {
			return i
		}
		return val.Raw
	case ast.FloatValue:
		if f, err := strconv.ParseFloat(val.Raw, 64); err == nil {
			return f
		}
		return val.Raw
	case ast.StringValue, ast.BlockValue, ast.EnumValue:
		return val.Raw
	case ast.BooleanValue:
		return val.Raw == "true"
	case ast.NullValue:
		return nil
	case ast.ListValue:
		arr := make([]any, 0, len(val.Children))
		for _, ch := range val.Children {
			arr = append(arr, evalASTValue(ch.Value, vars))
		}
		return arr
	case ast.ObjectValue:
		obj := make(map[string]any, len(val.Children))
		for _, ch := range val.Children {
			obj[ch.Name] = evalASTValue(ch.Value, vars)
		}
		return obj
	default:
		return val.Raw
	}
}
