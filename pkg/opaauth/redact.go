package opaauth

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/wundergraph/graphql-go-tools/v2/pkg/engine/resolve"
)

// opaFieldValueRenderer implements resolve.FieldValueRenderer for OPA-driven
// unconditional field-level masking/nullification (when a decision returns allow=true
// with obligations.redact_fields). Note: resolve.FieldValue does not include sibling
// fields like object.id, so per-object ownership checks run in OnOriginResponse.
type opaFieldValueRenderer struct {
	redactFields map[string]string
}

func newOPAFieldValueRenderer(redactFields map[string]string) resolve.FieldValueRenderer {
	return &opaFieldValueRenderer{redactFields: redactFields}
}

func (r *opaFieldValueRenderer) RenderFieldValue(_ *resolve.Context, value resolve.FieldValue, out io.Writer) error {
	coord := value.ParentType + "." + value.Name
	if strategy, shouldRedact := r.redactFields[coord]; shouldRedact {
		if strategy == "null" && value.IsNullable {
			_, err := out.Write([]byte("null"))
			return err
		}
		if value.Type == "String" || value.Type == "ID" || !value.IsNullable {
			_, err := out.Write([]byte(`"***REDACTED***"`))
			return err
		}
		_, err := out.Write([]byte("null"))
		return err
	}

	if value.Type == "String" || value.Type == "ID" || value.IsEnum {
		if len(value.Data) == 0 {
			_, err := out.Write([]byte("null"))
			return err
		}
		if value.Data[0] == '"' || string(value.Data) == "null" {
			_, err := out.Write(value.Data)
			return err
		}
		b, err := json.Marshal(string(value.Data))
		if err != nil {
			return err
		}
		_, err = out.Write(b)
		return err
	}
	_, err := out.Write(value.Data)
	return err
}

// applyPostOriginRedaction inspects JSON subgraph responses (including lists and
// Federation _entities arrays), evaluates each User/Order object against OPA with
// input.stage="post_origin" and input.resource=<object>, and redacts/nullifies
// unauthorized fields according to decision.Obligations.RedactFields while keeping
// the caller's own fields intact.
func (m *Module) applyPostOriginRedaction(
	ctx context.Context,
	resp *http.Response,
	subgraph string,
	baseInput *PolicyInput,
) *http.Response {
	if resp == nil || resp.Body == nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if !strings.Contains(ct, "application/json") {
		return nil
	}
	// Only inspect responses for subgraphs where row-level ownership redaction applies.
	if subgraph != "users" && subgraph != "orders" {
		return nil
	}

	bodyBytes, isGzip, err := readSubgraphBody(resp)
	if err != nil {
		return nil
	}

	var envelope map[string]any
	if err := json.Unmarshal(bodyBytes, &envelope); err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		return resp
	}
	dataMap, ok := envelope["data"].(map[string]any)
	if !ok || dataMap == nil {
		resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		return resp
	}

	changed := false
	evalAndRedact := func(typeName string, obj map[string]any) {
		if obj == nil {
			return
		}
		if tn, ok := obj["__typename"].(string); ok && tn != "" {
			typeName = tn
		}
		resInput := *baseInput
		resInput.Stage = "post_origin"
		resInput.Subgraph = subgraph
		resInput.Resource = map[string]any{
			"type": typeName,
			"id":   obj["id"],
		}
		if tid, ok := obj["tenantId"]; ok {
			resInput.Resource["tenant_id"] = tid
		}

		d := m.evaluateWithResilience(ctx, "post_origin", subgraph, &resInput)
		if d == nil || len(d.Obligations.RedactFields) == 0 {
			return
		}
		prefix := typeName + "."
		for coord, strategy := range d.Obligations.RedactFields {
			if !strings.HasPrefix(coord, prefix) {
				continue
			}
			fieldName := strings.TrimPrefix(coord, prefix)
			if _, exists := obj[fieldName]; !exists {
				continue
			}
			if strategy == "mask" {
				obj[fieldName] = "***REDACTED***"
			} else {
				obj[fieldName] = nil
			}
			changed = true
		}
	}

	for key, val := range dataMap {
		switch key {
		case "user":
			if obj, ok := val.(map[string]any); ok {
				evalAndRedact("User", obj)
			}
		case "users":
			if arr, ok := val.([]any); ok {
				for _, item := range arr {
					if obj, ok := item.(map[string]any); ok {
						evalAndRedact("User", obj)
					}
				}
			}
		case "_entities":
			if arr, ok := val.([]any); ok {
				for _, item := range arr {
					if obj, ok := item.(map[string]any); ok {
						tn, _ := obj["__typename"].(string)
						if tn != "" {
							evalAndRedact(tn, obj)
						}
					}
				}
			}
		}
	}

	if !changed {
		// Restore original body unchanged.
		if isGzip {
			resp.Header.Del("Content-Encoding")
		}
		resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		resp.ContentLength = int64(len(bodyBytes))
		resp.Header.Set("Content-Length", strconv.Itoa(len(bodyBytes)))
		return resp
	}

	updated, err := json.Marshal(envelope)
	if err != nil {
		resp.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		return resp
	}
	if isGzip {
		resp.Header.Del("Content-Encoding")
	}
	resp.Body = io.NopCloser(bytes.NewReader(updated))
	resp.ContentLength = int64(len(updated))
	resp.Header.Set("Content-Length", strconv.Itoa(len(updated)))
	return resp
}

func readSubgraphBody(resp *http.Response) ([]byte, bool, error) {
	isGzip := strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip")
	orig := resp.Body
	defer orig.Close()

	var reader io.Reader = orig
	if isGzip {
		gz, err := gzip.NewReader(orig)
		if err != nil {
			return nil, false, err
		}
		defer gz.Close()
		reader = gz
	}
	b, err := io.ReadAll(io.LimitReader(reader, 8<<20))
	return b, isGzip, err
}
