package intercept

import (
	"testing"
)

func TestInterceptTypeString(t *testing.T) {
	tests := []struct {
		t    InterceptType
		want string
	}{
		{UserInput, "USER_INPUT"},
		{LLMRequest, "LLM_REQUEST"},
		{LLMResponse, "LLM_RESPONSE"},
		{ToolCallHTTP, "TOOL_CALL_HTTP"},
		{ToolCallShell, "TOOL_CALL_SHELL"},
		{ToolCallFile, "TOOL_CALL_FILE"},
		{ToolCallDB, "TOOL_CALL_DB"},
		{RAGQuery, "RAG_QUERY"},
		{RAGResult, "RAG_RESULT"},
		{InterceptType(99), "UNKNOWN"},
	}
	for _, tt := range tests {
		if got := tt.t.String(); got != tt.want {
			t.Errorf("InterceptType(%d).String() = %q, want %q", int(tt.t), got, tt.want)
		}
	}
}

func TestInterceptTypeIsToolCall(t *testing.T) {
	tests := []struct {
		t    InterceptType
		want bool
	}{
		{UserInput, false},
		{LLMRequest, false},
		{LLMResponse, false},
		{ToolCallHTTP, true},
		{ToolCallShell, true},
		{ToolCallFile, true},
		{ToolCallDB, true},
		{RAGQuery, false},
		{RAGResult, false},
	}
	for _, tt := range tests {
		if got := tt.t.IsToolCall(); got != tt.want {
			t.Errorf("%s.IsToolCall() = %v, want %v", tt.t, got, tt.want)
		}
	}
}

func TestNewContext(t *testing.T) {
	ctx := NewContext(UserInput)
	if ctx.Type != UserInput {
		t.Errorf("Type = %s, want USER_INPUT", ctx.Type)
	}
	if ctx.Timestamp.IsZero() {
		t.Error("Timestamp should be set")
	}
	if ctx.Metadata == nil {
		t.Error("Metadata should be initialized")
	}
}

func TestContextMetadata(t *testing.T) {
	ctx := NewContext(LLMRequest)

	// GetMeta on missing key returns nil
	if v := ctx.GetMeta("missing"); v != nil {
		t.Errorf("GetMeta(missing) = %v, want nil", v)
	}

	// GetMetaString on missing key returns empty
	if v := ctx.GetMetaString("missing"); v != "" {
		t.Errorf("GetMetaString(missing) = %q, want empty", v)
	}

	// SetMeta and GetMeta
	ctx.SetMeta("model", "gpt-4")
	if v := ctx.GetMeta("model"); v != "gpt-4" {
		t.Errorf("GetMeta(model) = %v, want gpt-4", v)
	}

	// GetMetaString with string value
	if v := ctx.GetMetaString("model"); v != "gpt-4" {
		t.Errorf("GetMetaString(model) = %q, want gpt-4", v)
	}

	// GetMetaString with non-string value
	ctx.SetMeta("count", 42)
	if v := ctx.GetMetaString("count"); v != "" {
		t.Errorf("GetMetaString(count) = %q, want empty", v)
	}
}

func TestContextSetMetaNilMap(t *testing.T) {
	ctx := &Context{Type: UserInput}
	ctx.Metadata = nil
	ctx.SetMeta("key", "value")
	if ctx.Metadata == nil {
		t.Error("SetMeta should initialize Metadata map")
	}
	if v := ctx.GetMetaString("key"); v != "value" {
		t.Errorf("got %q, want %q", v, "value")
	}
}
